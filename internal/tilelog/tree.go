// Package tilelog implements what the write paths of the tiled logs of this
// module have in common: the storage backends, the pools of entries waiting
// to be sequenced, the tree and how it grows safely across crashes, and the
// accepted roots.
//
// It knows nothing of the entries of a log, nor of how they get to it. Each
// kind of log has a [Format], and drives a [Pools] and a [Tree] with its own
// sequencer.
package tilelog

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"time"

	"filippo.io/sunlight"
	"filippo.io/torchwood"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/mod/sumdb/tlog"
	"golang.org/x/sync/errgroup"
)

// A Format is how a log encodes its tiles and its checkpoints.
type Format interface {
	// TilePath returns the Backend key of a tile. Data tiles have level -1.
	TilePath(t tlog.Tile) string

	// ReadEntry reads the first entry of a data tile, and returns the record
	// that is its leaf in the tree, and the rest of the tile.
	ReadEntry(tile []byte) (record, rest []byte, err error)

	// SignCheckpoint returns the signed checkpoint of a tree.
	SignCheckpoint(tree tlog.Tree, timestamp int64) ([]byte, error)

	// OpenCheckpoint verifies a checkpoint made by SignCheckpoint, and returns
	// its tree and its timestamp.
	OpenCheckpoint(checkpoint []byte) (tree tlog.Tree, timestamp int64, err error)
}

type Config struct {
	// ID identifies the log in the LockBackend.
	ID [sha256.Size]byte

	Format  Format
	Backend Backend
	Lock    LockBackend
	Log     *slog.Logger
}

var ErrLogExists = errors.New("checkpoint already exist, refusing to initialize log")

// Create creates an empty log.
func Create(ctx context.Context, c *Config, timestamp int64) error {
	if _, err := c.Lock.Fetch(ctx, c.ID); err == nil {
		return ErrLogExists
	}
	if _, err := c.Backend.Fetch(ctx, "checkpoint"); err == nil {
		return fmt.Errorf("checkpoint missing from database but present in object storage")
	}

	hash, err := tlog.TreeHash(0, nil)
	if err != nil {
		return fmt.Errorf("couldn't compute empty tree head: %w", err)
	}
	checkpoint, err := c.Format.SignCheckpoint(tlog.Tree{N: 0, Hash: hash}, timestamp)
	if err != nil {
		return fmt.Errorf("couldn't sign empty tree head: %w", err)
	}

	if err := c.Lock.Create(ctx, c.ID, checkpoint); err != nil {
		return fmt.Errorf("couldn't create checkpoint in lock database: %w", err)
	}
	if err := c.Backend.Upload(ctx, "checkpoint", checkpoint, optsCheckpoint); err != nil {
		return fmt.Errorf("couldn't upload checkpoint: %w", err)
	}

	if err := c.Backend.Upload(ctx, "_roots.pem", []byte(""), optsRoots); err != nil {
		return fmt.Errorf("couldn't upload roots: %w", err)
	}
	return nil
}

// A Tree is the tree of a log, as stored in its backends.
//
// Other than Metrics and the TileReader, it is to be used by one goroutine,
// the sequencer.
type Tree struct {
	c *Config
	m metrics

	tree tlog.Tree
	time int64
	lock LockedCheckpoint
	// edgeTiles is a map from level to the right-most tile of that level.
	edgeTiles map[int]tileWithBytes
}

type tileWithBytes struct {
	tlog.Tile
	B []byte
}

// Load loads the tree of a log, completing the last Commit if the process
// stopped before its Publish.
func Load(ctx context.Context, config *Config) (*Tree, error) {
	// Load the checkpoint from the lock database. If we crashed during
	// serialization, the one in the lock database is going to be the latest.
	lock, err := config.Lock.Fetch(ctx, config.ID)
	if err != nil {
		return nil, fmt.Errorf("couldn't fetch checkpoint from lock database: %w", err)
	}
	config.Log.DebugContext(ctx, "loaded checkpoint", "checkpoint", lock.Bytes())
	c, timestamp, err := config.Format.OpenCheckpoint(lock.Bytes())
	if err != nil {
		return nil, fmt.Errorf("couldn't open checkpoint: %w", err)
	}

	// Load the checkpoint from the object storage backend, verify it, and
	// compare it to the lock checkpoint.
	sth, err := config.Backend.Fetch(ctx, "checkpoint")
	if err != nil {
		return nil, fmt.Errorf("couldn't fetch checkpoint from object storage: %w", err)
	}
	config.Log.DebugContext(ctx, "loaded checkpoint from object storage", "checkpoint", sth)
	c1, _, err := config.Format.OpenCheckpoint(sth)
	if err != nil {
		return nil, fmt.Errorf("couldn't open checkpoint from object storage: %w", err)
	}
	switch {
	case c1.N == c.N && c1.Hash != c.Hash:
		return nil, fmt.Errorf("checkpoint hash mismatch: %x != %x", c1.Hash, c.Hash)
	case c1.N > c.N:
		return nil, fmt.Errorf("checkpoint in object storage is newer than lock checkpoint: %d > %d", c1.N, c.N)
	case c1.N < c.N:
		// It's possible that we crashed between committing a new checkpoint to
		// the lock backend and uploading it to the object storage backend.
		// Apply the staged tiles before continuing.
		config.Log.WarnContext(ctx, "checkpoint in object storage is older than lock checkpoint",
			"old_size", c1.N, "size", c.N)
		if _, err := config.Backend.Fetch(ctx, legacyStagingPath(c)); err == nil {
			return nil, fmt.Errorf("legacy staging path exists, terminate Sunlight cleanly before upgrading")
		}
		stagedUploads, err := fetchAndDecompress(ctx, config.Backend, stagingPath(c))
		if err != nil {
			return nil, fmt.Errorf("couldn't fetch staged uploads: %w", err)
		}
		if err := applyStagedUploads(ctx, config, stagedUploads); err != nil {
			return nil, fmt.Errorf("couldn't apply staged uploads: %w", err)
		}
	}

	// Fetch the tiles on the right edge, and verify them against the checkpoint.
	edgeTiles := make(map[int]tileWithBytes)
	if c.N > 0 {
		// Fetch the right-most edge tiles by reading the last leaf.
		// TileHashReader will fetch and verify the right tiles as a
		// side-effect.
		if _, err := tlog.TileHashReader(c, &tileReader{
			fetch: func(t tlog.Tile) ([]byte, error) {
				return config.Backend.Fetch(ctx, config.Format.TilePath(t))
			},
			saveTiles: func(tiles []tlog.Tile, data [][]byte) {
				for i, tile := range tiles {
					if t, ok := edgeTiles[tile.L]; !ok || t.N < tile.N || (t.N == tile.N && t.W < tile.W) {
						edgeTiles[tile.L] = tileWithBytes{tile, data[i]}
					}
				}
			}}).ReadHashes([]int64{tlog.StoredHashIndex(0, c.N-1)}); err != nil {
			return nil, fmt.Errorf("couldn't fetch right edge tiles: %w", err)
		}

		// Fetch the right-most data tile.
		dataTile := edgeTiles[0]
		dataTile.L = -1
		dataTile.B, err = fetchAndDecompress(ctx, config.Backend, config.Format.TilePath(dataTile.Tile))
		if err != nil {
			return nil, fmt.Errorf("couldn't fetch right edge data tile: %w", err)
		}
		edgeTiles[-1] = dataTile

		// Verify the data tile against the level 0 tile.
		b := edgeTiles[-1].B
		start := sunlight.TileWidth * dataTile.N
		for i := start; i < start+int64(dataTile.W); i++ {
			record, rest, err := config.Format.ReadEntry(b)
			if err != nil {
				return nil, fmt.Errorf("invalid data tile %v: %w", dataTile.Tile, err)
			}
			b = rest

			got := tlog.RecordHash(record)
			exp, err := tlog.HashFromTile(edgeTiles[0].Tile, edgeTiles[0].B, tlog.StoredHashIndex(0, i))
			if err != nil {
				return nil, fmt.Errorf("couldn't extract hash for leaf %d: %w", i, err)
			}
			if got != exp {
				return nil, fmt.Errorf("tile leaf entry %d hashes to %v, level 0 hash is %v", i, got, exp)
			}
		}
	}
	t := &Tree{c: config, m: initMetrics(), tree: c, time: timestamp, lock: lock, edgeTiles: edgeTiles}
	t.logEdgeTiles(ctx)
	t.m.TreeSize.Set(float64(c.N))
	t.m.TreeTime.Set(float64(timestamp))
	return t, nil
}

func (t *Tree) logEdgeTiles(ctx context.Context) {
	for _, tile := range t.edgeTiles {
		t.c.Log.DebugContext(ctx, "edge tile", "tile",
			fmt.Sprintf("%s#%d", t.c.Format.TilePath(tile.Tile), len(tile.B)))
	}
}

// Head returns the tree and the timestamp of its checkpoint.
func (t *Tree) Head() (tree tlog.Tree, timestamp int64) {
	return t.tree, t.time
}

// DataTile returns the entries of the partial data tile at the right edge of
// the tree, if there is one.
func (t *Tree) DataTile() []byte {
	if tile, ok := t.edgeTiles[-1]; ok && tile.W < sunlight.TileWidth {
		return tile.B
	}
	return nil
}

type tileReader struct {
	fetch     func(t tlog.Tile) ([]byte, error)
	saveTiles func(tiles []tlog.Tile, data [][]byte)
}

func (r *tileReader) Height() int {
	return sunlight.TileHeight
}

func (r *tileReader) ReadTiles(tiles []tlog.Tile) (data [][]byte, err error) {
	for _, t := range tiles {
		b, err := r.fetch(t)
		if err != nil {
			return nil, err
		}
		data = append(data, b)
	}
	return data, nil
}

func (r *tileReader) SaveTiles(tiles []tlog.Tile, data [][]byte) { r.saveTiles(tiles, data) }

// TileReader returns a [torchwood.TileReader] that reads the tiles of the log
// from its Backend. It can be used concurrently.
func (t *Tree) TileReader() torchwood.TileReader { return backendTiles{t.c} }

type backendTiles struct{ c *Config }

func (r backendTiles) ReadTiles(ctx context.Context, tiles []tlog.Tile) (data [][]byte, err error) {
	for _, t := range tiles {
		var b []byte
		if t.L == -1 {
			b, err = fetchAndDecompress(ctx, r.c.Backend, r.c.Format.TilePath(t))
		} else {
			b, err = r.c.Backend.Fetch(ctx, r.c.Format.TilePath(t))
		}
		if err != nil {
			return nil, err
		}
		data = append(data, b)
	}
	return data, nil
}

func (r backendTiles) SaveTiles(tiles []tlog.Tile, data [][]byte) {}

func (r backendTiles) ReadEndpoint(ctx context.Context, path string) ([]byte, error) {
	return r.c.Backend.Fetch(ctx, path)
}

// sequenceTimeout is the maximum time a whole sequencing can take, but
// non-fatal network operations (staging bundle and checkpoint uploads) are
// subject to strictTimeout, as we'd rather fail a pool than accumulate backlog.
const sequenceTimeout = 15 * time.Second
const strictTimeout = 1 * time.Second

// ErrFatal is the error of a sequencing that left the Tree in an unknown
// state. The sequencer has to stop, and Load will get to a good state.
var ErrFatal = errors.New("fatal sequencing error")

// Sequence runs a sequencing round: f appends to the Batch the given number of
// entries, calls Commit and Publish, and does anything else that can fail the
// round. timestamp is the time of the checkpoint of the round.
//
// It returns the error of f. Unless it is ErrFatal, it is for the entries of
// the round, and the Tree can sequence the next one.
func (t *Tree) Sequence(ctx context.Context, timestamp int64, entries int,
	f func(ctx context.Context, b *Batch) error) (err error) {
	oldSize := t.tree.N
	start := time.Now()
	seqLog := t.c.Log.With("old_tree_size", oldSize, "entries", entries, "start", start)
	defer prometheus.NewTimer(t.m.SeqDuration).ObserveDuration()
	defer func() {
		if err != nil {
			seqLog.ErrorContext(ctx, "pool sequencing failed",
				"elapsed", time.Since(start), "err", err)
			t.m.SeqCount.With(prometheus.Labels{"error": ErrorCategory(err)}).Inc()
		} else {
			t.m.SeqCount.With(prometheus.Labels{"error": ""}).Inc()
		}
		t.m.SeqPoolSize.Observe(float64(entries))
	}()

	ctx, cancel := context.WithTimeout(ctx, sequenceTimeout)
	defer cancel()

	if timestamp <= t.time {
		return fmt.Errorf("%w: time did not progress! %d -> %d", ErrFatal, t.time, timestamp)
	}

	b := &Batch{t: t, timestamp: timestamp, n: t.tree.N, phaseStart: start,
		edgeTiles: maps.Clone(t.edgeTiles),
		hashes:    torchwood.NewHashReaderOverlay(t.tree.N, t.edgeTilesHashReader())}
	// Load the current partial data tile, if any.
	b.dataTile = bytes.Clone(t.DataTile())
	if err := f(ctx, b); err != nil {
		return err
	}

	t.logEdgeTiles(ctx)
	seqLog.Info("sequenced pool", "tree_size", t.tree.N,
		"tiles", len(b.uploads), "timestamp", timestamp,
		"elapsed", time.Since(start))
	t.m.SeqTiles.Add(float64(len(b.uploads)))
	t.m.TreeSize.Set(float64(t.tree.N))
	t.m.TreeTime.Set(float64(timestamp) / 1000)
	return nil
}

// A Batch is the entries a sequencing round adds to a Tree.
type Batch struct {
	t         *Tree
	timestamp int64

	n         int64
	dataTile  []byte
	edgeTiles map[int]tileWithBytes
	hashes    *torchwood.HashReaderOverlay
	uploads   []*uploadAction

	stagedUploads []byte
	checkpoint    []byte

	phaseStart time.Time
}

// Phase attributes the time since the previous phase (or the start of the
// round) to a phase of the sequencing round.
func (b *Batch) Phase(name string) {
	now := time.Now()
	b.t.m.SeqPhaseDuration.WithLabelValues(name).Observe(now.Sub(b.phaseStart).Seconds())
	b.phaseStart = now
}

// Size returns the size of the tree with the entries appended so far.
func (b *Batch) Size() int64 { return b.n }

// Append appends an entry to the tree. entry is its encoding in the data
// tile, and hash is the hash of its record.
func (b *Batch) Append(ctx context.Context, entry []byte, hash tlog.Hash) error {
	b.dataTile = append(b.dataTile, entry...)
	b.t.m.SeqLeafSize.Observe(float64(len(entry)))

	// Compute the new tree hashes and add them to the hashReader overlay
	// (we will use them later to insert more leaves and finally to produce
	// the new tiles).
	if err := b.hashes.AppendRecordHash(hash); err != nil {
		return Errorf("couldn't compute new hashes for leaf %d: %w", b.n, err)
	}

	b.n++

	// If the data tile is full, stage it.
	if b.n%sunlight.TileWidth == 0 {
		return b.stageDataTile(ctx)
	}
	return nil
}

func (b *Batch) stageDataTile(ctx context.Context) error {
	tile := tlog.TileForIndex(sunlight.TileHeight, tlog.StoredHashIndex(0, b.n-1))
	tile.L = -1
	b.edgeTiles[-1] = tileWithBytes{tile, b.dataTile}
	gzipSize, err := b.Upload(b.t.c.Format.TilePath(tile), b.dataTile, optsDataTile)
	if err != nil {
		return Errorf("couldn't compress data tile: %w", err)
	}
	b.t.c.Log.DebugContext(ctx, "staging data tile", "tree_size", b.n,
		"tile", tile, "size", len(b.dataTile), "gzip_size", gzipSize)
	b.t.m.SeqDataTileSize.Observe(float64(len(b.dataTile)))
	b.t.m.SeqDataTileGzipSize.Observe(float64(gzipSize))
	b.dataTile = nil
	return nil
}

// Upload adds an object to those that Publish uploads to the Backend, and
// that Load uploads if the process stops between Commit and Publish.
//
// If opts.Compressed is set, the data is compressed, and size is its
// compressed size.
func (b *Batch) Upload(key string, data []byte, opts *UploadOptions) (size int, err error) {
	if opts != nil && opts.Compressed {
		data, err = compress(data)
		if err != nil {
			return 0, err
		}
	}
	b.uploads = append(b.uploads, &uploadAction{key, data, opts})
	return len(data), nil
}

// Hashes reads the hashes of the tree with the entries appended so far, even
// after Commit.
func (b *Batch) Hashes() tlog.HashReader { return b.hashes }

// Commit signs the checkpoint of the tree with the appended entries, and
// commits it to the LockBackend. The tiles are only in a staging bundle, and
// the checkpoint is not public, until Publish.
//
// If Commit returns nil, the Tree has the appended entries, whether or not
// Publish succeeds.
func (b *Batch) Commit(ctx context.Context) error {
	t := b.t
	oldSize := t.tree.N

	// Stage leftover partial data tile, if any.
	if b.n != oldSize && b.n%sunlight.TileWidth != 0 {
		if err := b.stageDataTile(ctx); err != nil {
			return err
		}
	}

	// Produce and stage new tree tiles.
	tiles := tlog.NewTiles(sunlight.TileHeight, oldSize, b.n)
	for _, tile := range tiles {
		data, err := tlog.ReadTileData(tile, b.hashes)
		if err != nil {
			return Errorf("couldn't generate tile %v: %w", tile, err)
		}
		// Assuming NewTilesForSize produces tiles in order, this tile should
		// always be further right than the one in edgeTiles, but double check.
		if t0, ok := b.edgeTiles[tile.L]; !ok || t0.N < tile.N || (t0.N == tile.N && t0.W < tile.W) {
			b.edgeTiles[tile.L] = tileWithBytes{tile, data}
		}
		t.c.Log.DebugContext(ctx, "staging tree tile", "old_tree_size", oldSize,
			"tree_size", b.n, "tile", tile, "size", len(data))
		b.uploads = append(b.uploads, &uploadAction{
			t.c.Format.TilePath(tile), data, optsHashTile})
	}

	rootHash, err := tlog.TreeHash(b.n, b.hashes)
	if err != nil {
		return Errorf("couldn't compute tree head: %w", Errorf("couldn't compute tree hash: %w", err))
	}
	tree := tlog.Tree{N: b.n, Hash: rootHash}
	b.Phase("hash")

	// Upload tiles to staging, where they can be recovered by Load if we
	// crash right after updating the lock database. See also
	// https://github.com/FiloSottile/sunlight/issues/11.
	b.stagedUploads, err = marshalStagedUploads(b.uploads)
	if err != nil {
		return Errorf("couldn't marshal staged uploads: %w", err)
	}
	// Don't upload an empty staging bundle, as it would have the same path of
	// the previous one, but different (empty) content. Note that Load might
	// end up re-uploading the tiles from the previous one, which is harmless.
	if len(b.uploads) > 0 {
		gzipData, err := compress(b.stagedUploads)
		if err != nil {
			return Errorf("couldn't compress staged uploads: %w", err)
		}
		t.c.Log.DebugContext(ctx, "uploading staged tiles", "old_tree_size", oldSize,
			"tree_size", tree.N, "path", stagingPath(tree), "size", len(b.stagedUploads), "gzip_size", len(gzipData))
		ctxStrict, cancel := context.WithTimeout(ctx, strictTimeout)
		defer cancel()
		if err := t.c.Backend.Upload(ctxStrict, stagingPath(tree), gzipData, optsStaging); err != nil {
			return Errorf("couldn't upload staged tiles: %w", err)
		}
	}
	b.Phase("stage")

	b.checkpoint, err = t.c.Format.SignCheckpoint(tree, b.timestamp)
	if err != nil {
		return Errorf("couldn't sign checkpoint: %w", err)
	}
	t.c.Log.DebugContext(ctx, "uploading checkpoint", "size", len(b.checkpoint))
	newLock, err := t.c.Lock.Replace(ctx, t.lock, b.checkpoint)
	if err != nil {
		// This is a critical error, since we don't know the state of the
		// checkpoint in the database at this point. Bail and let Load get us
		// to a good state after restart.
		return fmt.Errorf("%w: couldn't upload checkpoint to database: %w", ErrFatal, err)
	}
	b.Phase("checkpoint")

	// At this point the batch is fully serialized: new entries were persisted
	// to object storage (in staging) and the checkpoint was committed to the
	// database. If we were to crash after this, recovery would be clean from
	// database and object storage.
	t.tree = tree
	t.time = b.timestamp
	t.lock = newLock
	t.edgeTiles = b.edgeTiles
	return nil
}

// Checkpoint returns the checkpoint signed by Commit.
func (b *Batch) Checkpoint() []byte { return b.checkpoint }

// Publish uploads the tiles and then the checkpoint to the Backend, after
// Commit.
func (b *Batch) Publish(ctx context.Context) error {
	t := b.t

	// Use applyStagedUploads instead of going over uploads directly, to
	// exercise the same code path as Load.
	if err := applyStagedUploads(ctx, t.c, b.stagedUploads); err != nil {
		// This is also fatal, since we can't continue leaving behind missing
		// tiles. The next sequencing would not upload them again, while Load
		// will retry uploading them from the staging bundle.
		return Errorf("%w: couldn't upload a tile: %w", ErrFatal, err)
	}

	ctxStrict, cancel := context.WithTimeout(ctx, strictTimeout)
	defer cancel()
	if err := t.c.Backend.Upload(ctxStrict, "checkpoint", b.checkpoint, optsCheckpoint); err != nil {
		// Return an error so we don't produce SCTs that, although safely
		// serialized, wouldn't be part of a publicly visible tree.
		return Errorf("couldn't upload checkpoint to object storage: %w", err)
	}

	// Once the checkpoint is uploaded to object storage, we can safely delete the
	// staging bundle, if any. No need to fail the sequencing if this fails.
	if len(b.uploads) > 0 {
		if err := t.c.Backend.Discard(ctx, stagingPath(t.tree)); err != nil {
			t.c.Log.ErrorContext(ctx, "staging bundle discard failed",
				"tree_size", t.tree.N, "err", err)
			t.m.StagingDiscardErrors.Inc()
		}
	}
	b.Phase("upload")
	return nil
}

type uploadAction struct {
	key  string
	data []byte
	opts *UploadOptions
}

func marshalStagedUploads(uploads []*uploadAction) ([]byte, error) {
	var buffer bytes.Buffer
	writer := tar.NewWriter(&buffer)
	for _, u := range uploads {
		opts, err := json.Marshal(u.opts)
		if err != nil {
			return nil, Errorf("couldn't marshal upload options: %w", err)
		}
		if err := writer.WriteHeader(&tar.Header{
			Name:       u.key,
			Size:       int64(len(u.data)),
			PAXRecords: map[string]string{"SUNLIGHT.opts": string(opts)},
		}); err != nil {
			return nil, Errorf("error writing tar header: %w", err)
		}
		if _, err := writer.Write(u.data); err != nil {
			return nil, Errorf("error writing tar data: %w", err)
		}
	}
	if err := writer.Close(); err != nil {
		return nil, Errorf("error closing tar writer: %w", err)
	}
	return buffer.Bytes(), nil
}

func applyStagedUploads(ctx context.Context, config *Config, stagedUploads []byte) error {
	g, gctx := errgroup.WithContext(ctx)
	reader := tar.NewReader(bytes.NewReader(stagedUploads))
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return Errorf("error reading tar header: %w", err)
		}
		key := header.Name
		optsBytes, ok := header.PAXRecords["SUNLIGHT.opts"]
		if !ok {
			return Errorf("missing SUNLIGHT.opts in tar header")
		}
		opts := &UploadOptions{}
		if err := json.Unmarshal([]byte(optsBytes), opts); err != nil {
			return Errorf("couldn't unmarshal upload options: %w", err)
		}
		data, err := io.ReadAll(reader)
		if err != nil {
			return Errorf("error reading tar data: %w", err)
		}
		g.Go(func() error {
			return config.Backend.Upload(gctx, key, data, opts)
		})
	}
	return g.Wait()
}

func stagingPath(tree tlog.Tree) string {
	// We don't segment the path like in [sunlight.TilePath], because old
	// staging bundles are deleted from the local backend (where it would be
	// important not to make a directory listing too long).
	return fmt.Sprintf("staging/%d-%s", tree.N, hex.EncodeToString(tree.Hash[:]))
}

func legacyStagingPath(tree tlog.Tree) string {
	// Encode size in three digit chunks like [sunlight.TilePath].
	n := tree.N
	nStr := fmt.Sprintf("%03d", n%1000)
	for n >= 1000 {
		n /= 1000
		nStr = fmt.Sprintf("x%03d/%s", n%1000, nStr)
	}

	return fmt.Sprintf("staging/%s/%s", nStr, hex.EncodeToString(tree.Hash[:]))
}

// edgeTilesHashReader returns hashes from the current t.edgeTiles.
func (t *Tree) edgeTilesHashReader() tlog.HashReaderFunc {
	edgeTiles := t.edgeTiles
	return func(indexes []int64) ([]tlog.Hash, error) {
		list := make([]tlog.Hash, 0, len(indexes))
		for _, id := range indexes {
			t := edgeTiles[tlog.TileForIndex(sunlight.TileHeight, id).L]
			h, err := tlog.HashFromTile(t.Tile, t.B, id)
			if err != nil {
				return nil, fmt.Errorf("index %d not in edge tiles: %w", id, err)
			}
			list = append(list, h)
		}
		return list, nil
	}
}

func compress(data []byte) ([]byte, error) {
	b := &bytes.Buffer{}
	w := gzip.NewWriter(b)
	if _, err := w.Write(data); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

const maxCompressRatio = 100

func fetchAndDecompress(ctx context.Context, backend Backend, key string) ([]byte, error) {
	data, err := backend.Fetch(ctx, key)
	if err != nil {
		return nil, err
	}
	r, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	maxSize := int64(len(data)) * maxCompressRatio
	b, err := io.ReadAll(io.LimitReader(r, maxSize))
	if err != nil {
		return nil, err
	}
	if len(b) == int(maxSize) {
		return nil, Errorf("decompressed data hit maximum size of %d bytes", maxSize)
	}
	return b, nil
}
