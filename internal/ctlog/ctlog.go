package ctlog

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	mathrand "math/rand/v2"
	"sync"
	"time"

	"crawshaw.io/sqlite"
	"filippo.io/sunlight"
	"filippo.io/sunlight/chain"
	"filippo.io/sunlight/internal/tilelog"
	"filippo.io/torchwood"
	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

type Log struct {
	c     *Config
	logID [sha256.Size]byte
	m     metrics

	// tree, namesTile, and cacheWrite are owned by sequencePool.
	tree *tilelog.Tree
	// namesTile is the partial names tile at the right edge of the tree, if
	// there is one.
	namesTile []byte
	// cacheWrite is used to update the deduplication cache at the end of each
	// sequencing batch, before inSequencing and byHash are rotated.
	cacheWrite *sqlite.Conn

	// pools is locked for the entire duration of addLeafToPool, and by
	// RunSequencer while rotating byHash and inSequencing. This guarantees
	// that cacheRead will see entries from older pools before they are
	// rotated out of inSequencing.
	pools *tilelog.Pools[*PendingLogEntry]
	// byHash are the entries of the current pool.
	byHash map[cacheHash]waitEntryFunc
	// inSequencing is the byHash map of the pool that's currently being
	// sequenced. These entries might not be sequenced yet or might not yet be
	// committed to the deduplication cache.
	inSequencing map[cacheHash]waitEntryFunc
	// cacheRead is used to check the deduplication cache with pools locked.
	cacheRead *sqlite.Conn
	// cacheLegacy reports whether the legacy 128-bit cache table is present, in
	// which case cacheGet falls back to it on a cache256 miss.
	cacheLegacy bool

	// issuers is a cache of issuers that have been uploaded or checked since
	// the log started. There might be more in the backend.
	issuersMu sync.RWMutex
	issuers   map[[32]byte]bool

	roots *tilelog.Roots

	// sourceLimiter limits how many low-priority submissions of entries that
	// are already in the log a single source (an IPv4 address or an IPv6 /64)
	// can make per minute. It's nil if there is no limit.
	sourceLimiter *sourceLimiter
}

type Config struct {
	Name       string
	Key        *ecdsa.PrivateKey
	WitnessKey *mldsa.PrivateKey
	PoolSize   int
	Cache      string

	Backend Backend
	Lock    LockBackend
	Log     *slog.Logger

	NotAfterStart time.Time
	NotAfterLimit time.Time

	// MarkCertificates requires submitted certificates to have the Verified
	// Mark Certificate EKU, instead of the serverAuth EKU.
	MarkCertificates bool

	// BlockedSPKIs are SHA-256 hashes of SubjectPublicKeyInfo values. Chains
	// that include a certificate with one of these keys, including the root,
	// are rejected.
	BlockedSPKIs [][32]byte
}

var ErrLogExists = tilelog.ErrLogExists

func CreateLog(ctx context.Context, config *Config) error {
	c, err := treeConfig(config)
	if err != nil {
		return err
	}

	// Check before tilelog.Create does, to leave the cache of a log alone.
	if _, err := config.Lock.Fetch(ctx, c.ID); err == nil {
		return ErrLogExists
	}

	cacheRead, cacheWrite, err := initCache(config.Log, config.Cache)
	if err != nil {
		return fmt.Errorf("couldn't initialize cache database: %w", err)
	}
	if err := cacheRead.Close(); err != nil {
		return fmt.Errorf("couldn't close cache database: %w", err)
	}
	if err := cacheWrite.Close(); err != nil {
		return fmt.Errorf("couldn't close cache database: %w", err)
	}

	timestamp := timeNowUnixMilli()
	if err := tilelog.Create(ctx, c, timestamp); err != nil {
		return err
	}

	config.Log.InfoContext(ctx, "created log", "timestamp", timestamp,
		"logID", base64.StdEncoding.EncodeToString(c.ID[:]))
	return nil
}

// format is the [tilelog.Format] of a Static CT log.
type format struct{ c *Config }

func (f format) TilePath(t tlog.Tile) string { return sunlight.TilePath(t) }

func (f format) ReadEntry(tile []byte) (record, rest []byte, err error) {
	e, rest, err := sunlight.ReadTileLeaf(tile)
	if err != nil {
		return nil, nil, err
	}
	return e.MerkleTreeLeaf(), rest, nil
}

func (f format) SignCheckpoint(tree tlog.Tree, timestamp int64) ([]byte, error) {
	return signTreeHead(f.c, tree, timestamp)
}

func (f format) OpenCheckpoint(b []byte) (tlog.Tree, int64, error) {
	c, timestamp, err := openCheckpoint(f.c, b)
	return c.Tree, timestamp, err
}

func treeConfig(config *Config) (*tilelog.Config, error) {
	logID, err := logIDFromKey(config.Key)
	if err != nil {
		return nil, fmt.Errorf("couldn't compute log ID: %w", err)
	}
	return &tilelog.Config{
		ID:      logID,
		Format:  format{config},
		Backend: config.Backend,
		Lock:    config.Lock,
		Log:     config.Log,
	}, nil
}

func logIDFromKey(key *ecdsa.PrivateKey) ([sha256.Size]byte, error) {
	pkix, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return [sha256.Size]byte{}, fmt.Errorf("couldn't marshal public key: %w", err)
	}
	return sha256.Sum256(pkix), nil
}

func LoadLog(ctx context.Context, config *Config) (*Log, error) {
	c, err := treeConfig(config)
	if err != nil {
		return nil, err
	}
	tree, err := tilelog.Load(ctx, c)
	if err != nil {
		return nil, err
	}

	cacheRead, cacheWrite, err := initCache(config.Log, config.Cache)
	if err != nil {
		return nil, fmt.Errorf("couldn't initialize cache database: %w", err)
	}
	cacheLegacy, err := cacheLegacy(cacheRead)
	if err != nil {
		return nil, fmt.Errorf("couldn't check for legacy cache table: %w", err)
	}

	// Build the partial names tile from the partial data tile.
	var namesTile []byte
	for b := tree.DataTile(); len(b) > 0; {
		e, rest, err := sunlight.ReadTileLeaf(b)
		if err != nil {
			return nil, fmt.Errorf("invalid data tile: %w", err)
		}
		b = rest
		namesTile = append(namesTile, namesTileLine(ctx, config.Log, slog.LevelWarn, e)...)
	}

	roots, err := tilelog.LoadRoots(ctx, config.Backend, config.Log)
	if err != nil {
		return nil, err
	}

	head, timestamp := tree.Head()
	config.Log.InfoContext(ctx, "loaded log", "logID", base64.StdEncoding.EncodeToString(c.ID[:]),
		"size", head.N, "timestamp", timestamp)

	m := initMetrics()
	m.ConfigRoots.Set(float64(roots.Len()))
	m.ConfigStart.Set(float64(config.NotAfterStart.Unix()))
	m.ConfigEnd.Set(float64(config.NotAfterLimit.Unix()))

	var limiter *sourceLimiter
	if config.PoolSize > 0 {
		// 3 × PoolSize so that there is space in the in-flight refund-pending
		// budget for one pending pool, one pool in sequencing, and one pool
		// getting responses out.
		limit := 3 * config.PoolSize
		limiter = newSourceLimiter(time.Minute/time.Duration(limit), limit)
	}

	return &Log{
		c:             config,
		logID:         c.ID,
		m:             m,
		sourceLimiter: limiter,
		tree:          tree,
		namesTile:     namesTile,
		cacheRead:     cacheRead,
		cacheLegacy:   cacheLegacy,
		pools:         tilelog.NewPools[*PendingLogEntry](),
		byHash:        make(map[cacheHash]waitEntryFunc),
		cacheWrite:    cacheWrite,
		issuers:       make(map[[32]byte]bool),
		roots:         roots,
	}, nil
}

func openCheckpoint(config *Config, b []byte) (sunlight.Checkpoint, int64, error) {
	v1, err := sunlight.NewRFC6962Verifier(config.Name, config.Key.Public())
	if err != nil {
		return sunlight.Checkpoint{}, 0, fmt.Errorf("couldn't construct verifier: %w", err)
	}
	v2, err := torchwood.NewCosignatureVerifierFromKey(config.Name, config.WitnessKey.PublicKey())
	if err != nil {
		return sunlight.Checkpoint{}, 0, fmt.Errorf("couldn't construct ML-DSA verifier: %w", err)
	}
	n, err := note.Open(b, note.VerifierList(v1, v2))
	if err != nil {
		return sunlight.Checkpoint{}, 0, fmt.Errorf("couldn't verify checkpoint signature: %w", err)
	}
	var timestamp int64
	var v1Found, v2Found bool
	for _, sig := range n.Sigs {
		switch sig.Hash {
		case v1.KeyHash():
			v1Found = true
			timestamp, err = sunlight.RFC6962SignatureTimestamp(sig)
			if err != nil {
				return sunlight.Checkpoint{}, 0, fmt.Errorf("couldn't extract timestamp: %w", err)
			}
		case v2.KeyHash():
			v2Found = true
		}
	}
	if !v1Found {
		return sunlight.Checkpoint{}, 0, errors.New("missing verifier signature")
	}
	// For one release cycle, don't require the ML-DSA signature, to allow
	// existing logs to upgrade without downtime. TODO: turn this warning into
	// an error once every log has emitted a checkpoint carrying one.
	if !v2Found {
		config.Log.Warn("checkpoint is missing the ML-DSA-44 log signature")
	}
	c, err := sunlight.ParseCheckpoint(n.Text)
	if err != nil {
		return sunlight.Checkpoint{}, 0, fmt.Errorf("couldn't parse checkpoint: %w", err)
	}

	if now := timeNowUnixMilli(); now < timestamp {
		return sunlight.Checkpoint{}, 0, fmt.Errorf("current time %d is before checkpoint time %d", now, timestamp)
	}
	if c.Origin != config.Name {
		return sunlight.Checkpoint{}, 0, fmt.Errorf("checkpoint name is %q, not %q", c.Origin, config.Name)
	}
	if c.Extension != "" {
		return sunlight.Checkpoint{}, 0, fmt.Errorf("unexpected checkpoint extension %q", c.Extension)
	}

	return c, timestamp, nil
}

var timeNowUnixMilli = func() int64 { return time.Now().UnixMilli() }

func (l *Log) rootPool() *chain.Roots { return l.roots.Pool() }

func (l *Log) RootsPEM() []byte { return l.roots.PEM() }

func (l *Log) rootsResponse() []byte { return l.roots.JSON() }

func (l *Log) SetRootsFromPEM(ctx context.Context, pemBytes []byte) error {
	if err := l.roots.SetFromPEM(ctx, pemBytes); err != nil {
		return err
	}
	l.m.ConfigRoots.Set(float64(l.roots.Len()))
	return nil
}

// ReadOnlyAfter is how long after the end of the shard window
// the log becomes read-only: one week.
const ReadOnlyAfter = 7 * 24 * time.Hour

// AcceptingSubmissions returns whether the log is accepting submissions. It can
// only go from true to false, when the log becomes read-only, not back.
func (l *Log) AcceptingSubmissions() bool {
	return time.Since(l.c.NotAfterLimit) < ReadOnlyAfter
}

// The storage backends of a log are defined by package tilelog.
type (
	Backend          = tilelog.Backend
	UploadOptions    = tilelog.UploadOptions
	LockBackend      = tilelog.LockBackend
	LockedCheckpoint = tilelog.LockedCheckpoint
)

var optsNamesTile = &UploadOptions{ContentType: "application/jsonl; charset=utf-8", Compressed: true, Immutable: true}
var optsIssuer = &UploadOptions{ContentType: "application/pkix-cert", Immutable: true}

var ErrLogNotFound = tilelog.ErrLogNotFound

// PendingLogEntry is a subset of sunlight.LogEntry that was not yet sequenced,
// so doesn't have an index or timestamp.
type PendingLogEntry struct {
	Certificate    []byte
	IsPrecert      bool
	IssuerKeyHash  [32]byte
	Issuers        [][]byte
	PreCertificate []byte
}

func (e *PendingLogEntry) asLogEntry(idx, timestamp int64) *sunlight.LogEntry {
	fingerprints := make([][32]byte, 0, len(e.Issuers))
	for _, i := range e.Issuers {
		fingerprints = append(fingerprints, sha256.Sum256(i))
	}
	return &sunlight.LogEntry{
		Certificate:       e.Certificate,
		IsPrecert:         e.IsPrecert,
		IssuerKeyHash:     e.IssuerKeyHash,
		ChainFingerprints: fingerprints,
		PreCertificate:    e.PreCertificate,
		LeafIndex:         idx,
		Timestamp:         timestamp,
	}
}

type cacheHash [32]byte

func computeCacheHash(Certificate []byte, IsPrecert bool, IssuerKeyHash [32]byte) cacheHash {
	b := &cryptobyte.Builder{}
	if !IsPrecert {
		b.AddUint16(0 /* entry_type = x509_entry */)
		b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddBytes(Certificate)
		})
	} else {
		b.AddUint16(1 /* entry_type = precert_entry */)
		b.AddBytes(IssuerKeyHash[:])
		b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddBytes(Certificate)
		})
	}
	return cacheHash(sha256.Sum256(b.BytesOrPanic()))
}

type waitEntryFunc func(ctx context.Context) (*sunlight.LogEntry, error)

var errPoolFull = tilelog.ErrPoolFull
var errTimeout = tilelog.ErrTimeout
var errEvicted = tilelog.ErrEvicted

// addLeafToPool adds leaf to the current pool, unless it is found in a
// deduplication cache. It returns a function that will wait until the pool is
// sequenced and return the sequenced leaf, as well as the source of the
// sequenced leaf (pool or cache if deduplicated, sequencer otherwise).
//
// Low priority entries might get evicted to make space for high priority ones,
// in which case the waitEntryFunc of the evicted entry will immediately return.
func (l *Log) addLeafToPool(ctx context.Context, leaf *PendingLogEntry, lowPriority bool) (f waitEntryFunc, source string) {
	// We could marginally more efficiently do uploadIssuer after checking the
	// caches, but it's simpler for the the block below to be under a single
	// pools lock, and uploadIssuer goes to the network so we don't want to
	// cause pools contention.
	for _, issuer := range leaf.Issuers {
		if err := l.uploadIssuer(ctx, issuer); err != nil {
			l.c.Log.ErrorContext(ctx, "failed to upload issuer", "err", err)
			return func(ctx context.Context) (*sunlight.LogEntry, error) {
				return nil, fmtErrorf("failed to upload issuer: %w", err)
			}, "issuer"
		}
	}

	p, leave, err := l.pools.Enter(ctx, lowPriority)
	if err != nil {
		source := "canceled"
		if err == errTimeout {
			source = "timeout"
		}
		return func(ctx context.Context) (*sunlight.LogEntry, error) {
			return nil, err
		}, source
	}
	defer leave()
	if testingOnlyPauseAddLeafToPool != nil {
		testingOnlyPauseAddLeafToPool()
	}
	if err := p.Err(); err != nil {
		return func(ctx context.Context) (*sunlight.LogEntry, error) {
			return nil, err
		}, "closed"
	}
	h := computeCacheHash(leaf.Certificate, leaf.IsPrecert, leaf.IssuerKeyHash)
	if f, ok := l.byHash[h]; ok {
		return f, "pool"
	}
	if f, ok := l.inSequencing[h]; ok {
		return f, "pool"
	}
	// Apply the rate limit before going to the SQLite cache, to limit
	// SQLite queries under pressure.
	if p.Full(l.c.PoolSize, lowPriority) {
		return func(ctx context.Context) (*sunlight.LogEntry, error) {
			return nil, errPoolFull
		}, "ratelimit"
	}
	if leaf, err := l.cacheGet(leaf); err != nil {
		return func(ctx context.Context) (*sunlight.LogEntry, error) {
			return nil, fmtErrorf("deduplication cache get failed: %w", err)
		}, "cache"
	} else if leaf != nil {
		return func(ctx context.Context) (*sunlight.LogEntry, error) {
			if err := ctx.Err(); err != nil {
				return nil, fmtErrorf("context canceled after deduplication cache hit: %w", err)
			}
			return leaf, nil
		}, "cache"
	}
	wait := p.Add(leaf, l.c.PoolSize, lowPriority)
	f = func(ctx context.Context) (*sunlight.LogEntry, error) {
		idx, timestamp, err := wait(ctx)
		if err != nil {
			return nil, err
		}
		return leaf.asLogEntry(idx, timestamp), nil
	}
	l.byHash[h] = f
	return f, "sequencer"
}

func (l *Log) uploadIssuer(ctx context.Context, issuer []byte) error {
	fingerprint := sha256.Sum256(issuer)

	l.issuersMu.RLock()
	found := l.issuers[fingerprint]
	l.issuersMu.RUnlock()
	if found {
		return nil
	}

	l.issuersMu.Lock()
	defer l.issuersMu.Unlock()

	if l.issuers[fingerprint] {
		return nil
	}

	path := fmt.Sprintf("issuer/%x", fingerprint)
	l.c.Log.InfoContext(ctx, "observed new issuer", "path", path)

	// First we try to download and check the issuer from the backend.
	// If it's not there, we upload it.

	old, err := l.c.Backend.Fetch(ctx, path)
	if err != nil {
		upErr := l.c.Backend.Upload(ctx, path, issuer, optsIssuer)
		l.c.Log.InfoContext(ctx, "uploaded issuer", "path", path, "err", upErr, "fetchErr", err, "size", len(issuer))
		if upErr != nil {
			return fmtErrorf("upload error: %w; fetch error: %v", upErr, err)
		}
	} else {
		if !bytes.Equal(old, issuer) {
			return fmtErrorf("invalid existing issuer: %x", old)
		}
	}

	l.issuers[fingerprint] = true
	l.m.Issuers.Set(float64(len(l.issuers)))
	return nil
}

type SunsetLogError struct {
	FinalTree      tlog.Tree
	FinalTimestamp int64
}

func (SunsetLogError) Error() string {
	return "the log is read-only"
}

func (l *Log) RunSequencer(ctx context.Context, period time.Duration) (err error) {
	return l.pools.Run(ctx, period, func(ctx context.Context) error {
		if !l.AcceptingSubmissions() {
			tree, timestamp := l.tree.Head()
			return SunsetLogError{tree, timestamp}
		}
		return l.sequence(ctx)
	})
}

func (l *Log) sequence(ctx context.Context) error {
	l.pools.Lock()
	p := l.pools.Rotate()
	l.inSequencing, l.byHash = l.byHash, make(map[cacheHash]waitEntryFunc)
	l.pools.Unlock()

	if testingOnlyPoolSwapped != nil {
		testingOnlyPoolSwapped()
	}

	err := l.sequencePool(ctx, p)

	// Once sequencePool returns, the entries are either in the deduplication
	// cache or finalized with an error. In the latter case, we don't want
	// a resubmit to deduplicate against the failed sequencing.
	l.pools.Lock()
	l.inSequencing = nil
	l.pools.Unlock()

	return err
}

func (l *Log) sequencePool(ctx context.Context, p *tilelog.Pool[*PendingLogEntry]) error {
	timestamp := timeNowUnixMilli()
	var first int64
	err := l.tree.Sequence(ctx, timestamp, len(p.Entries()), func(ctx context.Context, b *tilelog.Batch) error {
		first = b.Size()
		// Load the current partial names tile, if any.
		namesTile := bytes.Clone(l.namesTile)
		var sequencedLeaves []*sunlight.LogEntry
		for _, leaf := range p.Entries() {
			leaf := leaf.asLogEntry(b.Size(), timestamp)
			sequencedLeaves = append(sequencedLeaves, leaf)
			if err := b.Append(ctx, sunlight.AppendTileLeaf(nil, leaf), tlog.RecordHash(leaf.MerkleTreeLeaf())); err != nil {
				return err
			}

			namesTile = append(namesTile, namesTileLine(ctx, l.c.Log, slog.LevelError, leaf)...)

			// If the data tile is full, so is the names tile. Stage it.
			if b.Size()%sunlight.TileWidth == 0 {
				if err := l.stageNamesTile(ctx, b, namesTile); err != nil {
					return err
				}
				namesTile = nil
			}
		}

		// Stage leftover partial names tile, if any.
		if b.Size() != first && b.Size()%sunlight.TileWidth != 0 {
			if err := l.stageNamesTile(ctx, b, namesTile); err != nil {
				return err
			}
		}

		if testingOnlyPauseSequencing != nil {
			testingOnlyPauseSequencing()
		}

		if err := b.Commit(ctx); err != nil {
			return err
		}
		l.namesTile = namesTile
		if err := b.Publish(ctx); err != nil {
			return err
		}

		// At this point if the cache put fails, there's no reason to return errors
		// to users. The only consequence of cache false negatives are duplicated
		// leaves anyway. In fact, an error might cause the clients to resumbit,
		// producing more cache false negatives and duplicates.
		if err := l.cachePut(sequencedLeaves); err != nil {
			l.c.Log.ErrorContext(ctx, "cache put failed",
				"tree_size", b.Size(), "entries", len(p.Entries()), "err", err)
			l.m.CachePutErrors.Inc()
		}
		// Checkpoint on every put to avoid latency spikes and limit WAL size.
		//
		// We are the only writer, so wal_checkpoint(RESTART) only needs to wait
		// until already in-flight readers move off the WAL (while new readers go
		// directly to the db).
		//
		// On ZFS, with synchronous=OFF, this is especially cheap.
		l.cacheCheckpoint(ctx)
		b.Phase("cache")
		return nil
	})
	p.Done(first, timestamp, err)

	// Non-fatal errors are delivered to the requests waiting on this pool, but
	// do not break the sequencer loop.
	if errors.Is(err, tilelog.ErrFatal) {
		return err
	}
	return nil
}

// stageNamesTile stages the names tile of the data tile at the right edge of
// the batch.
func (l *Log) stageNamesTile(ctx context.Context, b *tilelog.Batch, namesTile []byte) error {
	tile := tlog.TileForIndex(sunlight.TileHeight, tlog.StoredHashIndex(0, b.Size()-1))
	tile.L = -2
	gzipSize, err := b.Upload(sunlight.TilePath(tile), namesTile, optsNamesTile)
	if err != nil {
		return fmtErrorf("couldn't compress names tile: %w", err)
	}
	l.c.Log.DebugContext(ctx, "staging names tile", "tree_size", b.Size(),
		"tile", tile, "size", len(namesTile), "gzip_size", gzipSize)
	l.m.SeqNamesTileSize.Observe(float64(len(namesTile)))
	l.m.SeqNamesTileGzipSize.Observe(float64(gzipSize))
	return nil
}

var testingOnlyPauseSequencing func()
var testingOnlyPauseAddLeafToPool func()
var testingOnlyPoolSwapped func()

// namesTileLine returns the line of a names tile for e.
//
// Readers find the entries of a names tile by position, so every entry has a
// line. If its names can't be extracted, the line only has the timestamp, and
// the failure is logged at the given level.
func namesTileLine(ctx context.Context, log *slog.Logger, level slog.Level, e *sunlight.LogEntry) []byte {
	te, err := e.TrimmedEntry()
	if err != nil {
		log.Log(ctx, level, "failed to trim entry", "index", e.LeafIndex, "err", err)
		te = &sunlight.TrimmedEntry{Timestamp: e.Timestamp}
	}
	line, err := json.Marshal(te)
	if err != nil {
		log.ErrorContext(ctx, "failed to encode entry for names tile", "index", e.LeafIndex, "err", err)
		line = fmt.Appendf(nil, `{"Timestamp":%d}`, e.Timestamp)
	}
	return append(line, '\n')
}

// signTreeHead signs the tree and returns a c2sp.org/checkpoint.
func signTreeHead(c *Config, tree tlog.Tree, timestamp int64) (checkpoint []byte, err error) {
	// digitally-signed struct {
	//     Version version;
	//     SignatureType signature_type = tree_hash;
	//     uint64 timestamp;
	//     uint64 tree_size;
	//     opaque sha256_root_hash[32];
	// } TreeHeadSignature;
	var b cryptobyte.Builder
	b.AddUint8(0 /* version = v1 */)
	b.AddUint8(1 /* signature_type = tree_hash */)
	b.AddUint64(uint64(timestamp))
	b.AddUint64(uint64(tree.N))
	b.AddBytes(tree.Hash[:])
	sthBytes, err := b.Bytes()
	if err != nil {
		return nil, fmtErrorf("couldn't serialize STH signature input: %w", err)
	}

	// We compute the signature here and inject it in a fixed note.Signer to
	// avoid a risky serialize-deserialize loop, and to control the timestamp.

	treeHeadSignature, err := digitallySign(c.Key, sthBytes)
	if err != nil {
		return nil, fmtErrorf("couldn't produce signature: %w", err)
	}
	rs, err := sunlight.NewRFC6962InjectedSigner(c.Name, c.Key.Public(), treeHeadSignature, timestamp)
	if err != nil {
		return nil, fmtErrorf("couldn't encode RFC6962NoteSignature: %w", err)
	}

	ws, err := torchwood.NewCosignatureSigner(c.Name, c.WitnessKey)
	if err != nil {
		return nil, fmtErrorf("couldn't construct ML-DSA signer: %w", err)
	}

	signers := []note.Signer{rs, ws}
	// Randomize the order to enforce forward-compatible client behavior.
	mathrand.Shuffle(len(signers), func(i, j int) { signers[i], signers[j] = signers[j], signers[i] })

	signedNote, err := note.Sign(&note.Note{
		Text: sunlight.FormatCheckpoint(sunlight.Checkpoint{
			Origin: c.Name,
			Tree:   tlog.Tree{N: tree.N, Hash: tree.Hash},
		}),
		UnverifiedSigs: greaseSignatures(c.Name),
	}, signers...)
	if err != nil {
		return nil, fmtErrorf("couldn't sign note: %w", err)
	}
	return signedNote, nil
}

// digitallySign produces an encoded digitally-signed signature.
//
// We use deterministic RFC 6979 ECDSA signatures so that when fetching a
// previous SCT's timestamp and index from the deduplication cache, the new SCT
// we produce is identical.
func digitallySign(k *ecdsa.PrivateKey, msg []byte) ([]byte, error) {
	h := sha256.Sum256(msg)
	sig, err := k.Sign(nil, h[:], crypto.SHA256)
	if err != nil {
		return nil, err
	}
	var b cryptobyte.Builder
	b.AddUint8(4 /* hash = sha256 */)
	b.AddUint8(3 /* signature = ecdsa */)
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddBytes(sig)
	})
	return b.Bytes()
}

// greaseSignatures produces unverifiable but otherwise correct signatures.
// Clients MUST ignore unknown signatures, and including some "grease" ones
// ensures they do.
func greaseSignatures(name string) []note.Signature {
	g1 := make([]byte, 5+mathrand.IntN(100))
	rand.Read(g1)
	g2 := make([]byte, 5+mathrand.IntN(100))
	h := sha256.Sum256(append([]byte("grease\n"), byte(mathrand.IntN(100))))
	copy(g2[:4], h[:])
	rand.Read(g2[4:])
	signatures := []note.Signature{
		{Name: "grease.invalid", Hash: binary.BigEndian.Uint32(g1), Base64: base64.StdEncoding.EncodeToString(g1)},
		{Name: name, Hash: binary.BigEndian.Uint32(g2), Base64: base64.StdEncoding.EncodeToString(g2)},
	}
	mathrand.Shuffle(len(signatures), func(i, j int) { signatures[i], signatures[j] = signatures[j], signatures[i] })
	return signatures
}
