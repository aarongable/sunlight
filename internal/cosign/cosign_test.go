package cosign_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/sunlight/internal/cosign"
	"filippo.io/sunlight/internal/ctlog"
	"filippo.io/sunlight/internal/pqooc"
	"filippo.io/sunlight/internal/witness"
	"filippo.io/torchwood"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

const testOrigin = "oid/1.3.6.1.4.1.32473.1.0.1"

func fatalIfErr(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// testLog is an in-memory log that serves its tiles.
type testLog struct {
	signer  *torchwood.CosignatureSigner
	entries [][]byte
	hashes  []tlog.Hash
}

func newTestLog(t testing.TB) *testLog {
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	fatalIfErr(t, err)
	signer, err := torchwood.NewCosignatureSigner("oid/1.3.6.1.4.1.32473.1", key)
	fatalIfErr(t, err)
	return &testLog{signer: signer}
}

func (l *testLog) ReadHashes(indexes []int64) ([]tlog.Hash, error) {
	hashes := make([]tlog.Hash, len(indexes))
	for i, index := range indexes {
		hashes[i] = l.hashes[index]
	}
	return hashes, nil
}

func (l *testLog) grow(t testing.TB, n int) {
	for range n {
		entry := fmt.Appendf(nil, "entry %d", len(l.entries))
		hashes, err := tlog.StoredHashes(int64(len(l.entries)), entry, l)
		fatalIfErr(t, err)
		l.hashes = append(l.hashes, hashes...)
		l.entries = append(l.entries, entry)
	}
}

func (l *testLog) ReadTiles(ctx context.Context, tiles []tlog.Tile) (data [][]byte, err error) {
	for _, tile := range tiles {
		var b []byte
		if tile.L == -1 {
			start := tile.N * torchwood.TileWidth
			for _, e := range l.entries[start : start+int64(tile.W)] {
				b, err = torchwood.AppendTileEntry(b, e)
			}
		} else {
			b, err = tlog.ReadTileData(tile, l)
		}
		if err != nil {
			return nil, err
		}
		data = append(data, b)
	}
	return data, nil
}

func (l *testLog) SaveTiles(tiles []tlog.Tile, data [][]byte) {}

func (l *testLog) ReadEndpoint(ctx context.Context, path string) ([]byte, error) {
	return nil, errors.ErrUnsupported
}

// checkpoint returns the signed checkpoint of the log, and the subtrees that
// cover what was added to it since it had the given size.
func (l *testLog) checkpoint(t testing.TB, oldSize int64) ([]byte, []cosign.Subtree) {
	n := int64(len(l.entries))
	hash, err := tlog.TreeHash(n, l)
	fatalIfErr(t, err)
	checkpoint, err := note.Sign(&note.Note{Text: torchwood.Checkpoint{
		Origin: testOrigin, Tree: tlog.Tree{N: n, Hash: hash}}.String()}, l.signer)
	fatalIfErr(t, err)
	start, mid, err := torchwood.CoverInterval(oldSize, n)
	fatalIfErr(t, err)
	var subtrees []cosign.Subtree
	for _, s := range []cosign.Subtree{{Start: start, End: mid}, {Start: mid, End: n}} {
		if s.Start == s.End {
			continue
		}
		s.Hash, err = torchwood.SubtreeHash(s.Start, s.End, l)
		fatalIfErr(t, err)
		subtrees = append(subtrees, s)
	}
	return checkpoint, subtrees
}

type memBackend struct {
	mu sync.Mutex
	m  map[string][]byte
}

func (b *memBackend) Upload(ctx context.Context, key string, data []byte, opts *ctlog.UploadOptions) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.m[key] = bytes.Clone(data)
	return nil
}

func (b *memBackend) Fetch(ctx context.Context, key string) ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	data, ok := b.m[key]
	if !ok {
		return nil, fmt.Errorf("key %q not found", key)
	}
	return data, nil
}

func (b *memBackend) Discard(ctx context.Context, key string) error { return nil }

func (b *memBackend) Metrics() []prometheus.Collector { return nil }

type memLockBackend struct {
	mu sync.Mutex
	m  map[[sha256.Size]byte][]byte
}

type memCheckpoint struct {
	logID [sha256.Size]byte
	data  []byte
}

func (c *memCheckpoint) Bytes() []byte { return c.data }

func (b *memLockBackend) Fetch(ctx context.Context, logID [sha256.Size]byte) (ctlog.LockedCheckpoint, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	data, ok := b.m[logID]
	if !ok {
		return nil, ctlog.ErrLogNotFound
	}
	return &memCheckpoint{logID, data}, nil
}

func (b *memLockBackend) Replace(ctx context.Context, old ctlog.LockedCheckpoint, new []byte) (ctlog.LockedCheckpoint, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	o := old.(*memCheckpoint)
	if !bytes.Equal(b.m[o.logID], o.data) {
		return nil, errors.New("checkpoint changed")
	}
	b.m[o.logID] = bytes.Clone(new)
	return &memCheckpoint{o.logID, new}, nil
}

func (b *memLockBackend) Create(ctx context.Context, logID [sha256.Size]byte, new []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.m[logID]; ok {
		return errors.New("checkpoint exists")
	}
	b.m[logID] = bytes.Clone(new)
	return nil
}

// testMirror is a Sunlight witness that mirrors the test log.
type testMirror struct {
	cosign.Mirror
	backend *memBackend
	server  *httptest.Server
}

func newTestMirror(t testing.TB, l *testLog, id string) *testMirror {
	_, ed25519Key, err := ed25519.GenerateKey(nil)
	fatalIfErr(t, err)
	witnessKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	fatalIfErr(t, err)
	mirrorKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	fatalIfErr(t, err)
	mirrorID, err := pqooc.ParseTrustAnchorID(id)
	fatalIfErr(t, err)
	backend := &memBackend{m: make(map[string][]byte)}
	w, err := witness.NewWitness(t.Context(), &witness.Config{
		Name:       "example.com/witness/" + id,
		KeyEd25519: ed25519Key,
		KeyMLDSA44: witnessKey,
		MirrorName: mirrorID.Name(),
		KeyMirror:  mirrorKey,
		Backend:    backend,
		Lock:       &memLockBackend{m: make(map[[sha256.Size]byte][]byte)},
		Log:        slog.New(slog.DiscardHandler),
	})
	fatalIfErr(t, err)
	list := filepath.Join(t.TempDir(), "logs")
	fatalIfErr(t, os.WriteFile(list, fmt.Appendf(nil, "logs/v0\nvkey %s\norigin %s\n",
		l.signer.Verifier(), testOrigin), 0o644))
	fatalIfErr(t, w.PullLogList(t.Context(), list, true))
	server := httptest.NewServer(w.Handler())
	t.Cleanup(server.Close)
	return &testMirror{
		Mirror:  cosign.Mirror{ID: mirrorID, Key: mirrorKey.PublicKey(), SubmissionPrefix: server.URL + "/"},
		backend: backend, server: server,
	}
}

// waitForSize waits for the mirror checkpoint to be of the given size.
func (m *testMirror) waitForSize(t testing.TB, size int64) {
	t.Helper()
	var c torchwood.Checkpoint
	for range 500 {
		b, err := m.backend.Fetch(t.Context(), "mirror/"+witness.OriginHash(testOrigin)+"/checkpoint")
		if err == nil {
			text, _, _ := strings.Cut(string(b), "\n\n")
			c, err = torchwood.ParseCheckpoint(text + "\n")
			fatalIfErr(t, err)
			if c.N == size {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("mirror %s is at size %d, not %d", m.ID, c.N, size)
}

func TestCosign(t *testing.T) {
	l := newTestLog(t)
	m1 := newTestMirror(t, l, "32473.3")
	ms := cosign.NewMirrors(testOrigin, slog.New(slog.DiscardHandler))
	fatalIfErr(t, ms.Set([]cosign.Mirror{m1.Mirror}))

	// Sizes that leave a partial tile, cross tiles, and need more than one
	// request to upload.
	var size int64
	for _, n := range []int{1, 4, 300, 1, 9000, 207} {
		l.grow(t, n)
		checkpoint, subtrees := l.checkpoint(t, size)
		size += int64(n)
		m, sigs, err := ms.Cosign(t.Context(), checkpoint, l, subtrees)
		fatalIfErr(t, err)
		if !bytes.Equal(m.ID, m1.ID) || len(sigs) != len(subtrees) {
			t.Fatalf("Cosign() = %s, %d signatures", m.ID, len(sigs))
		}
		v, err := torchwood.NewCosignatureVerifierFromKey(m.ID.Name(), m.Key)
		fatalIfErr(t, err)
		for i, s := range subtrees {
			if !v.VerifySubtreeRaw(testOrigin, s.Start, s.End, s.Hash, sigs[i]) {
				t.Errorf("invalid signature of subtree [%d, %d)", s.Start, s.End)
			}
		}
		m1.waitForSize(t, size)
	}

	// A new mirror gets the whole log. A mirror that is submit-only or down
	// is not waited for.
	m2 := newTestMirror(t, l, "32473.4")
	m2.SubmitOnly = true
	m3 := newTestMirror(t, l, "32473.5")
	m3.server.Close()
	fatalIfErr(t, ms.Set([]cosign.Mirror{m3.Mirror, m2.Mirror, m1.Mirror}))
	l.grow(t, 3)
	checkpoint, subtrees := l.checkpoint(t, size)
	size += 3
	m, _, err := ms.Cosign(t.Context(), checkpoint, l, subtrees)
	fatalIfErr(t, err)
	if !bytes.Equal(m.ID, m1.ID) {
		t.Errorf("Cosign() = %s", m.ID)
	}
	m1.waitForSize(t, size)
	m2.waitForSize(t, size)

	// A mirror that doesn't know the log is ahead of where the log thinks it
	// is: it's told the size the mirror has, and catches up from there.
	ms = cosign.NewMirrors(testOrigin, slog.New(slog.DiscardHandler))
	fatalIfErr(t, ms.Set([]cosign.Mirror{m1.Mirror}))
	l.grow(t, 2)
	checkpoint, subtrees = l.checkpoint(t, size)
	size += 2
	_, _, err = ms.Cosign(t.Context(), checkpoint, l, subtrees)
	fatalIfErr(t, err)
	m1.waitForSize(t, size)

	// No mirror that can cosign.
	fatalIfErr(t, ms.Set([]cosign.Mirror{m3.Mirror, m2.Mirror}))
	if _, _, err := ms.Cosign(t.Context(), checkpoint, l, subtrees); err == nil {
		t.Error("Cosign() succeeded without a mirror")
	}
	m2.waitForSize(t, size)
}

// gatedLog is a testLog with tiles that can't be read until gate is closed.
type gatedLog struct {
	*testLog
	gate chan struct{}
}

func (l gatedLog) ReadTiles(ctx context.Context, tiles []tlog.Tile) ([][]byte, error) {
	<-l.gate
	return l.testLog.ReadTiles(ctx, tiles)
}

func TestCosignBusy(t *testing.T) {
	l := newTestLog(t)
	m1 := newTestMirror(t, l, "32473.3")
	ms := cosign.NewMirrors(testOrigin, slog.New(slog.DiscardHandler))
	fatalIfErr(t, ms.Set([]cosign.Mirror{m1.Mirror}))

	// A mirror that is still busy with a checkpoint gets the next one, and
	// cosigns it, when it is done.
	l.grow(t, 3)
	checkpoint, subtrees := l.checkpoint(t, 0)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	gate := make(chan struct{})
	if _, _, err := ms.Cosign(ctx, checkpoint, gatedLog{l, gate}, subtrees); err == nil {
		t.Fatal("Cosign() succeeded with a canceled context")
	}
	l.grow(t, 2)
	checkpoint, subtrees = l.checkpoint(t, 3)
	time.AfterFunc(100*time.Millisecond, func() { close(gate) })
	_, sigs, err := ms.Cosign(t.Context(), checkpoint, l, subtrees)
	fatalIfErr(t, err)
	if len(sigs) != len(subtrees) {
		t.Errorf("Cosign() = %d signatures", len(sigs))
	}
	m1.waitForSize(t, 5)
}

func TestParseMirrors(t *testing.T) {
	var keys []byte
	var hashes []string
	for range 3 {
		key, err := mldsa.GenerateKey(mldsa.MLDSA44())
		fatalIfErr(t, err)
		der, err := x509.MarshalPKIXPublicKey(key.PublicKey())
		fatalIfErr(t, err)
		keys = append(keys, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})...)
		h := sha256.Sum256(der)
		hashes = append(hashes, hex.EncodeToString(h[:]))
	}
	mirror := func(id, realm, state string, key int) string {
		return fmt.Sprintf(`{"base_id": %q, "realm": %q, "key_sha256": %q,
			"operator_history": [{"name": "Mirror Operator"}],
			"submission_prefix": "https://mirror.example/%s", "state_history": [
			{"state": "REMOVED", "state_start": "2999-01-01T00:00:00Z"},
			{"state": %q, "state_start": "2026-01-01T00:00:00Z"},
			{"state": "CANDIDATE", "state_start": "2025-01-01T00:00:00Z"}]}`, id, realm, hashes[key], id, state)
	}
	list := fmt.Appendf(nil, `{"issuers": [
		{"base_id": "32473.1", "realm": "PUBLICLY_TRUSTED",
			"operator_history": [{"name": "CA Operator"}, {"name": "Mirror Operator"}]},
		{"base_id": "32473.2", "realm": "UNTRUSTED_VALIDATION_ONLY",
			"operator_history": [{"name": "Mirror Operator"}]}],
		"mirrors": [%s, %s, %s, %s]}`,
		mirror("32473.3", "PUBLICLY_TRUSTED", "USABLE", 0),
		mirror("32473.4", "PUBLICLY_TRUSTED", "QUALIFIED", 1),
		mirror("32473.5", "PUBLICLY_TRUSTED", "FROZEN", 2),
		mirror("32473.6", "UNTRUSTED_VALIDATION_ONLY", "USABLE", 2))

	ca, _ := pqooc.ParseTrustAnchorID("32473.1")
	mirrors, err := cosign.ParseMirrors(list, keys, ca)
	fatalIfErr(t, err)
	var got []string
	for _, m := range mirrors {
		got = append(got, fmt.Sprintf("%s %s %v", m.ID, m.SubmissionPrefix, m.SubmitOnly))
	}
	want := "32473.3 https://mirror.example/32473.3 false, 32473.4 https://mirror.example/32473.4 true"
	if strings.Join(got, ", ") != want {
		t.Errorf("ParseMirrors() = %q, want %q", got, want)
	}

	// A Usable mirror with the operator of the CA is submit-only.
	ca, _ = pqooc.ParseTrustAnchorID("32473.2")
	if mirrors, err := cosign.ParseMirrors(list, keys, ca); err != nil || len(mirrors) != 1 ||
		mirrors[0].ID.String() != "32473.6" || !mirrors[0].SubmitOnly {
		t.Errorf("ParseMirrors() = %v, %v", mirrors, err)
	}
	if _, err := cosign.ParseMirrors(list, keys[:len(keys)/2], ca); err == nil {
		t.Error("ParseMirrors() succeeded without the key of a mirror")
	}
	ca, _ = pqooc.ParseTrustAnchorID("32473.9")
	if _, err := cosign.ParseMirrors(list, keys, ca); err == nil {
		t.Error("ParseMirrors() succeeded for a CA that is not in the list")
	}
}
