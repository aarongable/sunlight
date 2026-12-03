// Package mtclog implements the issuance logs of a Post-Quantum Opt-Out
// Certificate authority.
//
// An issuance log is a c2sp.org/mtc-tlog log. Its entries are the certificates
// issued for the precertificates submitted to add-pre-chain, with the CA of
// the log as their issuer. Once a pool is sequenced, the CA and a mirror sign
// the two subtrees that cover it, and the response to each submission, in
// place of an SCT, is the proof that its entry is in one of them.
//
// Entries are not deduplicated, because the proof of an entry is not stored.
package mtclog

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"math/big"
	"net/http"
	"time"

	"filippo.io/sunlight/chain"
	"filippo.io/sunlight/internal/cosign"
	"filippo.io/sunlight/internal/pqooc"
	"filippo.io/sunlight/internal/tilelog"
	"filippo.io/torchwood"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

type Config struct {
	// CA is the trust anchor ID of the CA, and LogNumber is the number of the
	// log among its logs. The origin of the log is CA.LogOrigin(LogNumber).
	CA        pqooc.TrustAnchorID
	LogNumber uint16

	// Key is the ML-DSA-44 key of the CA, which is the cosigner of its logs.
	Key crypto.Signer

	// Mirrors are the mirrors of the log.
	Mirrors *cosign.Mirrors

	PoolSize int

	Backend tilelog.Backend
	Lock    tilelog.LockBackend
	Log     *slog.Logger

	// BlockedSPKIs are SHA-256 hashes of SubjectPublicKeyInfo values. Chains
	// that include a certificate with one of these keys, including the root,
	// are rejected.
	BlockedSPKIs [][32]byte
}

type Log struct {
	c      *Config
	origin string
	signer *torchwood.CosignatureSigner
	keyID  [sha256.Size]byte
	m      metrics

	// tree is owned by sequence.
	tree  *tilelog.Tree
	pools *tilelog.Pools[*entry]
	roots *tilelog.Roots
}

// format is the [tilelog.Format] of an issuance log.
type format struct {
	origin string
	signer *torchwood.CosignatureSigner
}

func (f format) TilePath(t tlog.Tile) string { return torchwood.TilePath(t) }

func (f format) ReadEntry(tile []byte) (record, rest []byte, err error) {
	return torchwood.ReadTileEntry(tile)
}

// SignCheckpoint ignores the timestamp, because the timestamp of a
// cosignature is the time it is made.
func (f format) SignCheckpoint(tree tlog.Tree, _ int64) ([]byte, error) {
	return note.Sign(&note.Note{
		Text: torchwood.Checkpoint{Origin: f.origin, Tree: tree}.String(),
	}, f.signer)
}

func (f format) OpenCheckpoint(b []byte) (tlog.Tree, int64, error) {
	n, err := note.Open(b, note.VerifierList(f.signer.Verifier()))
	if err != nil {
		return tlog.Tree{}, 0, fmt.Errorf("couldn't verify checkpoint signature: %w", err)
	}
	timestamp, err := torchwood.CosignatureTimestamp(n.Sigs[0])
	if err != nil {
		return tlog.Tree{}, 0, fmt.Errorf("couldn't extract timestamp: %w", err)
	}
	c, err := torchwood.ParseCheckpoint(n.Text)
	if err != nil {
		return tlog.Tree{}, 0, fmt.Errorf("couldn't parse checkpoint: %w", err)
	}
	if now := time.Now().Unix(); now < timestamp {
		return tlog.Tree{}, 0, fmt.Errorf("current time %d is before checkpoint time %d", now, timestamp)
	}
	if c.Origin != f.origin {
		return tlog.Tree{}, 0, fmt.Errorf("checkpoint name is %q, not %q", c.Origin, f.origin)
	}
	if c.Extension != "" {
		return tlog.Tree{}, 0, fmt.Errorf("unexpected checkpoint extension %q", c.Extension)
	}
	return c.Tree, timestamp * 1000, nil
}

func treeConfig(c *Config) (*tilelog.Config, format, error) {
	f := format{origin: c.CA.LogOrigin(c.LogNumber)}
	var err error
	f.signer, err = torchwood.NewCosignatureSigner(c.CA.Name(), c.Key)
	if err != nil {
		return nil, f, fmt.Errorf("couldn't construct CA cosigner: %w", err)
	}
	// The logs of a CA share its key, so the ID is derived from the origin.
	// NULL separates it from the IDs of Static CT logs and witnesses.
	h := sha256.New()
	h.Write(asn1.NullBytes)
	h.Write([]byte("issuance log\n"))
	h.Write([]byte(f.origin))
	return &tilelog.Config{
		ID:      [sha256.Size]byte(h.Sum(nil)),
		Format:  f,
		Backend: c.Backend,
		Lock:    c.Lock,
		Log:     c.Log,
	}, f, nil
}

func CreateLog(ctx context.Context, config *Config) error {
	c, _, err := treeConfig(config)
	if err != nil {
		return err
	}
	return tilelog.Create(ctx, c, time.Now().UnixMilli())
}

func LoadLog(ctx context.Context, config *Config) (*Log, error) {
	c, f, err := treeConfig(config)
	if err != nil {
		return nil, err
	}
	tree, err := tilelog.Load(ctx, c)
	if err != nil {
		return nil, err
	}
	roots, err := tilelog.LoadRoots(ctx, config.Backend, config.Log)
	if err != nil {
		return nil, err
	}
	spki, err := x509.MarshalPKIXPublicKey(config.Key.Public())
	if err != nil {
		return nil, fmt.Errorf("couldn't marshal public key: %w", err)
	}
	head, timestamp := tree.Head()
	config.Log.InfoContext(ctx, "loaded log", "origin", f.origin, "size", head.N, "timestamp", timestamp)
	return &Log{
		c:      config,
		origin: f.origin,
		signer: f.signer,
		keyID:  sha256.Sum256(spki),
		m:      initMetrics(),
		tree:   tree,
		pools:  tilelog.NewPools[*entry](),
		roots:  roots,
	}, nil
}

// Signer returns the cosigner of the CA.
func (l *Log) Signer() *torchwood.CosignatureSigner { return l.signer }

func (l *Log) RootsPEM() []byte { return l.roots.PEM() }

func (l *Log) SetRootsFromPEM(ctx context.Context, pemBytes []byte) error {
	return l.roots.SetFromPEM(ctx, pemBytes)
}

type metrics struct {
	ReqCount    *prometheus.CounterVec
	ReqDuration *prometheus.SummaryVec
}

func initMetrics() metrics {
	return metrics{
		ReqCount: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "http_requests_total",
				Help: "HTTP requests served, by endpoint and response code.",
			},
			[]string{"endpoint", "code"},
		),
		ReqDuration: prometheus.NewSummaryVec(
			prometheus.SummaryOpts{
				Name:       "http_request_duration_seconds",
				Help:       "HTTP request serving latencies in seconds, by endpoint.",
				Objectives: map[float64]float64{0.5: 0.05, 0.75: 0.025, 0.9: 0.01, 0.99: 0.001},
				MaxAge:     1 * time.Minute,
				AgeBuckets: 6,
			},
			[]string{"endpoint"},
		),
	}
}

func (l *Log) Metrics() []prometheus.Collector {
	return append([]prometheus.Collector{l.m.ReqCount, l.m.ReqDuration}, l.tree.Metrics()...)
}

func (l *Log) Handler() http.Handler {
	instrument := func(endpoint string, f http.HandlerFunc) http.Handler {
		labels := prometheus.Labels{"endpoint": endpoint}
		h := promhttp.InstrumentHandlerCounter(l.m.ReqCount.MustCurryWith(labels), f)
		return promhttp.InstrumentHandlerDuration(l.m.ReqDuration.MustCurryWith(labels), h)
	}
	mux := http.NewServeMux()
	mux.Handle("POST /ct/v1/add-pre-chain", instrument("add-pre-chain", l.addPreChain))
	mux.Handle("GET /ct/v1/get-roots", instrument("get-roots", l.getRoots))
	return http.MaxBytesHandler(mux, 128*1024)
}

func (l *Log) getRoots(rw http.ResponseWriter, r *http.Request) {
	rw.Header().Set("Content-Type", "application/json")
	if _, err := rw.Write(l.roots.JSON()); err != nil {
		l.c.Log.DebugContext(r.Context(), "failed to write get-roots response", "err", err)
	}
}

func (l *Log) addPreChain(rw http.ResponseWriter, r *http.Request) {
	rsp, code, err := l.issue(r.Context(), r.Body)
	if err != nil {
		// If the client went away before a response could be served, log a
		// non-standard status code to distinguish it from server errors.
		if errors.Is(err, context.Canceled) && r.Context().Err() == context.Canceled {
			code = 499
		}
		l.c.Log.DebugContext(r.Context(), "add-pre-chain error", "code", code, "err", err)
		http.Error(rw, err.Error(), code)
		return
	}

	rw.Header().Set("Content-Type", "application/json")
	if _, err := rw.Write(rsp); err != nil {
		l.c.Log.DebugContext(r.Context(), "failed to write add-pre-chain response", "err", err)
	}
}

func (l *Log) issue(ctx context.Context, reqBody io.Reader) (response []byte, code int, err error) {
	body, err := io.ReadAll(reqBody)
	if err != nil {
		if errors.As(err, new(*http.MaxBytesError)) {
			return nil, http.StatusRequestEntityTooLarge, errors.New("request body too large")
		}
		return nil, 499, fmt.Errorf("failed to read body: %w", err)
	}
	var req struct {
		Chain [][]byte
	}
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, http.StatusBadRequest, fmt.Errorf("failed to parse request: %w", err)
	}
	if len(req.Chain) == 0 {
		return nil, http.StatusBadRequest, errors.New("empty chain")
	}

	verifier := &chain.Verifier{
		Roots:       l.roots.Pool(),
		ExtKeyUsage: chain.ServerAuth,
		BlockedKeys: l.c.BlockedSPKIs,
	}
	verified, err := verifier.Verify(req.Chain, true)
	if err != nil {
		return nil, http.StatusBadRequest, fmt.Errorf("invalid chain: %w", err)
	}
	e, err := l.newEntry(verified)
	if err != nil {
		return nil, http.StatusBadRequest, fmt.Errorf("invalid precertificate: %w", err)
	}

	p, leave, err := l.pools.Enter(ctx, false)
	if err == tilelog.ErrTimeout {
		return nil, http.StatusServiceUnavailable, err
	} else if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	if err := p.Err(); err != nil {
		leave()
		return nil, http.StatusInternalServerError, err
	}
	wait := p.Add(e, l.c.PoolSize, false)
	leave()

	index, timestamp, err := wait(ctx)
	if err == tilelog.ErrPoolFull {
		return nil, http.StatusServiceUnavailable, err
	} else if err != nil {
		return nil, http.StatusInternalServerError, fmt.Errorf("failed to sequence leaf: %w", err)
	}

	rsp, err := l.response(e, index, timestamp)
	if err != nil {
		l.c.Log.ErrorContext(ctx, "failed to encode response", "err", err, "body", body)
		return nil, http.StatusInternalServerError, fmt.Errorf("failed to encode response: %w", err)
	}
	return rsp, http.StatusOK, nil
}

const day = 24 * time.Hour

// maxValidity returns the maximum validity period of a certificate with a
// notBefore of t, according to Section 6.3.2 of the Baseline Requirements. The
// period includes both notBefore and notAfter.
func maxValidity(t time.Time) time.Duration {
	switch {
	case !t.Before(time.Date(2029, time.March, 15, 0, 0, 0, 0, time.UTC)):
		return 47 * day
	case !t.Before(time.Date(2027, time.March, 15, 0, 0, 0, 0, time.UTC)):
		return 100 * day
	default:
		return 200 * day
	}
}

type entry struct {
	alt   *pqooc.Alternate
	entry []byte

	// proof is set by sequence before the pool is done.
	proof *pqooc.Proof
}

// newEntry returns the certificate to issue for a precertificate, and its log
// entry.
func (l *Log) newEntry(v *chain.Verified) (*entry, error) {
	// The key of a CA certificate could issue more certificates under this
	// CA, outside of the log and without a post-quantum signature.
	leaf, err := x509.ParseCertificate(v.Chain[0])
	if err != nil {
		return nil, err
	}
	if leaf.IsCA || leaf.KeyUsage&x509.KeyUsageCertSign != 0 {
		return nil, errors.New("CA certificates are not accepted")
	}

	// Old entries can be pruned from the log once they have all expired, which
	// is predictable if they were issued around their notBefore (Baseline
	// Requirements, Section 7.1.2.7) and their validity period is limited.
	if d := time.Since(v.NotBefore); d < -2*day || d >= 2*day {
		return nil, errors.New("notBefore is not within 48 hours of the current time")
	}
	if limit := maxValidity(v.NotBefore); v.NotAfter.Sub(v.NotBefore) > limit-time.Second {
		return nil, fmt.Errorf("valid for more than %d days", limit/day)
	}

	alt, err := pqooc.NewAlternate(v.TBSCertificate, l.c.CA.DistinguishedName(), pqooc.SignatureAlgorithm)
	if err != nil {
		return nil, err
	}
	// The log entry is the same for every serial number, which is only known
	// once the entry is sequenced.
	e, err := pqooc.LogEntry(alt.TBSCertificate(new(big.Int)))
	if err != nil {
		return nil, err
	}
	if len(e) > math.MaxUint16 {
		return nil, errors.New("log entry is too large")
	}
	return &entry{alt: alt, entry: e}, nil
}

// response returns the add-pre-chain response for a sequenced entry.
//
// The response is shaped like an SCT, so that the submitter can handle it like
// one, but what's in place of the signature is the TransItem that goes in the
// SignedCertificateTimestampList of the final certificate.
func (l *Log) response(e *entry, index, timestamp int64) ([]byte, error) {
	proof, err := e.proof.Marshal()
	if err != nil {
		return nil, err
	}
	item, err := pqooc.TransItem(e.alt.IssuerInfo(pqooc.SerialNumber(l.c.LogNumber, index), proof))
	if err != nil {
		return nil, err
	}
	var signature cryptobyte.Builder
	signature.AddUint16(0x0904 /* the TLS SignatureScheme of ML-DSA-44 */)
	signature.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddBytes(item)
	})
	sctSignature, err := signature.Bytes()
	if err != nil {
		return nil, err
	}
	return json.Marshal(struct {
		SCTVersion uint8  `json:"sct_version"`
		ID         []byte `json:"id"`
		Timestamp  int64  `json:"timestamp"`
		Extensions []byte `json:"extensions"`
		Signature  []byte `json:"signature"`
	}{
		SCTVersion: 0, // v1
		ID:         l.keyID[:],
		Timestamp:  timestamp,
		Extensions: []byte{},
		Signature:  sctSignature,
	})
}

func (l *Log) RunSequencer(ctx context.Context, period time.Duration) error {
	return l.pools.Run(ctx, period, l.sequence)
}

func (l *Log) sequence(ctx context.Context) error {
	l.pools.Lock()
	p := l.pools.Rotate()
	l.pools.Unlock()

	timestamp := time.Now().UnixMilli()
	var first int64
	err := l.tree.Sequence(ctx, timestamp, len(p.Entries()), func(ctx context.Context, b *tilelog.Batch) error {
		first = b.Size()
		for _, e := range p.Entries() {
			tileEntry, err := torchwood.AppendTileEntry(nil, e.entry)
			if err != nil {
				return tilelog.Errorf("couldn't encode leaf %d: %w", b.Size(), err)
			}
			if err := b.Append(ctx, tileEntry, tlog.RecordHash(e.entry)); err != nil {
				return err
			}
		}
		if err := b.Commit(ctx); err != nil {
			return err
		}
		if err := b.Publish(ctx); err != nil {
			return err
		}

		// The entries are in the log, but without the signature of a mirror
		// their certificates can't be issued.
		if len(p.Entries()) > 0 {
			if err := l.cosign(ctx, b, first, p.Entries()); err != nil {
				return tilelog.Errorf("couldn't get the subtrees cosigned: %w", err)
			}
		}
		b.Phase("cosign")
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

// cosign sets the proof of each entry of a published batch: its inclusion in
// one of the two subtrees that cover the batch, which the CA and a mirror
// sign.
func (l *Log) cosign(ctx context.Context, b *tilelog.Batch, first int64, entries []*entry) error {
	start, mid, err := torchwood.CoverInterval(first, b.Size())
	if err != nil {
		return err
	}
	var subtrees []cosign.Subtree
	signatures := make(map[int64][]pqooc.Cosignature)
	for _, s := range []cosign.Subtree{{Start: start, End: mid}, {Start: mid, End: b.Size()}} {
		if s.Start == s.End {
			continue
		}
		s.Hash, err = torchwood.SubtreeHash(s.Start, s.End, b.Hashes())
		if err != nil {
			return err
		}
		sig, err := l.signer.SignSubtreeRaw(l.origin, s.Start, s.End, s.Hash)
		if err != nil {
			return err
		}
		subtrees = append(subtrees, s)
		signatures[s.Start] = []pqooc.Cosignature{{CosignerID: l.c.CA, Signature: sig}}
	}
	proofs := make([]*pqooc.Proof, 0, len(entries))
	for i := range entries {
		index := first + int64(i)
		s := subtrees[0]
		if index >= s.End {
			s = subtrees[1]
		}
		proof, err := torchwood.ProveRecordInSubtree(s.Start, s.End, index, b.Hashes())
		if err != nil {
			return err
		}
		proofs = append(proofs, &pqooc.Proof{Start: s.Start, End: s.End, InclusionProof: proof})
	}

	mirror, sigs, err := l.c.Mirrors.Cosign(ctx, b.Checkpoint(), l.tree.TileReader(), subtrees)
	if err != nil {
		return err
	}
	for i, s := range subtrees {
		signatures[s.Start] = append(signatures[s.Start],
			pqooc.Cosignature{CosignerID: mirror.ID, Signature: sigs[i]})
	}
	for i, e := range entries {
		proofs[i].Signatures = signatures[proofs[i].Start]
		e.proof = proofs[i]
	}
	return nil
}
