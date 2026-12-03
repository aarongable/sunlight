package mtclog_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"crawshaw.io/sqlite"
	"crawshaw.io/sqlite/sqlitex"
	"filippo.io/sunlight/internal/cosign"
	"filippo.io/sunlight/internal/ctlog"
	"filippo.io/sunlight/internal/mtclog"
	"filippo.io/sunlight/internal/pqooc"
	"filippo.io/sunlight/internal/tilelog"
	"filippo.io/sunlight/internal/witness"
	"filippo.io/torchwood"
	"golang.org/x/crypto/cryptobyte"
	cryptobyte_asn1 "golang.org/x/crypto/cryptobyte/asn1"
	"golang.org/x/mod/sumdb/tlog"
)

func fatalIfErr(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

const logNumber = 7

// A testLog is an issuance log with a Sunlight witness as its mirror, and the
// CA that submits precertificates to it.
type testLog struct {
	t      *testing.T
	ca     pqooc.TrustAnchorID
	origin string
	keyID  [sha256.Size]byte
	config *mtclog.Config
	dir    string
	log    *mtclog.Log
	stop   func()

	mirror  cosign.Mirror
	mirrors *cosign.Mirrors

	outerKey *ecdsa.PrivateKey
	outer    *x509.Certificate
	serial   int64
}

func newTestLog(t *testing.T) *testLog {
	tl := &testLog{t: t}
	logger := slog.New(slog.DiscardHandler)
	var err error
	tl.ca, err = pqooc.ParseTrustAnchorID("32473.1")
	fatalIfErr(t, err)
	tl.origin = tl.ca.LogOrigin(logNumber)
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	fatalIfErr(t, err)
	spki, err := x509.MarshalPKIXPublicKey(caKey.Public())
	fatalIfErr(t, err)
	tl.keyID = sha256.Sum256(spki)
	tl.mirrors = cosign.NewMirrors(tl.origin, logger)

	tl.outerKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	fatalIfErr(t, err)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Outer CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	outer, err := x509.CreateCertificate(rand.Reader, template, template, tl.outerKey.Public(), tl.outerKey)
	fatalIfErr(t, err)
	tl.outer, err = x509.ParseCertificate(outer)
	fatalIfErr(t, err)

	db := filepath.Join(t.TempDir(), "checkpoints.db")
	conn, err := sqlite.OpenConn(db, 0)
	fatalIfErr(t, err)
	fatalIfErr(t, sqlitex.ExecTransient(conn,
		"CREATE TABLE checkpoints (logID BLOB PRIMARY KEY, body BLOB NOT NULL) STRICT", nil))
	fatalIfErr(t, conn.Close())
	lock, err := ctlog.NewSQLiteBackend(t.Context(), db, logger)
	fatalIfErr(t, err)
	tl.dir = t.TempDir()
	backend, err := ctlog.NewLocalBackend(t.Context(), tl.dir, logger)
	fatalIfErr(t, err)
	tl.config = &mtclog.Config{
		CA:        tl.ca,
		LogNumber: logNumber,
		Key:       caKey,
		Mirrors:   tl.mirrors,
		Backend:   backend,
		Lock:      lock,
		Log:       logger,
	}
	fatalIfErr(t, mtclog.CreateLog(t.Context(), tl.config))
	if err := mtclog.CreateLog(t.Context(), tl.config); err != tilelog.ErrLogExists {
		t.Errorf("CreateLog() of an existing log = %v", err)
	}
	tl.reload()
	t.Cleanup(func() { tl.stop() })

	// The mirror is a Sunlight witness.
	_, ed25519Key, err := ed25519.GenerateKey(nil)
	fatalIfErr(t, err)
	witnessKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	fatalIfErr(t, err)
	mirrorKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	fatalIfErr(t, err)
	mirrorID, err := pqooc.ParseTrustAnchorID("32473.2")
	fatalIfErr(t, err)
	mirrorBackend, err := ctlog.NewLocalBackend(t.Context(), t.TempDir(), logger)
	fatalIfErr(t, err)
	w, err := witness.NewWitness(t.Context(), &witness.Config{
		Name:       "example.com/witness",
		KeyEd25519: ed25519Key,
		KeyMLDSA44: witnessKey,
		MirrorName: mirrorID.Name(),
		KeyMirror:  mirrorKey,
		Backend:    mirrorBackend,
		Lock:       lock,
		Log:        logger,
	})
	fatalIfErr(t, err)
	list := filepath.Join(t.TempDir(), "logs")
	fatalIfErr(t, os.WriteFile(list, fmt.Appendf(nil, "logs/v0\nvkey %s\norigin %s\n",
		tl.log.Signer().Verifier(), tl.origin), 0o644))
	fatalIfErr(t, w.PullLogList(t.Context(), list, true))
	server := httptest.NewServer(w.Handler())
	t.Cleanup(server.Close)
	tl.mirror = cosign.Mirror{ID: mirrorID, Key: mirrorKey.PublicKey(), SubmissionPrefix: server.URL + "/"}
	fatalIfErr(t, tl.mirrors.Set([]cosign.Mirror{tl.mirror}))
	return tl
}

// reload restarts the log, like a restart of its process would.
func (tl *testLog) reload() {
	t := tl.t
	if tl.stop != nil {
		tl.stop()
	}
	log, err := mtclog.LoadLog(t.Context(), tl.config)
	fatalIfErr(t, err)
	fatalIfErr(t, log.SetRootsFromPEM(t.Context(), pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: tl.outer.Raw,
	})))
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := log.RunSequencer(ctx, 20*time.Millisecond); !errors.Is(err, context.Canceled) {
			t.Errorf("RunSequencer() = %v", err)
		}
	}()
	tl.log, tl.stop = log, func() { cancel(); <-done }
}

var oidPoison = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 3}
var oidSCTList = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}

// certificate returns what the CA issues for a template: the precertificate
// if item is nil, or the final certificate with item as its only SCT.
func (tl *testLog) certificate(template *x509.Certificate, item []byte) []byte {
	template.ExtraExtensions = []pkix.Extension{{Id: oidPoison, Critical: true, Value: asn1.NullBytes}}
	if item != nil {
		b := &cryptobyte.Builder{}
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(item) })
		})
		list, err := asn1.Marshal(b.BytesOrPanic())
		fatalIfErr(tl.t, err)
		template.ExtraExtensions = []pkix.Extension{{Id: oidSCTList, Value: list}}
	}
	parent := *tl.outer
	parent.SubjectKeyId = nil // or the authorityKeyIdentifier comes before the subjectAltName
	der, err := x509.CreateCertificate(rand.Reader, template, &parent, tl.outerKey.Public(), tl.outerKey)
	fatalIfErr(tl.t, err)
	return der
}

func (tl *testLog) template(notBefore time.Time, validity time.Duration) *x509.Certificate {
	tl.serial++
	return &x509.Certificate{
		SerialNumber: big.NewInt(tl.serial),
		Subject:      pkix.Name{CommonName: "example.com"},
		DNSNames:     []string{"example.com"},
		NotBefore:    notBefore,
		NotAfter:     notBefore.Add(validity - time.Second),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
}

// submit sends the precertificates of the templates to the log.
func (tl *testLog) submit(endpoint string, templates ...*x509.Certificate) []*httptest.ResponseRecorder {
	t := tl.t
	responses := make([]*httptest.ResponseRecorder, len(templates))
	var wg sync.WaitGroup
	for i, template := range templates {
		body, err := json.Marshal(map[string][][]byte{"chain": {tl.certificate(template, nil), tl.outer.Raw}})
		fatalIfErr(t, err)
		responses[i] = httptest.NewRecorder()
		wg.Go(func() {
			req := httptest.NewRequestWithContext(t.Context(), "POST", "/ct/v1/"+endpoint, bytes.NewReader(body))
			tl.log.Handler().ServeHTTP(responses[i], req)
		})
	}
	wg.Wait()
	return responses
}

// issue gets the Post-Quantum Opt-Out Certificates of the templates from the
// log, verifies them like a relying party would, and returns the index of
// each in the log.
func (tl *testLog) issue(templates ...*x509.Certificate) []int64 {
	t := tl.t
	t.Helper()
	responses := tl.submit("add-pre-chain", templates...)

	checkpoint, err := tl.config.Backend.Fetch(t.Context(), "checkpoint")
	fatalIfErr(t, err)
	text, _, _ := strings.Cut(string(checkpoint), "\n\n")
	c, err := torchwood.ParseCheckpoint(text + "\n")
	fatalIfErr(t, err)
	tiles, err := torchwood.NewTileFS(os.DirFS(tl.dir))
	fatalIfErr(t, err)
	hashes := torchwood.TileHashReaderWithContext(t.Context(), c.Tree, tiles)
	ca := tl.log.Signer().Verifier()
	mirror, err := torchwood.NewCosignatureVerifierFromKey(tl.mirror.ID.Name(), tl.mirror.Key)
	fatalIfErr(t, err)

	var indexes []int64
	for i, rr := range responses {
		if rr.Code != http.StatusOK {
			t.Fatalf("add-pre-chain: status %d: %s", rr.Code, rr.Body)
		}
		var sct struct {
			Version    uint8  `json:"sct_version"`
			ID         []byte `json:"id"`
			Timestamp  int64  `json:"timestamp"`
			Extensions []byte `json:"extensions"`
			Signature  []byte `json:"signature"`
		}
		fatalIfErr(t, json.Unmarshal(rr.Body.Bytes(), &sct))
		if sct.Version != 0 || !bytes.Equal(sct.ID, tl.keyID[:]) || sct.Timestamp == 0 || len(sct.Extensions) != 0 {
			t.Fatalf("add-pre-chain response is %+v", sct)
		}
		var scheme uint16
		var item cryptobyte.String
		if s := cryptobyte.String(sct.Signature); !s.ReadUint16(&scheme) || scheme != 0x0904 ||
			!s.ReadUint16LengthPrefixed(&item) || !s.Empty() {
			t.Fatalf("malformed signature: %x", sct.Signature)
		}

		final := tl.certificate(templates[i], item)
		alternates, err := pqooc.Reconstruct(final)
		if err != nil || len(alternates) != 1 {
			t.Fatalf("Reconstruct() = %x, %v", alternates, err)
		}
		var cert, tbsCertificate, tbs, signature cryptobyte.String
		serial := new(big.Int)
		if s := cryptobyte.String(alternates[0]); !s.ReadASN1(&cert, cryptobyte_asn1.SEQUENCE) ||
			!cert.ReadASN1Element(&tbsCertificate, cryptobyte_asn1.SEQUENCE) ||
			!cert.SkipASN1(cryptobyte_asn1.SEQUENCE) || !cert.ReadASN1BitStringAsBytes((*[]byte)(&signature)) {
			t.Fatalf("malformed certificate: %x", alternates[0])
		}
		tbs = bytes.Clone(tbsCertificate)
		if !tbs.ReadASN1(&tbs, cryptobyte_asn1.SEQUENCE) ||
			!tbs.SkipASN1(cryptobyte_asn1.Tag(0).ContextSpecific().Constructed()) ||
			!tbs.ReadASN1Integer(serial) || !tbs.SkipASN1(cryptobyte_asn1.SEQUENCE) ||
			!bytes.HasPrefix(tbs, tl.ca.DistinguishedName()) {
			t.Fatalf("malformed TBSCertificate: %x", tbsCertificate)
		}
		if serial.Uint64()>>48 != logNumber {
			t.Errorf("serial number is %x", serial)
		}
		index := int64(serial.Uint64() & (1<<48 - 1))
		indexes = append(indexes, index)

		p, err := pqooc.ParseProof(signature)
		fatalIfErr(t, err)
		entry, err := pqooc.LogEntry(tbsCertificate)
		fatalIfErr(t, err)
		hash, err := torchwood.SubtreeHash(p.Start, p.End, hashes)
		fatalIfErr(t, err)
		if err := torchwood.CheckRecordInSubtree(p.InclusionProof, p.Start, p.End, hash,
			index, tlog.RecordHash(entry)); err != nil {
			t.Errorf("CheckRecordInSubtree() = %v", err)
		}
		if len(p.Signatures) != 2 || !bytes.Equal(p.Signatures[0].CosignerID, tl.ca) ||
			!ca.VerifySubtreeRaw(tl.origin, p.Start, p.End, hash, p.Signatures[0].Signature) ||
			!bytes.Equal(p.Signatures[1].CosignerID, tl.mirror.ID) ||
			!mirror.VerifySubtreeRaw(tl.origin, p.Start, p.End, hash, p.Signatures[1].Signature) {
			t.Errorf("signatures of subtree [%d, %d) are not valid", p.Start, p.End)
		}
	}
	return indexes
}

func TestIssuer(t *testing.T) {
	tl := newTestLog(t)
	templates := func(n int) (templates []*x509.Certificate) {
		for range n {
			templates = append(templates, tl.template(time.Now(), 47*24*time.Hour))
		}
		return templates
	}
	next := int64(0)
	issue := func(n int) {
		t.Helper()
		seen := make(map[int64]bool)
		for _, index := range tl.issue(templates(n)...) {
			if index < next || index >= next+int64(n) || seen[index] {
				t.Errorf("index %d is not a new one in [%d, %d)", index, next, next+int64(n))
			}
			seen[index] = true
		}
		next += int64(n)
	}

	issue(1)
	issue(4)
	tl.reload()
	// Enough to fill a tile, and need two subtrees.
	issue(300)
	// Entries are not deduplicated.
	same := tl.template(time.Now(), 47*24*time.Hour)
	tl.issue(same, same)
	next += 2
	tl.reload()
	issue(1)

	ca := tl.template(time.Now(), 47*24*time.Hour)
	ca.BasicConstraintsValid, ca.IsCA = true, true
	certSign := tl.template(time.Now(), 47*24*time.Hour)
	certSign.KeyUsage |= x509.KeyUsageCertSign
	// The validity period is longer than a time.Duration.
	forever := tl.template(time.Now(), 47*24*time.Hour)
	forever.NotAfter = time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC)
	for _, tt := range []struct {
		template *x509.Certificate
		reason   string
	}{
		{ca, "CA certificates are not accepted"},
		{certSign, "CA certificates are not accepted"},
		{tl.template(time.Now(), 201*24*time.Hour), "valid for more than"},
		{forever, "valid for more than"},
		{tl.template(time.Now().Add(-49*time.Hour), 47*24*time.Hour), "notBefore is not within 48 hours"},
		{tl.template(time.Now().Add(49*time.Hour), 47*24*time.Hour), "notBefore is not within 48 hours"},
	} {
		rr := tl.submit("add-pre-chain", tt.template)[0]
		if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), tt.reason) {
			t.Errorf("add-pre-chain: status %d: %s, expected %q", rr.Code, rr.Body, tt.reason)
		}
	}
	if rr := tl.submit("add-chain", templates(1)...)[0]; rr.Code != http.StatusNotFound {
		t.Errorf("add-chain: status %d: %s", rr.Code, rr.Body)
	}

	// Without a mirror the entries are sequenced, but no certificate is
	// issued. The mirror gets them with the next ones.
	fatalIfErr(t, tl.mirrors.Set(nil))
	for _, rr := range tl.submit("add-pre-chain", templates(2)...) {
		if rr.Code != http.StatusInternalServerError {
			t.Errorf("add-pre-chain: status %d: %s", rr.Code, rr.Body)
		}
	}
	next += 2
	fatalIfErr(t, tl.mirrors.Set([]cosign.Mirror{tl.mirror}))
	issue(3)
}
