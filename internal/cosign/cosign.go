// Package cosign submits a log to its c2sp.org/tlog-mirror mirrors, and
// collects their cosignatures of its subtrees.
package cosign

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"filippo.io/sunlight/internal/pqooc"
	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

// A Mirror is a c2sp.org/tlog-mirror that is a c2sp.org/mtc-tlog cosigner.
type Mirror struct {
	ID  pqooc.TrustAnchorID
	Key *mldsa.PublicKey

	// SubmissionPrefix is the URL prefix of the mirror's write endpoints.
	SubmissionPrefix string

	// SubmitOnly mirrors get a copy of the log, but relying parties don't
	// accept their cosignatures, so they are never asked for them.
	SubmitOnly bool
}

// A Subtree is the subtree [Start, End) of a log.
type Subtree struct {
	Start, End int64
	Hash       tlog.Hash
}

// timeout is how long a mirror gets to take a checkpoint and its entries, and
// to cosign. A mirror that fell behind makes progress even if it runs out.
const timeout = time.Minute

// Mirrors are the mirrors of one log.
type Mirrors struct {
	origin string
	log    *slog.Logger
	client *http.Client

	mu      sync.Mutex
	mirrors []*mirror
}

type mirror struct {
	Mirror
	verifier *torchwood.CosignatureVerifier

	// busy is set while the mirror is being updated, and queued is the update
	// it gets next. They are guarded by Mirrors.mu.
	busy   bool
	queued func()

	// size and next are the last known size of its pending checkpoint and its
	// next entry, which is -1 until the mirror says what it is.
	size, next int64
}

func NewMirrors(origin string, log *slog.Logger) *Mirrors {
	return &Mirrors{origin: origin, log: log, client: &http.Client{
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}}
}

// Set replaces the mirrors of the log.
func (ms *Mirrors) Set(mirrors []Mirror) error {
	ms.mu.Lock()
	defer ms.mu.Unlock()
	var next []*mirror
	for _, m := range mirrors {
		v, err := torchwood.NewCosignatureVerifierFromKey(m.ID.Name(), m.Key)
		if err != nil {
			return fmt.Errorf("mirror %s: %w", m.ID, err)
		}
		m.SubmissionPrefix = strings.TrimSuffix(m.SubmissionPrefix, "/")
		mm := &mirror{Mirror: m, verifier: v, next: -1}
		// Keep what is known about the mirrors that didn't change.
		for _, old := range ms.mirrors {
			if old.verifier.String() == v.String() && old.SubmissionPrefix == m.SubmissionPrefix {
				old.SubmitOnly = m.SubmitOnly
				mm = old
			}
		}
		next = append(next, mm)
	}
	ms.mirrors = next
	return nil
}

// Cosign submits a checkpoint signed by the log, and the entries behind it, to
// every mirror. A mirror that is still busy with an earlier checkpoint gets
// the latest one when it is done. It returns the first mirror to cosign all
// the subtrees, which must be of the checkpoint's tree, and its signature of
// each. The other mirrors carry on by themselves.
//
// tiles reads the tiles of the log, and has to keep working after Cosign
// returns. Calls to Cosign must not overlap.
func (ms *Mirrors) Cosign(ctx context.Context, checkpoint []byte, tiles torchwood.TileReader, subtrees []Subtree) (*Mirror, [][]byte, error) {
	text, _, ok := bytes.Cut(checkpoint, []byte("\n\n"))
	if !ok {
		return nil, nil, errors.New("malformed checkpoint")
	}
	c, err := torchwood.ParseCheckpoint(string(text) + "\n")
	if err != nil {
		return nil, nil, err
	}
	if c.Origin != ms.origin {
		return nil, nil, fmt.Errorf("checkpoint is for %q, not %q", c.Origin, ms.origin)
	}
	u := &update{ms: ms, checkpoint: checkpoint, tree: c.Tree, tiles: tiles, subtrees: subtrees}

	type result struct {
		m          Mirror
		signatures [][]byte
		err        error
	}
	ms.mu.Lock()
	results := make(chan result, len(ms.mirrors))
	pending := 0
	for _, m := range ms.mirrors {
		info := m.Mirror
		if !info.SubmitOnly {
			pending++
		}
		job := func() {
			ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
			defer cancel()
			signatures, err := u.run(ctx, m, !info.SubmitOnly)
			if err != nil {
				ms.log.WarnContext(ctx, "mirror failed", "mirror", info.ID.String(), "size", c.N, "err", err)
			}
			if !info.SubmitOnly {
				results <- result{info, signatures, err}
			}
		}
		if m.busy {
			ms.log.WarnContext(ctx, "mirror is still busy", "mirror", info.ID.String(), "size", c.N)
			m.queued = job
			continue
		}
		m.busy = true
		go func() {
			for job != nil {
				job()
				ms.mu.Lock()
				job, m.queued = m.queued, nil
				m.busy = job != nil
				ms.mu.Unlock()
			}
		}()
	}
	ms.mu.Unlock()

	var errs []error
	for ; pending > 0; pending-- {
		select {
		case r := <-results:
			if r.err == nil {
				return &r.m, r.signatures, nil
			}
			errs = append(errs, fmt.Errorf("mirror %s: %w", r.m.ID, r.err))
		case <-ctx.Done():
			return nil, nil, fmt.Errorf("waiting for a mirror: %w", ctx.Err())
		}
	}
	if len(errs) == 0 {
		return nil, nil, errors.New("no mirror is available")
	}
	return nil, nil, errors.Join(errs...)
}

// An update brings mirrors to a checkpoint of the log.
type update struct {
	ms         *Mirrors
	checkpoint []byte
	tree       tlog.Tree
	tiles      torchwood.TileReader
	subtrees   []Subtree
}

func (u *update) run(ctx context.Context, m *mirror, cosign bool) ([][]byte, error) {
	hashes := torchwood.TileHashReaderWithContext(ctx, u.tree, u.tiles)
	if err := u.addCheckpoint(ctx, m, hashes); err != nil {
		return nil, fmt.Errorf("add-checkpoint: %w", err)
	}
	cosignature, err := u.addEntries(ctx, m, hashes)
	if err != nil {
		return nil, fmt.Errorf("add-entries: %w", err)
	}
	if !cosign {
		return nil, nil
	}
	var signatures [][]byte
	for _, s := range u.subtrees {
		sig, err := u.signSubtree(ctx, m, hashes, cosignature, s)
		if err != nil {
			return nil, fmt.Errorf("sign-subtree: %w", err)
		}
		signatures = append(signatures, sig)
	}
	return signatures, nil
}

func (u *update) post(ctx context.Context, m *mirror, endpoint string, body []byte, header http.Header) (status int, response []byte, err error) {
	req, err := http.NewRequestWithContext(ctx, "POST", m.SubmissionPrefix+"/"+endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header = header
	req.Header.Set("User-Agent", "+https://filippo.io/sunlight")
	resp, err := u.ms.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	response, err = io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return 0, nil, err
	}
	return resp.StatusCode, response, nil
}

func unexpected(status int, response []byte) error {
	return fmt.Errorf("unexpected status %d: %q", status, bytes.TrimSpace(response[:min(len(response), 200)]))
}

func hashLines(b *bytes.Buffer, hashes []tlog.Hash) {
	for _, h := range hashes {
		b.WriteString(h.String())
		b.WriteString("\n")
	}
}

// addCheckpoint makes the checkpoint the pending checkpoint of the mirror.
func (u *update) addCheckpoint(ctx context.Context, m *mirror, hashes tlog.HashReader) error {
	for range 2 {
		if m.size > u.tree.N {
			return fmt.Errorf("mirror is at size %d, ahead of %d", m.size, u.tree.N)
		}
		body := &bytes.Buffer{}
		fmt.Fprintf(body, "old %d\n", m.size)
		if m.size > 0 && m.size < u.tree.N {
			proof, err := tlog.ProveTree(u.tree.N, m.size, hashes)
			if err != nil {
				return err
			}
			hashLines(body, proof)
		}
		body.WriteString("\n")
		body.Write(u.checkpoint)
		status, response, err := u.post(ctx, m, "add-checkpoint", body.Bytes(), http.Header{})
		if err != nil {
			return err
		}
		switch status {
		case http.StatusOK:
			m.size = u.tree.N
			return nil
		case http.StatusConflict:
			size, err := strconv.ParseInt(strings.TrimSuffix(string(response), "\n"), 10, 64)
			if err != nil || size < 0 || size == m.size {
				return unexpected(status, response)
			}
			m.size = size
		default:
			return unexpected(status, response)
		}
	}
	return errors.New("mirror keeps changing size")
}

// maxPackages is the most entry packages that a request should have.
const maxPackages = 32

// addEntries uploads the entries that the mirror is missing, and returns the
// mirror's signature of the checkpoint, as a note signature line.
func (u *update) addEntries(ctx context.Context, m *mirror, hashes tlog.HashReader) (string, error) {
	var ticket []byte
	conflicts := 0
	for {
		start := min(m.next, u.tree.N)
		if m.next < 0 {
			// An empty upload makes the mirror say what its next entry is.
			start = u.tree.N
		}
		body := &bytes.Buffer{}
		w := gzip.NewWriter(body)
		w.Write([]byte{byte(len(u.ms.origin))})
		w.Write([]byte(u.ms.origin))
		binary.Write(w, binary.BigEndian, uint64(start))
		binary.Write(w, binary.BigEndian, uint64(u.tree.N))
		binary.Write(w, binary.BigEndian, uint16(len(ticket)))
		w.Write(ticket)
		if err := u.writePackages(ctx, w, hashes, start); err != nil {
			return "", err
		}
		if err := w.Close(); err != nil {
			return "", err
		}
		status, response, err := u.post(ctx, m, "add-entries", body.Bytes(), http.Header{
			"Content-Type":     {"application/octet-stream"},
			"Content-Encoding": {"gzip"},
		})
		if err != nil {
			return "", err
		}
		switch status {
		case http.StatusOK:
			m.next = u.tree.N
			n, err := note.Open(append(bytes.Split(u.checkpoint, []byte("\n\n"))[0], "\n\n"+string(response)...),
				note.VerifierList(m.verifier))
			if err != nil {
				return "", fmt.Errorf("mirror did not cosign the checkpoint: %w", err)
			}
			return fmt.Sprintf("— %s %s\n", n.Sigs[0].Name, n.Sigs[0].Base64), nil
		case http.StatusAccepted, http.StatusConflict:
			// The response is the size of a pending checkpoint, the next
			// entry, and a ticket for that checkpoint.
			lines := strings.Split(string(response), "\n")
			if len(lines) != 4 {
				return "", unexpected(status, response)
			}
			size, err1 := strconv.ParseInt(lines[0], 10, 64)
			next, err2 := strconv.ParseInt(lines[1], 10, 64)
			t, err3 := base64.StdEncoding.DecodeString(lines[2])
			if err1 != nil || err2 != nil || err3 != nil || next < 0 {
				return "", unexpected(status, response)
			}
			if size != u.tree.N {
				return "", fmt.Errorf("mirror has a pending checkpoint of size %d, not %d", size, u.tree.N)
			}
			if status == http.StatusConflict || next <= start {
				if conflicts++; conflicts > 2 {
					return "", unexpected(status, response)
				}
			}
			m.next, ticket = next, t
		default:
			return "", unexpected(status, response)
		}
	}
}

// writePackages writes the first maxPackages entry packages for the entries
// from start to the end of the tree.
func (u *update) writePackages(ctx context.Context, w io.Writer, hashes tlog.HashReader, start int64) error {
	if start == u.tree.N {
		return nil
	}
	client, err := torchwood.NewClient(u.tiles)
	if err != nil {
		return err
	}
	tileStart := start / torchwood.TileWidth * torchwood.TileWidth
	end := min(u.tree.N, tileStart+maxPackages*torchwood.TileWidth)
	for i, entry := range client.AllEntries(ctx, u.tree, start) {
		if len(entry) > 1<<16-1 {
			return fmt.Errorf("entry %d is too large", i)
		}
		binary.Write(w, binary.BigEndian, uint16(len(entry)))
		w.Write(entry)
		// Each package ends with the proof that the tree includes the
		// subtree from the start of the tile to the end of the package.
		if next := i + 1; next%torchwood.TileWidth == 0 || next == end {
			proof, err := torchwood.ProveSubtree(u.tree.N, tileStart, next, hashes)
			if err != nil {
				return err
			}
			w.Write([]byte{byte(len(proof))})
			for _, h := range proof {
				w.Write(h[:])
			}
			tileStart = next
			if next == end {
				return nil
			}
		}
	}
	return fmt.Errorf("couldn't read the entries of the log: %w", client.Err())
}

// signSubtree gets the mirror's signature of a subtree, in exchange for its
// signature of the checkpoint.
func (u *update) signSubtree(ctx context.Context, m *mirror, hashes tlog.HashReader, cosignature string, s Subtree) ([]byte, error) {
	proof, err := torchwood.ProveSubtree(u.tree.N, s.Start, s.End, hashes)
	if err != nil {
		return nil, err
	}
	body := &bytes.Buffer{}
	fmt.Fprintf(body, "subtree %d %d\n%s\n", s.Start, s.End, s.Hash)
	hashLines(body, proof)
	body.WriteString("\n")
	body.Write(bytes.Split(u.checkpoint, []byte("\n\n"))[0])
	body.WriteString("\n\n")
	body.WriteString(cosignature)
	status, response, err := u.post(ctx, m, "sign-subtree", body.Bytes(), http.Header{})
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, unexpected(status, response)
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSuffix(string(response), "\n"))
	if err != nil {
		return nil, unexpected(status, response)
	}
	if !m.verifier.VerifySubtreeRaw(u.ms.origin, s.Start, s.End, s.Hash, sig) {
		return nil, fmt.Errorf("invalid signature of subtree [%d, %d)", s.Start, s.End)
	}
	return sig, nil
}
