package tilelog

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"sync"

	"filippo.io/sunlight/chain"
)

// Roots are the roots a log accepts chains to, which are stored in its
// Backend.
type Roots struct {
	backend Backend
	log     *slog.Logger

	// pool, pem, and json are immutable snapshots of the trusted roots. They
	// are swapped together under mu and can be used without holding the lock
	// after being obtained.
	mu   sync.RWMutex
	pool *chain.Roots
	pem  []byte
	json []byte
	n    int
}

// LoadRoots loads the roots of a log from its Backend.
func LoadRoots(ctx context.Context, backend Backend, log *slog.Logger) (*Roots, error) {
	rootsPEM, err := backend.Fetch(ctx, "_roots.pem")
	if err != nil {
		log.WarnContext(ctx, "failed to fetch previously trusted roots", "err", err)
	}
	roots, rootCerts := parseRoots(ctx, log, rootsPEM)
	if len(rootCerts) == 0 && len(rootsPEM) > 0 {
		log.WarnContext(ctx, "failed to parse previously trusted roots",
			"roots", string(rootsPEM))
	}
	rootsJSON, err := marshalRoots(rootCerts)
	if err != nil {
		return nil, fmt.Errorf("couldn't encode roots: %w", err)
	}
	return &Roots{backend: backend, log: log,
		pool: roots, pem: rootsPEM, json: rootsJSON, n: len(rootCerts)}, nil
}

// Pool returns the roots as trust anchors.
func (r *Roots) Pool() *chain.Roots {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.pool
}

// PEM returns the roots as they were set.
func (r *Roots) PEM() []byte {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.pem
}

// JSON returns the RFC 6962 get-roots response.
func (r *Roots) JSON() []byte {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.json
}

// Len returns the number of roots.
func (r *Roots) Len() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.n
}

// SetFromPEM replaces the roots with the PEM certificates in pemBytes.
func (r *Roots) SetFromPEM(ctx context.Context, pemBytes []byte) error {
	if bytes.Equal(pemBytes, r.PEM()) {
		return nil
	}
	roots, rootCerts := parseRoots(ctx, r.log, pemBytes)
	if len(rootCerts) == 0 {
		return errors.New("failed to parse the PEM root certificates")
	}
	rootsJSON, err := marshalRoots(rootCerts)
	if err != nil {
		return fmt.Errorf("couldn't encode roots: %w", err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.backend.Upload(ctx, "_roots.pem", pemBytes, optsRoots); err != nil {
		return fmt.Errorf("couldn't upload roots: %w", err)
	}
	r.pool = roots
	r.pem = bytes.Clone(pemBytes)
	r.json = rootsJSON
	r.n = len(rootCerts)
	return nil
}

// parseRoots parses PEM-encoded root certificates. It returns them as trust
// anchors and as a list of distinct DER certificates in the order of the input.
//
// Roots that can't be trust anchors are left out with a warning. They include
// the ones with a key or a signature algorithm other than RSA or ECDSA, which
// the Chrome CT Log Policy requires logs not to accept.
func parseRoots(ctx context.Context, log *slog.Logger, pemBytes []byte) (roots *chain.Roots, certs [][]byte) {
	roots = &chain.Roots{}
	seen := make(map[string]bool)
	for {
		var block *pem.Block
		block, pemBytes = pem.Decode(pemBytes)
		if block == nil {
			return roots, certs
		}
		if block.Type != "CERTIFICATE" || len(block.Headers) != 0 || seen[string(block.Bytes)] {
			continue
		}
		seen[string(block.Bytes)] = true
		if err := roots.Add(block.Bytes); err != nil {
			log.WarnContext(ctx, "ignoring root", "err", err,
				"fingerprint", fmt.Sprintf("%x", sha256.Sum256(block.Bytes)))
			continue
		}
		certs = append(certs, block.Bytes)
	}
}

func marshalRoots(roots [][]byte) ([]byte, error) {
	return json.Marshal(map[string][][]byte{"certificates": roots})
}
