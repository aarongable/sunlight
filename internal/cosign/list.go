package cosign

import (
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"filippo.io/sunlight/internal/pqooc"
)

// ChromeCosigners is where the cosigners of the Chrome Quantum-resistant Root
// Store are listed, as cosigners.json and cosigners.pem.
const ChromeCosigners = "https://www.gstatic.com/mtcs/cosigners/v1"

var listClient = &http.Client{Timeout: 10 * time.Second}

// FetchMirrors returns the mirrors of the logs of a CA, from the
// cosigners.json and cosigners.pem files at an HTTPS URL prefix or in a
// directory. See [ParseMirrors].
func FetchMirrors(ctx context.Context, location string, ca pqooc.TrustAnchorID) ([]Mirror, error) {
	fetch := func(name string) ([]byte, error) {
		if !strings.HasPrefix(location, "https://") {
			return os.ReadFile(filepath.Join(location, name))
		}
		req, err := http.NewRequestWithContext(ctx, "GET", strings.TrimSuffix(location, "/")+"/"+name, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "+https://filippo.io/sunlight")
		resp, err := listClient.Do(req)
		if err != nil {
			return nil, fmt.Errorf("failed to fetch %s: %w", name, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("failed to fetch %s: %s", name, resp.Status)
		}
		return io.ReadAll(resp.Body)
	}
	list, err := fetch("cosigners.json")
	if err != nil {
		return nil, err
	}
	keys, err := fetch("cosigners.pem")
	if err != nil {
		return nil, err
	}
	return ParseMirrors(list, keys, ca)
}

// ParseMirrors returns the mirrors of the logs of a CA, from a cosigner list
// and the PEM public keys it refers to.
//
// They are the mirrors in the realm of the CA that are Usable, and as
// SubmitOnly mirrors, those that are Candidate or Qualified, or that have the
// operator of the CA. It is an error for the CA not to be in the list.
func ParseMirrors(list, keys []byte, ca pqooc.TrustAnchorID) ([]Mirror, error) {
	type cosigner struct {
		BaseID       string `json:"base_id"`
		Realm        string `json:"realm"`
		KeySHA256    string `json:"key_sha256"`
		StateHistory []struct {
			State string    `json:"state"`
			Start time.Time `json:"state_start"`
		} `json:"state_history"`
		OperatorHistory []struct {
			Name string `json:"name"`
		} `json:"operator_history"`
		SubmissionPrefix string `json:"submission_prefix"`
	}
	var l struct {
		Issuers []cosigner `json:"issuers"`
		Mirrors []cosigner `json:"mirrors"`
	}
	if err := json.Unmarshal(list, &l); err != nil {
		return nil, fmt.Errorf("failed to parse cosigner list: %w", err)
	}
	var realm, operator string
	for _, c := range l.Issuers {
		if c.BaseID == ca.String() {
			realm = c.Realm
			// The history is in reverse chronological order.
			if len(c.OperatorHistory) > 0 {
				operator = c.OperatorHistory[0].Name
			}
		}
	}
	if realm == "" {
		return nil, fmt.Errorf("CA %s is not in the cosigner list", ca)
	}

	byHash := make(map[string]*mldsa.PublicKey)
	for {
		var block *pem.Block
		block, keys = pem.Decode(keys)
		if block == nil {
			break
		}
		if k, err := x509.ParsePKIXPublicKey(block.Bytes); err != nil {
			continue
		} else if k, ok := k.(*mldsa.PublicKey); ok && k.Parameters() == mldsa.MLDSA44() {
			h := sha256.Sum256(block.Bytes)
			byHash[hex.EncodeToString(h[:])] = k
		}
	}

	var mirrors []Mirror
	for _, c := range l.Mirrors {
		if c.Realm != realm {
			continue
		}
		// The history is in reverse chronological order.
		var state string
		for _, s := range c.StateHistory {
			if !s.Start.After(time.Now()) {
				state = s.State
				break
			}
		}
		if state != "USABLE" && state != "CANDIDATE" && state != "QUALIFIED" {
			continue
		}
		m := Mirror{Key: byHash[c.KeySHA256], SubmissionPrefix: c.SubmissionPrefix, SubmitOnly: state != "USABLE"}
		// Relying parties don't accept the cosignature of the CA's own mirror.
		if operator != "" && len(c.OperatorHistory) > 0 && c.OperatorHistory[0].Name == operator {
			m.SubmitOnly = true
		}
		id, err := pqooc.ParseTrustAnchorID(c.BaseID)
		if err != nil {
			return nil, err
		}
		m.ID = id
		if m.Key == nil {
			return nil, fmt.Errorf("mirror %s has no ML-DSA-44 key", id)
		}
		if !strings.HasPrefix(c.SubmissionPrefix, "https://") {
			return nil, fmt.Errorf("mirror %s has submission prefix %q", id, c.SubmissionPrefix)
		}
		mirrors = append(mirrors, m)
	}
	return mirrors, nil
}
