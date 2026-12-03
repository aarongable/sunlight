// Package ccadb loads the roots of a log from the Common CA Database.
package ccadb

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/csv"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"filippo.io/sunlight/chain"
)

// A Log is a log with roots, like a [filippo.io/sunlight/internal/ctlog.Log].
type Log interface {
	RootsPEM() []byte
	SetRootsFromPEM(ctx context.Context, pemBytes []byte) error
}

// AddRoots adds to the roots of the log the DER certificates in builtin, the
// TLS roots that CCADB lists as included in a root store (or, if testing is
// set, as requesting inclusion in one), and the PEM certificates in the
// extraRoots file, if it is not empty. Roots are never removed.
func AddRoots(ctx context.Context, logger *slog.Logger, l Log, testing bool, extraRoots string, builtin ...[]byte) (newRoots bool, err error) {
	old := l.RootsPEM()
	buf := bytes.NewBuffer(old)
	seen := make(map[string]bool)
	for {
		var block *pem.Block
		block, old = pem.Decode(old)
		if block == nil {
			break
		}
		seen[string(block.Bytes)] = true
	}
	addRoot := func(cert []byte, source string) {
		if seen[string(cert)] {
			return
		}
		seen[string(cert)] = true
		if err := new(chain.Roots).Add(cert); err != nil {
			logger.WarnContext(ctx, "ignoring root", "source", source, "err", err,
				"fingerprint", fmt.Sprintf("%x", sha256.Sum256(cert)))
			return
		}
		newRoots = true
		// crypto/x509 is stricter than the log, and rejects some roots, for
		// example because they have a negative serial number.
		subject := "unknown subject"
		if c, err := x509.ParseCertificate(cert); err == nil {
			subject = c.Subject.String()
		}
		fmt.Fprintf(buf, "\n# %s\n# added on %s from %s\n%s\n",
			subject,
			time.Now().Format(time.RFC3339),
			source,
			pem.EncodeToMemory(&pem.Block{
				Type:  "CERTIFICATE",
				Bytes: cert,
			}),
		)
	}

	for _, cert := range builtin {
		addRoot(cert, "Sunlight")
	}

	url := "https://ccadb.my.salesforce-sites.com/ccadb/RootCACertificatesIncludedByRSReportCSV"
	if testing {
		url = "https://ccadb.my.salesforce-sites.com/ccadb/RootCACertificatesInclusionReportCSV"
	}
	certs, err := Roots(ctx, url)
	if err != nil {
		return false, err
	}
	for _, cert := range certs {
		addRoot(cert, "CCADB")
	}

	if extraRoots != "" {
		extraBytes, err := os.ReadFile(extraRoots)
		if err != nil {
			return false, fmt.Errorf("failed to read extra roots file %q: %w", extraRoots, err)
		}
		for {
			var block *pem.Block
			block, extraBytes = pem.Decode(extraBytes)
			if block == nil {
				break
			}
			if block.Type != "CERTIFICATE" {
				return false, fmt.Errorf("failed to parse extra roots file %q: PEM block is not a CERTIFICATE", extraRoots)
			}
			addRoot(block.Bytes, "extra roots file")
		}
	}

	if !newRoots {
		return false, nil
	}
	return true, l.SetRootsFromPEM(ctx, buf.Bytes())
}

var Client = &http.Client{
	Timeout: 10 * time.Second,
}

// Roots returns the DER encoding of the TLS roots in the CCADB report at url.
func Roots(ctx context.Context, url string) ([][]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "+https://filippo.io/sunlight")
	resp, err := Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch CCADB CSV: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("failed to fetch CCADB CSV: %s", resp.Status)
	}

	csvReader := csv.NewReader(resp.Body)
	hdr, err := csvReader.Read()
	if err != nil {
		return nil, fmt.Errorf("failed to read CCADB CSV header: %w", err)
	}
	pemIdx := slices.Index(hdr, "X.509 Certificate (PEM)")
	if pemIdx < 0 {
		return nil, fmt.Errorf("CCADB CSV header does not contain %q", "X.509 Certificate (PEM)")
	}
	usesIdx := slices.Index(hdr, "Intended Use Case(s) Served")
	if usesIdx < 0 {
		return nil, fmt.Errorf("CCADB CSV header does not contain %q", "Intended Use Case(s) Served")
	}
	var certificates [][]byte
	for {
		row, err := csvReader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("failed to read CCADB CSV row: %w", err)
		}
		if len(row) <= pemIdx || len(row) <= usesIdx {
			return nil, fmt.Errorf("CCADB CSV row is too short: %q", row)
		}
		// There is an "Example CA" row with an empty PEM column.
		if row[pemIdx] == "" {
			continue
		}
		if !strings.Contains(row[usesIdx], "Server Authentication (TLS) 1.3.6.1.5.5.7.3.1") {
			continue
		}
		cert, err := certificateFromPEM([]byte(row[pemIdx]))
		if err != nil {
			return nil, fmt.Errorf("failed to parse CCADB certificate: %w\n%q", err, row)
		}
		certificates = append(certificates, cert)
	}
	if len(certificates) == 0 {
		return nil, fmt.Errorf("no certificates found in CCADB CSV")
	}
	return certificates, nil
}

func certificateFromPEM(pemBytes []byte) ([]byte, error) {
	block, rest := pem.Decode(pemBytes)
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
		return nil, errors.New("not a PEM certificate")
	}
	return block.Bytes, nil
}
