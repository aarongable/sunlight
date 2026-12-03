package pqooc

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/cryptobyte/asn1"
	"golang.org/x/mod/sumdb/tlog"
)

// This file has the encodings of draft-ietf-plants-merkle-tree-certs-07 and
// c2sp.org/mtc-tlog that an alternate CA needs to issue Merkle Tree
// Certificates. "MTC" in comments refers to the former.

// SignatureAlgorithm is the DER AlgorithmIdentifier id-alg-mtcProof
// (1.3.6.1.5.5.7.6.67, parameters omitted).
var SignatureAlgorithm = []byte{0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x43}

// A TrustAnchorID identifies a CA, an issuance log, or a cosigner. It is the
// binary representation of draft-ietf-tls-trust-anchor-ids-07, Section 3: the
// contents octets of a DER RELATIVE-OID, relative to 1.3.6.1.4.1.
type TrustAnchorID []byte

const maxTrustAnchorIDLen = 32

// ParseTrustAnchorID parses the ASCII representation of a trust anchor ID,
// such as "32473.1".
func ParseTrustAnchorID(s string) (TrustAnchorID, error) {
	var id TrustAnchorID
	for c := range strings.SplitSeq(s, ".") {
		n, err := strconv.ParseUint(c, 10, 64)
		if err != nil || strconv.FormatUint(n, 10) != c {
			return nil, fmt.Errorf("invalid trust anchor ID %q", s)
		}
		id = appendBase128(id, n)
	}
	if len(id) > maxTrustAnchorIDLen {
		return nil, errors.New("trust anchor ID too long")
	}
	return id, nil
}

const namePrefix = "oid/1.3.6.1.4.1."

func appendBase128(b []byte, n uint64) []byte {
	l := 1
	for i := n; i >= 0x80; i >>= 7 {
		l++
	}
	for i := l - 1; i >= 0; i-- {
		o := byte(n>>(7*i)) & 0x7f
		if i != 0 {
			o |= 0x80
		}
		b = append(b, o)
	}
	return b
}

// String returns the ASCII representation of the trust anchor ID, or
// "invalid" if it has none with components that fit in 64 bits.
func (id TrustAnchorID) String() string {
	if len(id) == 0 || len(id) > maxTrustAnchorIDLen || id[len(id)-1]&0x80 != 0 {
		return "invalid"
	}
	var s strings.Builder
	var n uint64
	for _, o := range id {
		if n == 0 && o == 0x80 || n>>57 != 0 {
			return "invalid"
		}
		n = n<<7 | uint64(o&0x7f)
		if o&0x80 == 0 {
			if s.Len() > 0 {
				s.WriteByte('.')
			}
			s.WriteString(strconv.FormatUint(n, 10))
			n = 0
		}
	}
	return s.String()
}

// Name returns the cosigner name of the trust anchor ID, such as
// "oid/1.3.6.1.4.1.32473.1".
func (id TrustAnchorID) Name() string {
	return namePrefix + id.String()
}

// LogOrigin returns the origin of the issuance log with the given number of
// the CA with this trust anchor ID, such as "oid/1.3.6.1.4.1.32473.1.0.42".
func (id TrustAnchorID) LogOrigin(logNumber uint16) string {
	return fmt.Sprintf("%s.0.%d", id.Name(), logNumber)
}

var oidTrustAnchorID = []byte{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x19, 0x03} // 1.3.6.1.5.5.7.25.3

// DistinguishedName returns the DER encoding of the Name that represents the
// CA in the issuer field of its certificates.
func (id TrustAnchorID) DistinguishedName() []byte {
	b := &cryptobyte.Builder{}
	b.AddASN1(asn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1(asn1.SET, func(b *cryptobyte.Builder) {
			b.AddASN1(asn1.SEQUENCE, func(b *cryptobyte.Builder) {
				b.AddASN1(asn1.OBJECT_IDENTIFIER, func(b *cryptobyte.Builder) {
					b.AddBytes(oidTrustAnchorID)
				})
				b.AddASN1(asn1.Tag(13) /* RELATIVE-OID */, func(b *cryptobyte.Builder) {
					b.AddBytes(id)
				})
			})
		})
	})
	return b.BytesOrPanic()
}

// SerialNumber returns the serial number of the certificate for the entry at
// index in the log with the given number.
func SerialNumber(logNumber uint16, index int64) *big.Int {
	return new(big.Int).SetUint64(uint64(logNumber)<<48 | uint64(index))
}

// LogEntry returns the MTCLogEntry (type tbs_cert_entry, no extensions) for
// a DER TBSCertificate. The serialNumber and signature fields don't affect
// the result. (MTC 5.2.1, 6.2)
//
// Fields are copied without being decoded, so LogEntry only checks the
// TBSCertificate as far as it needs to tell its fields apart.
func LogEntry(tbsCertificate []byte) ([]byte, error) {
	var (
		tagVersion         = asn1.Tag(0).ContextSpecific().Constructed()
		tagIssuerUniqueID  = asn1.Tag(1).ContextSpecific()
		tagSubjectUniqueID = asn1.Tag(2).ContextSpecific()
		tagExtensions      = asn1.Tag(3).ContextSpecific().Constructed()
	)
	s := cryptobyte.String(tbsCertificate)
	var tbs, issuer, validity, subject, spki, spkiFields, algorithm cryptobyte.String
	if !s.ReadASN1(&tbs, asn1.SEQUENCE) || !s.Empty() {
		return nil, errors.New("malformed TBSCertificate")
	}
	version := tbs
	if !tbs.SkipOptionalASN1(tagVersion) {
		return nil, errors.New("malformed TBSCertificate")
	}
	version = version[:len(version)-len(tbs)]
	if !tbs.SkipASN1(asn1.INTEGER) || !tbs.SkipASN1(asn1.SEQUENCE) ||
		!tbs.ReadASN1Element(&issuer, asn1.SEQUENCE) ||
		!tbs.ReadASN1Element(&validity, asn1.SEQUENCE) ||
		!tbs.ReadASN1Element(&subject, asn1.SEQUENCE) ||
		!tbs.ReadASN1Element(&spki, asn1.SEQUENCE) {
		return nil, errors.New("malformed TBSCertificate")
	}
	spkiHash := sha256.Sum256(spki)
	if !spki.ReadASN1(&spkiFields, asn1.SEQUENCE) ||
		!spkiFields.ReadASN1Element(&algorithm, asn1.SEQUENCE) ||
		!spkiFields.SkipASN1(asn1.BIT_STRING) || !spkiFields.Empty() {
		return nil, errors.New("malformed SubjectPublicKeyInfo")
	}
	rest := tbs // issuerUniqueID, subjectUniqueID, and extensions
	if !tbs.SkipOptionalASN1(tagIssuerUniqueID) || !tbs.SkipOptionalASN1(tagSubjectUniqueID) ||
		!tbs.SkipOptionalASN1(tagExtensions) || !tbs.Empty() {
		return nil, errors.New("malformed TBSCertificate")
	}

	b := &cryptobyte.Builder{}
	b.AddUint16(0) // no MTCLogEntryExtensions
	b.AddUint16(1) // tbs_cert_entry
	b.AddBytes(version)
	b.AddBytes(issuer)
	b.AddBytes(validity)
	b.AddBytes(subject)
	b.AddBytes(algorithm)
	b.AddASN1OctetString(spkiHash[:])
	b.AddBytes(rest)
	entry := b.BytesOrPanic()
	if len(entry) > 1<<16-1 {
		return nil, fmt.Errorf("MTCLogEntry of %d bytes is over the size limit", len(entry))
	}
	return entry, nil
}

// A Cosignature is a cosigner's signature over the subtree of a [Proof].
type Cosignature struct {
	CosignerID TrustAnchorID
	Signature  []byte
}

// Proof is an MTCProof (MTC 6.2) for a log entry with no extensions: an
// inclusion proof for the entry in the subtree [Start, End), and signatures
// over that subtree. It is the signatureValue of a Merkle Tree Certificate.
type Proof struct {
	Start, End     int64
	InclusionProof []tlog.Hash
	Signatures     []Cosignature
}

func compareIDs(a, b TrustAnchorID) int {
	return cmp.Or(cmp.Compare(len(a), len(b)), bytes.Compare(a, b))
}

// Marshal encodes the MTCProof, with Signatures in the order required by
// MTC 6.2. It is an error for two signatures to share a cosigner ID.
func (p *Proof) Marshal() ([]byte, error) {
	if p.Start < 0 || p.End < p.Start || p.End >= 1<<48 {
		return nil, errors.New("subtree out of range")
	}
	sigs := slices.Clone(p.Signatures)
	slices.SortStableFunc(sigs, func(a, b Cosignature) int {
		return compareIDs(a.CosignerID, b.CosignerID)
	})
	b := &cryptobyte.Builder{}
	b.AddUint16(0) // no MTCLogEntryExtensions
	b.AddUint48(uint64(p.Start))
	b.AddUint48(uint64(p.End))
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		for _, h := range p.InclusionProof {
			b.AddBytes(h[:])
		}
	})
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		for i, s := range sigs {
			if len(s.CosignerID) == 0 {
				b.SetError(errors.New("empty cosigner ID"))
			}
			if i > 0 && compareIDs(sigs[i-1].CosignerID, s.CosignerID) == 0 {
				b.SetError(fmt.Errorf("duplicate cosigner ID %s", s.CosignerID))
			}
			b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(s.CosignerID) })
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(s.Signature) })
		}
	})
	out, err := b.Bytes()
	if err != nil {
		return nil, fmt.Errorf("marshaling MTCProof: %w", err)
	}
	return out, nil
}

// ParseProof decodes an MTCProof for a log entry with no extensions.
func ParseProof(b []byte) (*Proof, error) {
	s := cryptobyte.String(b)
	var exts, proof, sigs cryptobyte.String
	var start, end uint64
	if !s.ReadUint16LengthPrefixed(&exts) || !exts.Empty() ||
		!s.ReadUint48(&start) || !s.ReadUint48(&end) ||
		!s.ReadUint16LengthPrefixed(&proof) || len(proof)%tlog.HashSize != 0 ||
		!s.ReadUint24LengthPrefixed(&sigs) || !s.Empty() {
		return nil, errors.New("malformed MTCProof")
	}
	p := &Proof{Start: int64(start), End: int64(end)}
	for !proof.Empty() {
		var h tlog.Hash
		proof.CopyBytes(h[:])
		p.InclusionProof = append(p.InclusionProof, h)
	}
	for !sigs.Empty() {
		var id, sig cryptobyte.String
		if !sigs.ReadUint8LengthPrefixed(&id) || id.Empty() ||
			!sigs.ReadUint16LengthPrefixed(&sig) {
			return nil, errors.New("malformed MTCProof signatures")
		}
		if n := len(p.Signatures); n > 0 && compareIDs(p.Signatures[n-1].CosignerID, TrustAnchorID(id)) >= 0 {
			return nil, errors.New("misordered or duplicate cosigner IDs in MTCProof")
		}
		p.Signatures = append(p.Signatures, Cosignature{
			CosignerID: bytes.Clone(id), Signature: bytes.Clone(sig),
		})
	}
	return p, nil
}
