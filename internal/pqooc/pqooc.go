// Package pqooc implements the encodings of Post-Quantum Opt-Out Certificates,
// as specified in the Embedded Alternate Issuer Certificates Internet-Draft
// (revision 01), for both the alternate CA and the relying party. Section
// numbers in comments refer to that draft.
package pqooc

import (
	"bytes"
	encoding_asn1 "encoding/asn1"
	"errors"
	"fmt"
	"math/big"

	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/cryptobyte/asn1"
)

// versionedTypeAlternateIssuerInfo is a placeholder for the unassigned
// VersionedTransType alternate_issuer_info.
const versionedTypeAlternateIssuerInfo = 0xe000

var (
	oidSCTList = encoding_asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}
	oidPoison  = encoding_asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 3}
	// oidOuterCertificateBinding is a placeholder for the unassigned
	// id-pe-outerCertificateBinding.
	oidOuterCertificateBinding = encoding_asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 99}
)

// issuerSpecific is the set of extensions that NewAlternate lets be specific
// to the outer issuer (section 4.1). The value is whether the extension
// describes the issuer, and so must not be common to the alternate
// certificate.
var issuerSpecific = map[string]bool{
	"2.5.29.35":         true,  // authorityKeyIdentifier
	"2.5.29.32":         false, // certificatePolicies
	"2.5.29.18":         true,  // issuerAltName
	"2.5.29.31":         true,  // cRLDistributionPoints
	"2.5.29.46":         true,  // freshestCRL
	"1.3.6.1.5.5.7.1.1": true,  // authorityInfoAccess
	"1.3.6.1.5.5.7.1.3": false, // qcStatements
}

// subjectSpecific is the set of extensions that must not be issuer-specific
// (section 4.1).
var subjectSpecific = map[string]bool{
	"2.5.29.14":          true, // subjectKeyIdentifier
	"2.5.29.15":          true, // keyUsage
	"2.5.29.17":          true, // subjectAltName
	"2.5.29.9":           true, // subjectDirectoryAttributes
	"2.5.29.19":          true, // basicConstraints
	"2.5.29.30":          true, // nameConstraints
	"2.5.29.37":          true, // extKeyUsage
	"1.3.6.1.5.5.7.1.11": true, // subjectInfoAccess
	"2.23.140.3.1":       true, // CABFOrganizationIdentifier
}

type extension struct {
	oid   encoding_asn1.ObjectIdentifier
	value cryptobyte.String // contents of extnValue
	der   cryptobyte.String
}

func readExtension(s *cryptobyte.String) (e extension, ok bool) {
	var critical bool
	var ext cryptobyte.String
	if !s.ReadASN1Element(&e.der, asn1.SEQUENCE) {
		return e, false
	}
	der := e.der
	// DER forbids encoding the default critical value, FALSE.
	if !der.ReadASN1(&ext, asn1.SEQUENCE) || !ext.ReadASN1ObjectIdentifier(&e.oid) ||
		(ext.PeekASN1Tag(asn1.BOOLEAN) && (!ext.ReadASN1Boolean(&critical) || !critical)) ||
		!ext.ReadASN1(&e.value, asn1.OCTET_STRING) || !ext.Empty() {
		return e, false
	}
	return e, true
}

// readElement reads a DER INTEGER or BIT STRING from s, with its tag and
// length, checking that its contents are well-formed.
func readElement(s, out *cryptobyte.String, tag asn1.Tag) bool {
	if !s.ReadASN1Element(out, tag) {
		return false
	}
	e := *out
	if tag == asn1.BIT_STRING {
		return e.ReadASN1BitString(new(encoding_asn1.BitString))
	}
	return e.ReadASN1Integer(new(big.Int))
}

// tbsCertificate is a parsed outer TBSCertificate. Except for extensions, its
// fields are DER elements of the TBSCertificate.
type tbsCertificate struct {
	serial, signature, issuer cryptobyte.String
	// subjectInfo is the validity, subject, and subjectPublicKeyInfo.
	subjectInfo cryptobyte.String
	extensions  []extension
}

// parseTBSCertificate parses a TBSCertificate, applying the checks of
// section 5.1, step 1, that don't depend on its extensions.
func parseTBSCertificate(der []byte) (*tbsCertificate, error) {
	var (
		tagVersion         = asn1.Tag(0).ContextSpecific().Constructed()
		tagIssuerUniqueID  = asn1.Tag(1).ContextSpecific()
		tagSubjectUniqueID = asn1.Tag(2).ContextSpecific()
		tagExtensions      = asn1.Tag(3).ContextSpecific().Constructed()
	)
	t := &tbsCertificate{}
	s := cryptobyte.String(der)
	var tbs, v, extsWrapper, exts cryptobyte.String
	var version int64
	if !s.ReadASN1(&tbs, asn1.SEQUENCE) || !s.Empty() {
		return nil, errors.New("malformed TBSCertificate")
	}
	if !tbs.ReadASN1(&v, tagVersion) || !v.ReadASN1Integer(&version) || !v.Empty() || version != 2 {
		return nil, errors.New("TBSCertificate version is not v3")
	}
	if !readElement(&tbs, &t.serial, asn1.INTEGER) ||
		!tbs.ReadASN1Element(&t.signature, asn1.SEQUENCE) ||
		!tbs.ReadASN1Element(&t.issuer, asn1.SEQUENCE) {
		return nil, errors.New("malformed TBSCertificate")
	}
	rest := tbs
	for range 3 { // validity, subject, and subjectPublicKeyInfo
		if !tbs.SkipASN1(asn1.SEQUENCE) {
			return nil, errors.New("malformed TBSCertificate")
		}
	}
	t.subjectInfo = rest[:len(rest)-len(tbs)]
	if tbs.PeekASN1Tag(tagIssuerUniqueID) || tbs.PeekASN1Tag(tagSubjectUniqueID) {
		return nil, errors.New("TBSCertificate has unique identifiers")
	}
	if !tbs.ReadASN1(&extsWrapper, tagExtensions) || !tbs.Empty() ||
		!extsWrapper.ReadASN1(&exts, asn1.SEQUENCE) || !extsWrapper.Empty() || exts.Empty() {
		return nil, errors.New("TBSCertificate has no extensions or is malformed")
	}
	seen := make(map[string]bool)
	for !exts.Empty() {
		e, ok := readExtension(&exts)
		if !ok {
			return nil, errors.New("malformed extension")
		}
		if seen[e.oid.String()] {
			return nil, fmt.Errorf("duplicate extension %s", e.oid)
		}
		seen[e.oid.String()] = true
		t.extensions = append(t.extensions, e)
	}
	return t, nil
}

// alternate returns the TBSCertificate of an alternate certificate of t. The
// first common extensions of t are common to both, and the rest are specific
// to the outer issuer. serial, signature, issuer, and issuerExtensions (zero
// or more Extensions) are the DER encodings of the alternate issuer's fields.
// (section 5.1, steps 3 to 10)
func (t *tbsCertificate) alternate(serial, signature, issuer []byte, common int, issuerExtensions []byte) []byte {
	b := &cryptobyte.Builder{}
	b.AddASN1(asn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1(asn1.Tag(0).ContextSpecific().Constructed(), func(b *cryptobyte.Builder) {
			b.AddASN1Int64(2) // v3
		})
		b.AddBytes(serial)
		b.AddBytes(signature)
		b.AddBytes(issuer)
		b.AddBytes(t.subjectInfo)
		b.AddASN1(asn1.Tag(3).ContextSpecific().Constructed(), func(b *cryptobyte.Builder) {
			b.AddASN1(asn1.SEQUENCE, func(b *cryptobyte.Builder) {
				for _, e := range t.extensions[:common] {
					b.AddBytes(e.der)
				}
				b.AddBytes(issuerExtensions)
				b.AddASN1(asn1.SEQUENCE, func(b *cryptobyte.Builder) {
					b.AddASN1ObjectIdentifier(oidOuterCertificateBinding)
					b.AddASN1(asn1.OCTET_STRING, func(b *cryptobyte.Builder) {
						// OuterCertificateBinding
						b.AddASN1(asn1.SEQUENCE, func(b *cryptobyte.Builder) {
							b.AddBytes(t.serial)
							b.AddBytes(t.signature)
							b.AddBytes(t.issuer)
							b.AddASN1Int64(int64(common))
							b.AddASN1(asn1.SEQUENCE, func(b *cryptobyte.Builder) {
								for _, e := range t.extensions[common:] {
									b.AddBytes(e.der)
								}
							})
						})
					})
				})
			})
		})
	})
	return b.BytesOrPanic()
}

// An Alternate is an alternate certificate about to be issued for an outer
// CA's initial TBSCertificate.
type Alternate struct {
	outer                      *tbsCertificate
	issuer, signatureAlgorithm []byte
	common                     int // commonExtensionCount
}

// NewAlternate takes the outer CA's initial TBSCertificate (the
// precertificate TBSCertificate with the poison extension removed, as in
// chain.Verified.TBSCertificate), and the alternate CA's issuer Name and
// signature AlgorithmIdentifier, both DER.
//
// The longest run of final extensions that may be issuer-specific
// (authorityKeyIdentifier, certificatePolicies, issuerAltName,
// cRLDistributionPoints, freshestCRL, authorityInfoAccess, qcStatements) is
// specific to the outer issuer, and the extensions before it are common.
// NewAlternate rejects TBSCertificates that the alternate CA must not issue
// for, including those where an extension that describes the outer issuer is
// common, which the outer CA avoids by putting those extensions last.
func NewAlternate(outerTBS, issuer, signatureAlgorithm []byte) (*Alternate, error) {
	for _, der := range [][]byte{issuer, signatureAlgorithm} {
		s := cryptobyte.String(der)
		if !s.SkipASN1(asn1.SEQUENCE) || !s.Empty() {
			return nil, errors.New("malformed alternate issuer or signature algorithm")
		}
	}
	outer, err := parseTBSCertificate(bytes.Clone(outerTBS))
	if err != nil {
		return nil, err
	}
	a := &Alternate{outer: outer, issuer: bytes.Clone(issuer), signatureAlgorithm: bytes.Clone(signatureAlgorithm)}
	for i, e := range outer.extensions {
		if e.oid.Equal(oidSCTList) || e.oid.Equal(oidPoison) || e.oid.Equal(oidOuterCertificateBinding) {
			return nil, fmt.Errorf("extension %s in initial TBSCertificate", e.oid)
		}
		if _, ok := issuerSpecific[e.oid.String()]; !ok {
			a.common = i + 1
		}
	}
	for _, e := range outer.extensions[:a.common] {
		if issuerSpecific[e.oid.String()] {
			return nil, fmt.Errorf("extension %s, which describes the outer issuer, is followed by a common extension", e.oid)
		}
	}
	return a, nil
}

func integer(n *big.Int) []byte {
	b := &cryptobyte.Builder{}
	b.AddASN1BigInt(n)
	return b.BytesOrPanic()
}

// TBSCertificate returns the DER TBSCertificate of the alternate certificate
// with the given serial number.
func (a *Alternate) TBSCertificate(serial *big.Int) []byte {
	return a.outer.alternate(integer(serial), a.signatureAlgorithm, a.issuer, a.common, nil)
}

// IssuerInfo returns the DER AlternateIssuerInfo for the alternate
// certificate with the given serial number and signature value.
func (a *Alternate) IssuerInfo(serial *big.Int, signature []byte) []byte {
	b := &cryptobyte.Builder{}
	b.AddASN1(asn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1BigInt(serial)
		b.AddBytes(a.signatureAlgorithm)
		b.AddBytes(a.issuer)
		b.AddASN1Int64(int64(a.common))
		b.AddASN1(asn1.SEQUENCE, func(b *cryptobyte.Builder) {}) // no issuerExtensions
		b.AddASN1BitString(signature)
	})
	return b.BytesOrPanic()
}

// TransItem wraps a DER AlternateIssuerInfo in a serialized TransItem, ready
// to be an entry of a SignedCertificateTimestampList.
func TransItem(issuerInfo []byte) ([]byte, error) {
	// The TransItem has to fit in a list with a 16-bit length, along with its
	// own 16-bit length prefix.
	if len(issuerInfo) == 0 || len(issuerInfo) > 1<<16-1-2-4 {
		return nil, fmt.Errorf("AlternateIssuerInfo of %d bytes does not fit in an SCT", len(issuerInfo))
	}
	b := &cryptobyte.Builder{}
	b.AddUint16(versionedTypeAlternateIssuerInfo)
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(issuerInfo) })
	return b.BytesOrPanic(), nil
}

// maxAlternates is the number of AlternateIssuerInfos that Reconstruct
// processes, as an unverified outer certificate can have thousands.
// (section 5)
const maxAlternates = 16

// Reconstruct returns the alternate certificates embedded in an outer
// certificate, as a relying party would reconstruct them. (sections 5, 5.1,
// 5.2)
//
// It returns an error if outerCertificate can't be an outer certificate.
// Embedded AlternateIssuerInfos that can't be decoded, or from which an
// alternate certificate can't be reconstructed, are skipped, and so are those
// after the first maxAlternates.
func Reconstruct(outerCertificate []byte) ([][]byte, error) {
	s := cryptobyte.String(outerCertificate)
	var cert, tbs, signatureAlgorithm cryptobyte.String
	if !s.ReadASN1(&cert, asn1.SEQUENCE) || !s.Empty() ||
		!cert.ReadASN1Element(&tbs, asn1.SEQUENCE) ||
		!cert.ReadASN1Element(&signatureAlgorithm, asn1.SEQUENCE) ||
		!cert.SkipASN1(asn1.BIT_STRING) || !cert.Empty() {
		return nil, errors.New("malformed Certificate")
	}
	outer, err := parseTBSCertificate(tbs)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(outer.signature, signatureAlgorithm) {
		return nil, errors.New("Certificate and TBSCertificate signature algorithms differ")
	}
	final := outer.extensions[len(outer.extensions)-1]
	outer.extensions = outer.extensions[:len(outer.extensions)-1]
	if !final.oid.Equal(oidSCTList) {
		return nil, errors.New("final extension is not an embedded SCT list")
	}
	// There are two layers of OCTET STRING around the SCT list, of which
	// final.value is the contents of the first.
	var octets, list cryptobyte.String
	if !final.value.ReadASN1(&octets, asn1.OCTET_STRING) || !final.value.Empty() ||
		!octets.ReadUint16LengthPrefixed(&list) || !octets.Empty() || list.Empty() {
		return nil, errors.New("malformed SCT list")
	}
	var alternates [][]byte
	var infos int
	for !list.Empty() {
		var sct, info cryptobyte.String
		var versionedType uint16
		if !list.ReadUint16LengthPrefixed(&sct) || sct.Empty() {
			return nil, errors.New("malformed SCT list")
		}
		if !sct.ReadUint16(&versionedType) || versionedType != versionedTypeAlternateIssuerInfo ||
			!sct.ReadUint16LengthPrefixed(&info) || !sct.Empty() {
			continue
		}
		if infos++; infos > maxAlternates {
			continue
		}
		if alternate, ok := outer.reconstruct(info); ok {
			alternates = append(alternates, alternate)
		}
	}
	return alternates, nil
}

// reconstruct returns the alternate certificate described by a DER
// AlternateIssuerInfo embedded in the outer certificate with TBSCertificate
// t, less its final extension.
func (t *tbsCertificate) reconstruct(issuerInfo cryptobyte.String) ([]byte, bool) {
	var info, serial, signatureAlgorithm, issuer, issuerExtensions, signatureValue cryptobyte.String
	var common int64
	if !issuerInfo.ReadASN1(&info, asn1.SEQUENCE) || !issuerInfo.Empty() ||
		!readElement(&info, &serial, asn1.INTEGER) ||
		!info.ReadASN1Element(&signatureAlgorithm, asn1.SEQUENCE) ||
		!info.ReadASN1Element(&issuer, asn1.SEQUENCE) ||
		!info.ReadASN1Integer(&common) ||
		!info.ReadASN1(&issuerExtensions, asn1.SEQUENCE) ||
		!readElement(&info, &signatureValue, asn1.BIT_STRING) || !info.Empty() {
		return nil, false
	}
	if common < 0 || common > int64(len(t.extensions)) {
		return nil, false
	}
	for _, e := range t.extensions[common:] {
		if subjectSpecific[e.oid.String()] {
			return nil, false
		}
	}
	for exts := issuerExtensions; !exts.Empty(); {
		e, ok := readExtension(&exts)
		if !ok || subjectSpecific[e.oid.String()] {
			return nil, false
		}
	}
	b := &cryptobyte.Builder{}
	b.AddASN1(asn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddBytes(t.alternate(serial, signatureAlgorithm, issuer, int(common), issuerExtensions))
		b.AddBytes(signatureAlgorithm)
		b.AddBytes(signatureValue)
	})
	return b.BytesOrPanic(), true
}
