package pqooc

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"filippo.io/torchwood"
	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/mod/sumdb/tlog"
)

var testOIDs = map[string]asn1.ObjectIdentifier{
	"SKI": {2, 5, 29, 14}, "KU": {2, 5, 29, 15}, "SAN": {2, 5, 29, 17}, "BC": {2, 5, 29, 19},
	"EKU": {2, 5, 29, 37}, "AKI": {2, 5, 29, 35}, "CP": {2, 5, 29, 32}, "IAN": {2, 5, 29, 18},
	"CRLDP": {2, 5, 29, 31}, "freshestCRL": {2, 5, 29, 46}, "AIA": {1, 3, 6, 1, 5, 5, 7, 1, 1},
	"qcStatements": {1, 3, 6, 1, 5, 5, 7, 1, 3}, "unknown": {1, 3, 6, 1, 4, 1, 32473, 1},
	"SCT": oidSCTList, "poison": oidPoison, "binding": oidOuterCertificateBinding,
}

// outerCA is a traditional CA that issues certificates with a chosen order of
// extensions.
type outerCA struct {
	key, subjectKey *ecdsa.PrivateKey
	cert            *x509.Certificate
	// x509Order is a certificate with the extensions of crypto/x509, in the
	// order it puts them in.
	x509Order *x509.Certificate
}

func newOuterCA(t *testing.T) *outerCA {
	t.Helper()
	ca := &outerCA{}
	var err error
	if ca.key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatal(err)
	}
	if ca.subjectKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Outer CA"},
		NotBefore:             time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, ca.key.Public(), ca.key)
	if err != nil {
		t.Fatal(err)
	}
	if ca.cert, err = x509.ParseCertificate(der); err != nil {
		t.Fatal(err)
	}
	if ca.x509Order, err = x509.ParseCertificate(ca.issue(t, nil)); err != nil {
		t.Fatal(err)
	}
	return ca
}

// issue returns a certificate with exactly the given extensions or, if there
// are none, with the extensions of crypto/x509. Certificates with the same
// extensions have the same TBSCertificate.
func (ca *outerCA) issue(t *testing.T, extensions []pkix.Extension) []byte {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber:    big.NewInt(0x0a0b0c0d0e0f),
		Subject:         pkix.Name{CommonName: "example.com"},
		NotBefore:       time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:        time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC),
		ExtraExtensions: extensions,
	}
	parent := *ca.cert
	if extensions == nil {
		policy, err := x509.OIDFromInts([]uint64{2, 23, 140, 1, 2, 1})
		if err != nil {
			t.Fatal(err)
		}
		template.DNSNames = []string{"example.com"}
		template.KeyUsage = x509.KeyUsageDigitalSignature
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		template.BasicConstraintsValid = true
		template.SubjectKeyId = []byte{1, 2, 3, 4}
		template.IssuingCertificateURL = []string{"http://outer.example/ca"}
		template.CRLDistributionPoints = []string{"http://outer.example/crl"}
		template.Policies = []x509.OID{policy}
	} else {
		parent.SubjectKeyId = nil // or crypto/x509 adds an authorityKeyIdentifier
	}
	der, err := x509.CreateCertificate(rand.Reader, template, &parent, ca.subjectKey.Public(), ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// extensions returns the extensions named in order, like "SAN AKI", with the
// values that crypto/x509 gave them, if any.
func (ca *outerCA) extensions(t *testing.T, order string) []pkix.Extension {
	t.Helper()
	var extensions []pkix.Extension
	for _, name := range strings.Fields(order) {
		oid, ok := testOIDs[name]
		if !ok {
			t.Fatalf("unknown extension %q", name)
		}
		e := pkix.Extension{Id: oid, Value: []byte{0x30, 0x00}}
		for _, x := range ca.x509Order.Extensions {
			if x.Id.Equal(oid) {
				e = x
			}
		}
		extensions = append(extensions, e)
	}
	return extensions
}

// split returns the DER elements of a DER SEQUENCE.
func split(t *testing.T, der []byte) [][]byte {
	t.Helper()
	var values []asn1.RawValue
	if rest, err := asn1.Unmarshal(der, &values); err != nil || len(rest) != 0 {
		t.Fatalf("splitting SEQUENCE: %v", err)
	}
	var elements [][]byte
	for _, v := range values {
		elements = append(elements, v.FullBytes)
	}
	return elements
}

func marshal(t *testing.T, v any) []byte {
	t.Helper()
	der, err := asn1.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// join returns the DER SEQUENCE of DER elements.
func join(t *testing.T, elements ...[]byte) []byte {
	t.Helper()
	return marshal(t, asn1.RawValue{
		Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true,
		Bytes: slices.Concat(elements...),
	})
}

func certificate(t *testing.T, tbs, signatureAlgorithm, signature []byte) []byte {
	t.Helper()
	return join(t, tbs, signatureAlgorithm,
		marshal(t, asn1.BitString{Bytes: signature, BitLength: 8 * len(signature)}))
}

// sctList returns an embedded SCT list extension.
func sctList(t *testing.T, scts ...[]byte) pkix.Extension {
	t.Helper()
	b := &cryptobyte.Builder{}
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		for _, sct := range scts {
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(sct) })
		}
	})
	return pkix.Extension{Id: oidSCTList, Value: marshal(t, b.BytesOrPanic())}
}

// alternateIssuerInfo is the AlternateIssuerInfo of section 4.2 and,
// without the signatureValue, the OuterCertificateBinding of section 4.3.
type alternateIssuerInfo struct {
	CertSerialNumber     *big.Int
	SignatureAlgorithm   asn1.RawValue
	Issuer               asn1.RawValue
	CommonExtensionCount int
	IssuerExtensions     []pkix.Extension
	SignatureValue       asn1.BitString `asn1:"optional"`
}

func (i alternateIssuerInfo) transItem(t *testing.T) []byte {
	t.Helper()
	item, err := TransItem(marshal(t, i))
	if err != nil {
		t.Fatal(err)
	}
	return item
}

func sameExtensions(a, b []pkix.Extension) bool {
	return slices.EqualFunc(a, b, func(a, b pkix.Extension) bool {
		return a.Id.Equal(b.Id) && a.Critical == b.Critical && bytes.Equal(a.Value, b.Value)
	})
}

var (
	// v1SCT is a SignedCertificateTimestamp, as in RFC 6962.
	v1SCT = slices.Concat([]byte{0}, make([]byte, 32+8+2), []byte{4, 3, 0, 2, 0x30, 0})

	testIssuer             = TrustAnchorID{0x81, 0xfd, 0x59, 0x01}.DistinguishedName()
	testSignatureAlgorithm = SignatureAlgorithm
	testSerial             = big.NewInt(0x0102030405060708)
	testSignature          = []byte("signature")
)

func TestAlternate(t *testing.T) {
	ca := newOuterCA(t)
	for _, test := range []struct {
		order  string
		common int
	}{
		{"KU EKU BC SAN AKI AIA CP CRLDP", 4},
		{"KU EKU BC CP SAN AKI AIA CRLDP", 5},
		{"SAN unknown AKI CP IAN CRLDP freshestCRL AIA qcStatements", 2},
		{"SAN SKI", 2},
		{"CP AKI", 0},
	} {
		t.Run(test.order, func(t *testing.T) {
			extensions := ca.extensions(t, test.order)
			initial, err := x509.ParseCertificate(ca.issue(t, extensions))
			if err != nil {
				t.Fatal(err)
			}
			a, err := NewAlternate(initial.RawTBSCertificate, testIssuer, testSignatureAlgorithm)
			if err != nil {
				t.Fatal(err)
			}

			tbs := a.TBSCertificate(testSerial)
			want := certificate(t, tbs, testSignatureAlgorithm, testSignature)
			alt, err := x509.ParseCertificate(want)
			if err != nil {
				t.Fatal(err)
			}
			if alt.Version != 3 || alt.SerialNumber.Cmp(testSerial) != 0 ||
				!bytes.Equal(alt.RawIssuer, testIssuer) ||
				!alt.NotBefore.Equal(initial.NotBefore) || !alt.NotAfter.Equal(initial.NotAfter) ||
				!bytes.Equal(alt.RawSubject, initial.RawSubject) ||
				!bytes.Equal(alt.RawSubjectPublicKeyInfo, initial.RawSubjectPublicKeyInfo) {
				t.Errorf("alternate TBSCertificate %x does not match initial TBSCertificate %x", tbs, initial.RawTBSCertificate)
			}
			if len(alt.Extensions) != test.common+1 || !sameExtensions(alt.Extensions[:test.common], initial.Extensions[:test.common]) {
				t.Fatalf("alternate extensions = %v, want the first %d of %v and a binding", alt.Extensions, test.common, initial.Extensions)
			}
			ext := alt.Extensions[test.common]
			if !ext.Id.Equal(oidOuterCertificateBinding) || ext.Critical {
				t.Errorf("final alternate extension = %v", ext)
			}
			var binding alternateIssuerInfo
			if rest, err := asn1.Unmarshal(ext.Value, &binding); err != nil || len(rest) != 0 {
				t.Fatalf("parsing OuterCertificateBinding %x: %v", ext.Value, err)
			}
			if binding.CertSerialNumber.Cmp(initial.SerialNumber) != 0 ||
				!bytes.Equal(binding.SignatureAlgorithm.FullBytes, split(t, initial.RawTBSCertificate)[2]) ||
				!bytes.Equal(binding.Issuer.FullBytes, initial.RawIssuer) ||
				binding.CommonExtensionCount != test.common ||
				!sameExtensions(binding.IssuerExtensions, initial.Extensions[test.common:]) {
				t.Errorf("OuterCertificateBinding = %+v", binding)
			}

			info := a.IssuerInfo(testSerial, testSignature)
			if want := marshal(t, alternateIssuerInfo{
				CertSerialNumber:     testSerial,
				SignatureAlgorithm:   asn1.RawValue{FullBytes: testSignatureAlgorithm},
				Issuer:               asn1.RawValue{FullBytes: testIssuer},
				CommonExtensionCount: test.common,
				SignatureValue:       asn1.BitString{Bytes: testSignature, BitLength: 8 * len(testSignature)},
			}); !bytes.Equal(info, want) {
				t.Errorf("IssuerInfo() = %x, want %x", info, want)
			}
			item, err := TransItem(info)
			if err != nil {
				t.Fatal(err)
			}
			if want := slices.Concat([]byte{0xe0, 0, byte(len(info) >> 8), byte(len(info))}, info); !bytes.Equal(item, want) {
				t.Errorf("TransItem() = %x, want %x", item, want)
			}

			outer := ca.issue(t, append(extensions, sctList(t, v1SCT, item)))
			got, err := Reconstruct(outer)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != 1 || !bytes.Equal(got[0], want) {
				t.Errorf("Reconstruct() = %x, want %x", got, want)
			}
		})
	}
}

func TestNewAlternateErrors(t *testing.T) {
	ca := newOuterCA(t)
	if _, err := NewAlternate(ca.x509Order.RawTBSCertificate, testIssuer, testSignatureAlgorithm); err == nil {
		t.Error("NewAlternate() succeeded with the extension order of crypto/x509")
	} else if !strings.Contains(err.Error(), "2.5.29.35") {
		t.Errorf("NewAlternate() = %v, want an error about the authorityKeyIdentifier", err)
	}
	for _, order := range []string{
		"SAN AKI BC", "IAN SAN", "SAN CRLDP KU CP", "freshestCRL unknown", "AIA CP SKI AKI",
		"SAN SCT", "SAN poison AKI", "binding", "SAN AKI binding", "SAN AKI SAN", "SAN CP AKI CP",
	} {
		tbs := split(t, ca.issue(t, ca.extensions(t, order)))[0]
		if _, err := NewAlternate(tbs, testIssuer, testSignatureAlgorithm); err == nil {
			t.Errorf("NewAlternate() succeeded with extensions %q", order)
		}
	}

	f := split(t, split(t, ca.issue(t, ca.extensions(t, "KU SAN AKI")))[0])
	if len(f) != 8 {
		t.Fatalf("TBSCertificate has %d fields", len(f))
	}
	tbs := join(t, f...)
	if _, err := NewAlternate(tbs, testIssuer, testSignatureAlgorithm); err != nil {
		t.Fatal(err)
	}
	with := func(field int, value string) []byte {
		g := slices.Clone(f)
		g[field] = unhex(t, value)
		return join(t, g...)
	}
	uniqueID := unhex(t, "81020001")
	for name, tbs := range map[string][]byte{
		"empty":                          nil,
		"trailing data":                  append(slices.Clone(tbs), 0),
		"v1":                             join(t, f[1:]...),
		"v2":                             with(0, "a003020101"),
		"long serialNumber":              with(1, "02020001"),
		"issuerUniqueID":                 join(t, slices.Insert(slices.Clone(f), 7, uniqueID)...),
		"subjectUniqueID":                join(t, slices.Insert(slices.Clone(f), 7, []byte{0x82, 2, 0, 1})...),
		"no extensions":                  join(t, f[:7]...),
		"empty extensions":               with(7, "a3023000"),
		"extensions with trailing data":  with(7, "a30f 300b 3009 0603551d11 04023000 0500"),
		"extension with trailing data":   with(7, "a30f 300d 300b 0603551d11 04023000 0500"),
		"extension without value":        with(7, "a309 3007 3005 0603551d11"),
		"non-critical extension, in BER": with(7, "a310 300e 300c 0603551d11 010100 04023000"),
		"critical extension, in BER":     with(7, "a310 300e 300c 0603551d11 010101 04023000"),
	} {
		if _, err := NewAlternate(tbs, testIssuer, testSignatureAlgorithm); err == nil {
			t.Errorf("%s: NewAlternate() succeeded", name)
		}
	}
	if _, err := NewAlternate(with(7, "a310 300e 300c 0603551d11 0101ff 04023000"), testIssuer, testSignatureAlgorithm); err != nil {
		t.Errorf("NewAlternate() with a critical extension = %v", err)
	}
	for name, der := range map[string][]byte{
		"empty": nil, "not a SEQUENCE": {0x05, 0x00}, "trailing data": {0x30, 0x00, 0x00},
	} {
		if _, err := NewAlternate(tbs, der, testSignatureAlgorithm); err == nil {
			t.Errorf("NewAlternate() succeeded with issuer: %s", name)
		}
		if _, err := NewAlternate(tbs, testIssuer, der); err == nil {
			t.Errorf("NewAlternate() succeeded with signature algorithm: %s", name)
		}
	}
}

// TestIssuerSpecific checks that NewAlternate never makes an extension
// issuer-specific that section 4.1 forbids from being so.
func TestIssuerSpecific(t *testing.T) {
	ca := newOuterCA(t)
	if len(subjectSpecific) != 9 {
		t.Errorf("%d extensions must not be issuer-specific, want 9", len(subjectSpecific))
	}
	for s := range subjectSpecific {
		if _, ok := issuerSpecific[s]; ok {
			t.Errorf("extension %s may be issuer-specific", s)
		}
		var oid asn1.ObjectIdentifier
		for c := range strings.SplitSeq(s, ".") {
			n, err := strconv.Atoi(c)
			if err != nil {
				t.Fatal(err)
			}
			oid = append(oid, n)
		}
		extensions := ca.extensions(t, "qcStatements unknown CP")
		extensions[1].Id = oid
		a, err := NewAlternate(split(t, ca.issue(t, extensions))[0], testIssuer, testSignatureAlgorithm)
		if err != nil {
			t.Fatal(err)
		}
		if a.common != 2 {
			t.Errorf("extension %s is issuer-specific: %d common extensions, want 2", s, a.common)
		}
		extensions[0].Id = testOIDs["AKI"]
		if _, err := NewAlternate(split(t, ca.issue(t, extensions))[0], testIssuer, testSignatureAlgorithm); err == nil {
			t.Errorf("NewAlternate() succeeded with extension %s after an authorityKeyIdentifier", s)
		}
	}
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestTransItemErrors(t *testing.T) {
	for _, n := range []int{0, 1<<16 - 6, 1 << 16} {
		if _, err := TransItem(make([]byte, n)); err == nil {
			t.Errorf("TransItem() succeeded with %d bytes", n)
		}
	}
	if _, err := TransItem(make([]byte, 1<<16-7)); err != nil {
		t.Error(err)
	}
}

func TestReconstruct(t *testing.T) {
	ca := newOuterCA(t)
	extensions := ca.extensions(t, "KU SAN CP AKI")
	info := alternateIssuerInfo{
		CertSerialNumber:     testSerial,
		SignatureAlgorithm:   asn1.RawValue{FullBytes: testSignatureAlgorithm},
		Issuer:               asn1.RawValue{FullBytes: testIssuer},
		CommonExtensionCount: 2,
		SignatureValue:       asn1.BitString{Bytes: testSignature, BitLength: 8 * len(testSignature)},
	}
	with := func(change func(*alternateIssuerInfo)) []byte {
		i := info
		change(&i)
		return i.transItem(t)
	}
	item := info.transItem(t)

	// AlternateIssuerInfos that a relying party accepts, even though
	// NewAlternate wouldn't make them, and the extensions of their alternate
	// certificates.
	for name, test := range map[string]struct {
		item []byte
		want string
	}{
		"all extensions common": {with(func(i *alternateIssuerInfo) { i.CommonExtensionCount = 4 }), "KU SAN CP AKI binding"},
		"issuer extensions": {with(func(i *alternateIssuerInfo) {
			i.IssuerExtensions = ca.extensions(t, "unknown AIA")
		}), "KU SAN unknown AIA binding"},
	} {
		alternates, err := Reconstruct(ca.issue(t, append(slices.Clone(extensions), sctList(t, test.item))))
		if err != nil || len(alternates) != 1 {
			t.Errorf("%s: Reconstruct() = %x, %v", name, alternates, err)
			continue
		}
		alt, err := x509.ParseCertificate(alternates[0])
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		var got []string
		for _, e := range alt.Extensions {
			for name, oid := range testOIDs {
				if e.Id.Equal(oid) {
					got = append(got, name)
				}
			}
		}
		if strings.Join(got, " ") != test.want {
			t.Errorf("%s: alternate extensions = %q, want %q", name, got, test.want)
		}
	}

	// SCTs that are skipped.
	skipped := map[string][]byte{
		"v1 SCT":                     v1SCT,
		"one byte":                   {0xe0},
		"other versioned type":       append([]byte{0xe0, 0x01}, item[2:]...),
		"empty contents":             {0xe0, 0x00, 0x00, 0x00},
		"trailing data":              append(slices.Clone(item), 0),
		"truncated":                  item[:len(item)-1],
		"not AlternateIssuerInfo":    {0xe0, 0x00, 0x00, 0x02, 0x30, 0x00},
		"too many common extensions": with(func(i *alternateIssuerInfo) { i.CommonExtensionCount = 5 }),
		"negative common extensions": with(func(i *alternateIssuerInfo) { i.CommonExtensionCount = -1 }),
		"subjectAltName specific to outer issuer": with(func(i *alternateIssuerInfo) { i.CommonExtensionCount = 1 }),
		"keyUsage specific to outer issuer":       with(func(i *alternateIssuerInfo) { i.CommonExtensionCount = 0 }),
		"subjectAltName specific to alternate issuer": with(func(i *alternateIssuerInfo) {
			i.IssuerExtensions = ca.extensions(t, "unknown SAN")
		}),
		"signatureValue with non-zero padding": with(func(i *alternateIssuerInfo) { i.SignatureValue.BitLength-- }),
	}
	for name, sct := range skipped {
		alternates, err := Reconstruct(ca.issue(t, append(slices.Clone(extensions), sctList(t, sct))))
		if err != nil || len(alternates) != 0 {
			t.Errorf("%s: Reconstruct() = %x, %v", name, alternates, err)
		}
	}
	scts := [][]byte{item}
	for _, sct := range skipped {
		scts = append(scts, sct)
	}
	scts = append(scts, with(func(i *alternateIssuerInfo) { i.CertSerialNumber = big.NewInt(2) }))
	outer := ca.issue(t, append(slices.Clone(extensions), sctList(t, scts...)))
	alternates, err := Reconstruct(outer)
	if err != nil || len(alternates) != 2 {
		t.Fatalf("Reconstruct() = %x, %v, want two alternate certificates", alternates, err)
	}
	for i, serial := range []*big.Int{testSerial, big.NewInt(2)} {
		alt, err := x509.ParseCertificate(alternates[i])
		if err != nil {
			t.Fatal(err)
		}
		if alt.SerialNumber.Cmp(serial) != 0 || !bytes.Equal(alt.Signature, testSignature) {
			t.Errorf("alternate certificate %d has serial %x and signature %x", i, alt.SerialNumber, alt.Signature)
		}
	}

	// AlternateIssuerInfos past the limit are skipped, whether or not the
	// ones before them are.
	scts = [][]byte{skipped["not AlternateIssuerInfo"]}
	for range maxAlternates {
		scts = append(scts, item)
	}
	alternates, err = Reconstruct(ca.issue(t, append(slices.Clone(extensions), sctList(t, scts...))))
	if err != nil || len(alternates) != maxAlternates-1 {
		t.Errorf("Reconstruct() = %d alternate certificates, %v, want %d", len(alternates), err, maxAlternates-1)
	}

	// Certificates that can't be outer certificates.
	f := split(t, outer)
	octets := func(s string) []byte { return marshal(t, unhex(t, s)) }
	for name, cert := range map[string][]byte{
		"empty":                    nil,
		"trailing data":            append(slices.Clone(outer), 0),
		"no signatureValue":        join(t, f[:2]...),
		"other signatureAlgorithm": join(t, f[0], testSignatureAlgorithm, f[2]),
		"no SCT list":              ca.issue(t, extensions),
		"SCT list not final":       ca.issue(t, slices.Insert(slices.Clone(extensions), 2, sctList(t, item))),
		"empty SCT list":           ca.issue(t, append(slices.Clone(extensions), sctList(t))),
		"empty SCT":                ca.issue(t, append(slices.Clone(extensions), sctList(t, item, nil))),
		"SCT list with trailing data": ca.issue(t, append(slices.Clone(extensions),
			pkix.Extension{Id: oidSCTList, Value: octets("0003 0001 00 00")})),
		"truncated SCT list": ca.issue(t, append(slices.Clone(extensions),
			pkix.Extension{Id: oidSCTList, Value: octets("0004 0001 00")})),
		"SCT list in one OCTET STRING": ca.issue(t, append(slices.Clone(extensions),
			pkix.Extension{Id: oidSCTList, Value: unhex(t, "0003 0001 00")})),
	} {
		if alternates, err := Reconstruct(cert); err == nil {
			t.Errorf("%s: Reconstruct() = %x", name, alternates)
		}
	}
}

// testLog is an in-memory Merkle tree.
type testLog struct {
	size   int64
	hashes []tlog.Hash
}

func (l *testLog) ReadHashes(indexes []int64) ([]tlog.Hash, error) {
	hashes := make([]tlog.Hash, len(indexes))
	for i, index := range indexes {
		hashes[i] = l.hashes[index]
	}
	return hashes, nil
}

func (l *testLog) add(t *testing.T, entry []byte) {
	t.Helper()
	hashes, err := tlog.StoredHashes(l.size, entry, l)
	if err != nil {
		t.Fatal(err)
	}
	l.hashes = append(l.hashes, hashes...)
	l.size++
}

// TestMerkleTreeCertificate issues a Merkle Tree Certificate as the alternate
// certificate of an outer certificate, and verifies its reconstruction.
func TestMerkleTreeCertificate(t *testing.T) {
	const logNumber, index, start, end = 1, 9, 8, 11
	id, err := ParseTrustAnchorID("32473.1")
	if err != nil {
		t.Fatal(err)
	}
	origin := id.LogOrigin(logNumber)
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	signer, err := torchwood.NewCosignatureSigner(id.Name(), key)
	if err != nil {
		t.Fatal(err)
	}

	ca := newOuterCA(t)
	extensions := ca.extensions(t, "KU EKU BC SAN CP AKI AIA CRLDP")
	initial := split(t, ca.issue(t, extensions))[0]
	a, err := NewAlternate(initial, id.DistinguishedName(), SignatureAlgorithm)
	if err != nil {
		t.Fatal(err)
	}

	// The entry does not depend on the serial number, which is not known
	// until the entry is sequenced, here as entry 9 of log 1.
	entry, err := LogEntry(a.TBSCertificate(big.NewInt(0)))
	if err != nil {
		t.Fatal(err)
	}
	log := &testLog{}
	for log.size < end {
		if log.size == index {
			log.add(t, entry)
		} else {
			log.add(t, []byte{0, 0, 0, 0}) // null_entry
		}
	}
	serial := SerialNumber(logNumber, index)
	hash, err := torchwood.SubtreeHash(start, end, log)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := signer.SignSubtreeRaw(origin, start, end, hash)
	if err != nil {
		t.Fatal(err)
	}
	inclusionProof, err := torchwood.ProveRecordInSubtree(start, end, index, log)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := (&Proof{Start: start, End: end, InclusionProof: inclusionProof,
		Signatures: []Cosignature{{CosignerID: id, Signature: sig}}}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	item, err := TransItem(a.IssuerInfo(serial, proof))
	if err != nil {
		t.Fatal(err)
	}

	outer := ca.issue(t, append(extensions, sctList(t, v1SCT, item, v1SCT)))
	if c, err := x509.ParseCertificate(outer); err != nil {
		t.Fatal(err)
	} else if err := c.CheckSignatureFrom(ca.cert); err != nil {
		t.Fatal(err)
	}
	alternates, err := Reconstruct(outer)
	if err != nil || len(alternates) != 1 {
		t.Fatalf("Reconstruct() = %x, %v", alternates, err)
	}
	if want := certificate(t, a.TBSCertificate(serial), SignatureAlgorithm, proof); !bytes.Equal(alternates[0], want) {
		t.Errorf("Reconstruct() = %x, want %x", alternates[0], want)
	}

	// Verify the alternate certificate as a relying party would. (MTC 7.2)
	fields := split(t, alternates[0])
	var signatureValue asn1.BitString
	if _, err := asn1.Unmarshal(fields[2], &signatureValue); err != nil {
		t.Fatal(err)
	}
	p, err := ParseProof(signatureValue.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	tbs := split(t, fields[0])
	var serialNumber *big.Int
	if _, err := asn1.Unmarshal(tbs[1], &serialNumber); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(tbs[3], id.DistinguishedName()) || serialNumber.Uint64()>>48 != uint64(logNumber) {
		t.Errorf("issuer = %x, serial number = %d", tbs[3], serialNumber)
	}
	e, err := LogEntry(fields[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := torchwood.CheckRecordInSubtree(p.InclusionProof, p.Start, p.End, hash,
		int64(serialNumber.Uint64()&(1<<48-1)), tlog.RecordHash(e)); err != nil {
		t.Errorf("CheckRecordInSubtree() = %v", err)
	}
	if len(p.Signatures) != 1 || !bytes.Equal(p.Signatures[0].CosignerID, id) ||
		!signer.Verifier().VerifySubtreeRaw(origin, p.Start, p.End, hash, p.Signatures[0].Signature) {
		t.Errorf("signatures = %v", p.Signatures)
	}
}
