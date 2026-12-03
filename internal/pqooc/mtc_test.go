package pqooc

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	"golang.org/x/mod/sumdb/tlog"
)

func TestTrustAnchorID(t *testing.T) {
	id, err := ParseTrustAnchorID("32473.1")
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(id); got != "81fd5901" {
		t.Errorf("binary representation = %s", got)
	}
	if got := id.String(); got != "32473.1" {
		t.Errorf("String() = %q", got)
	}
	if got := id.Name(); got != "oid/1.3.6.1.4.1.32473.1" {
		t.Errorf("Name() = %q", got)
	}
	if got := id.LogOrigin(42); got != "oid/1.3.6.1.4.1.32473.1.0.42" {
		t.Errorf("LogOrigin() = %q", got)
	}
	// draft-ietf-plants-merkle-tree-certs-07, Section 5.1.
	if got := hex.EncodeToString(id.DistinguishedName()); got != "30143112301006082b060105050719030d0481fd5901" {
		t.Errorf("DistinguishedName() = %s", got)
	}
	if got := SerialNumber(2, 5).String(); got != "562949953421317" {
		t.Errorf("SerialNumber(2, 5) = %s", got)
	}

	for _, s := range []string{"", "1.", ".1", "01", "1..2", "-1", "a", "1" + strings.Repeat(".1", 32)} {
		if _, err := ParseTrustAnchorID(s); err == nil {
			t.Errorf("ParseTrustAnchorID(%q) succeeded", s)
		}
	}
	for _, s := range []string{"", "81", "8001", "8280808080808080808001"} {
		id, _ := hex.DecodeString(s)
		if got := TrustAnchorID(id).String(); got != "invalid" {
			t.Errorf("TrustAnchorID(%s).String() = %q", s, got)
		}
	}
}

func TestProof(t *testing.T) {
	p := &Proof{Start: 8, End: 11, InclusionProof: []tlog.Hash{{1}, {2}}, Signatures: []Cosignature{
		{CosignerID: TrustAnchorID{0x81, 0xfd, 0x59, 0x02}, Signature: []byte("b")},
		{CosignerID: TrustAnchorID{0x83, 0x7f}, Signature: []byte("a")},
	}}
	b, err := p.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	want := "0000" + "000000000008" + "00000000000b" + "0040" + "01" + strings.Repeat("00", 31) +
		"02" + strings.Repeat("00", 31) + "00000e" + "02837f" + "000161" + "0481fd5902" + "000162"
	if got := hex.EncodeToString(b); got != want {
		t.Errorf("Marshal() = %s, want %s", got, want)
	}
	got, err := ParseProof(b)
	if err != nil {
		t.Fatal(err)
	}
	if b2, err := got.Marshal(); err != nil || !bytes.Equal(b, b2) {
		t.Errorf("ParseProof() = %+v", got)
	}

	p.Signatures[1].CosignerID = p.Signatures[0].CosignerID
	if _, err := p.Marshal(); err == nil {
		t.Error("Marshal() succeeded with a duplicate cosigner ID")
	}
	for _, s := range []string{"", want[:len(want)-2], want + "00", "0001ff" + want[4:],
		strings.Replace(want, "02837f", "03837f00", 1)} {
		b, _ := hex.DecodeString(s)
		if _, err := ParseProof(b); err == nil {
			t.Errorf("ParseProof(%s) succeeded", s)
		}
	}
}
