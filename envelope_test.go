package protocol

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
)

// testHeader returns a valid header with a recognisable rid and H(pk_E).
func testHeader() Header {
	h := Header{Version: Version, Suite: SuiteV1}
	h.RoundID[0], h.PKEHash[31] = 0xAA, 0xBB
	return h
}

// testEnvelope builds an envelope whose c0 bytes are all 1 and ct bytes all 2.
func testEnvelope(t testing.TB) []byte {
	t.Helper()
	c, err := BuildEnvelope(testHeader(), bytes.Repeat([]byte{1}, KEMCiphertextSize), bytes.Repeat([]byte{2}, CiphertextSize))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestBuildParseRoundTrip(t *testing.T) {
	c := testEnvelope(t)
	if len(c) != EnvelopeSize {
		t.Fatalf("len = %d, want %d", len(c), EnvelopeSize)
	}
	hdr, _ := testHeader().MarshalBinary()
	if !bytes.Equal(c[:HeaderSize], hdr) {
		t.Fatal("envelope does not start with the header")
	}
	e, err := ParseEnvelope(c)
	if err != nil {
		t.Fatal(err)
	}
	if e.Header != testHeader() || !bytes.Equal(e.C0, c[HeaderSize:HeaderSize+KEMCiphertextSize]) || !bytes.Equal(e.CT, c[HeaderSize+KEMCiphertextSize:]) {
		t.Fatal("parsed parts differ from the built ones")
	}
	c[HeaderSize] ^= 1
	c[EnvelopeSize-1] ^= 1
	if e.C0[0] != 1 || e.CT[CiphertextSize-1] != 2 {
		t.Fatal("parsed parts alias the envelope")
	}
}

func TestBuildEnvelopeRejects(t *testing.T) {
	c0, ct := make([]byte, KEMCiphertextSize), make([]byte, CiphertextSize)
	otherVersion, otherSuite := testHeader(), testHeader()
	otherVersion.Version = 2
	otherSuite.Suite = 2
	cases := map[string]struct {
		h      Header
		c0, ct []byte
		want   error
	}{
		"other version": {otherVersion, c0, ct, ErrUnsupported},
		"other suite":   {otherSuite, c0, ct, ErrUnsupported},
		"short c0":      {testHeader(), c0[1:], ct, ErrEnvelopeSize},
		"long ct":       {testHeader(), c0, append(bytes.Clone(ct), 0), ErrEnvelopeSize},
		"no ct":         {testHeader(), c0, nil, ErrEnvelopeSize},
	}
	for name, tc := range cases {
		if _, err := BuildEnvelope(tc.h, tc.c0, tc.ct); !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", name, err, tc.want)
		}
	}
}

func TestParseEnvelopeRejects(t *testing.T) {
	valid := testEnvelope(t)
	otherVersion := bytes.Clone(valid)
	otherVersion[0] = 2
	otherSuite := bytes.Clone(valid)
	otherSuite[2] = 2
	cases := map[string]struct {
		c    []byte
		want error
	}{
		"nil":           {nil, ErrEnvelopeSize},
		"short":         {valid[:EnvelopeSize-1], ErrEnvelopeSize},
		"long":          {append(bytes.Clone(valid), 0), ErrEnvelopeSize},
		"other version": {otherVersion, ErrUnsupported},
		"other suite":   {otherSuite, ErrUnsupported},
	}
	for name, tc := range cases {
		if _, err := ParseEnvelope(tc.c); !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", name, err, tc.want)
		}
	}
}

// The expected values below were computed independently with Python's
// hashlib and hmac modules.

func TestSignedMessage(t *testing.T) {
	if got := hex.EncodeToString(SignedMessage([]byte{1, 2, 3})); got != "61706f636d2f7369672f7631010203" {
		t.Fatalf("SignedMessage = %s", got)
	}
}

func TestReceiptKnownAnswer(t *testing.T) {
	c := bytes.Repeat([]byte{0x11}, EnvelopeSize)
	sigma := bytes.Repeat([]byte{0x22}, 384)
	d := Receipt(c, sigma)
	if got := hex.EncodeToString(d[:]); got != "5301a63116c2b12fb884f64b78664d38b6c6cefcb84160614a92ba378ec756f2" {
		t.Fatalf("Receipt = %s", got)
	}
}

func TestStagingDigestKnownAnswer(t *testing.T) {
	kEph := make([]byte, RoundKeySize)
	var d [HashSize]byte
	for i := range kEph {
		kEph[i], d[i] = byte(i), byte(32+i)
	}
	e, err := StagingDigest(kEph, d)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(e[:]); got != "395b1c0d4516cf60b3f9a6ec07b42265685085e80a9460800b5f9a52c9f476be" {
		t.Fatalf("StagingDigest = %s", got)
	}
}

func TestStagingDigestRejectsKeySize(t *testing.T) {
	for _, n := range []int{0, 16, RoundKeySize - 1, RoundKeySize + 1} {
		if _, err := StagingDigest(make([]byte, n), [HashSize]byte{}); !errors.Is(err, ErrKeySize) {
			t.Errorf("%d-byte key: err = %v, want ErrKeySize", n, err)
		}
	}
}

// FuzzParseEnvelope checks that whatever ParseEnvelope accepts, BuildEnvelope
// turns back into the same bytes, and that it fails only with its own errors.
func FuzzParseEnvelope(f *testing.F) {
	f.Add(testEnvelope(f))
	f.Add(make([]byte, EnvelopeSize))
	f.Add([]byte{1})
	f.Fuzz(func(t *testing.T, c []byte) {
		e, err := ParseEnvelope(c)
		if err != nil {
			if !errors.Is(err, ErrEnvelopeSize) && !errors.Is(err, ErrUnsupported) {
				t.Fatalf("unexpected error %v", err)
			}
			return
		}
		again, err := BuildEnvelope(e.Header, e.C0, e.CT)
		if err != nil || !bytes.Equal(again, c) {
			t.Fatalf("BuildEnvelope does not give the envelope back: %v", err)
		}
	})
}
