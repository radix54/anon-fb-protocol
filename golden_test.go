package protocol_test

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/mlkem/mlkemtest"
	"crypto/sha3"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	protocol "github.com/radix54/anon-fb-protocol"
	"github.com/radix54/crypto-envelope/kem"
	"github.com/radix54/crypto-envelope/keyfile"
	"github.com/radix54/crypto-envelope/pad"
	"github.com/radix54/crypto-envelope/wrap"
	lrs "github.com/radix54/crypto-lrs"
	"github.com/radix54/crypto-lrs/lsag"
)

// golden is testdata/golden-v1.json: one feedback item built from fixed
// inputs through every protocol step (testdata/README.md). Fields are hex,
// except Message, Signer and LSAGSeed.
type golden struct {
	Seed, Random, RoundID, Message, KEph string
	Ring                                 []string
	Signer                               int
	SignerSecret, LSAGSeed               string
	SharedKey, PKEHash, Header, Envelope string
	Signature, Tag, Receipt              string
	StagingDigest                        string
}

// TestGoldenVector rebuilds the golden item step by step and compares every
// intermediate value: the client steps, the server checks and the
// Evaluator's decryption.
func TestGoldenVector(t *testing.T) {
	v := loadGolden(t)
	seed, rid, msg := unhex(t, v.Seed), unhex(t, v.RoundID), []byte(v.Message)

	// The key file rebuilds pk_E, whose fingerprint the header carries.
	dk, err := keyfile.Decode(seed)
	if err != nil {
		t.Fatal(err)
	}
	fp := protocol.PKEHash(dk.EncapsulationKey().Bytes())
	check(t, "H(pk_E)", fp[:], v.PKEHash)

	// Client steps 2 to 5: validate and pad, header, encapsulate and encrypt.
	if err := protocol.ValidateMessage(msg); err != nil {
		t.Fatal(err)
	}
	p, err := pad.Pad(msg)
	if err != nil {
		t.Fatal(err)
	}
	h := protocol.Header{Version: protocol.Version, Suite: protocol.SuiteV1, PKEHash: fp}
	copy(h.RoundID[:], rid)
	hdr, err := h.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	check(t, "header", hdr, v.Header)
	ss, c0, err := mlkemtest.Encapsulate1024(dk.EncapsulationKey(), unhex(t, v.Random))
	if err != nil {
		t.Fatal(err)
	}
	check(t, "ss", ss, v.SharedKey)
	c, err := protocol.BuildEnvelope(h, c0, sealWithStdlib(t, ss, p, hdr))
	if err != nil {
		t.Fatal(err)
	}
	check(t, "envelope", c, v.Envelope)

	// Client step 6 and server step 4: the signature verifies over the ring in
	// the round's link scope, and a new signature by the same member in the
	// same round carries the same tag (FR4).
	ring := goldenRing(t, v.Ring)
	scope := lrs.Scope(protocol.TagLink, rid)
	sigma := unhex(t, v.Signature)
	tag, err := lsag.Scheme{}.Verify(protocol.SignedMessage(c), ring, scope, sigma)
	if err != nil {
		t.Fatalf("stored signature: %v", err)
	}
	check(t, "tag", tag, v.Tag)
	fresh, err := lsag.Scheme{}.Sign(protocol.SignedMessage(c), ring, scope, v.Signer, unhex(t, v.SignerSecret))
	if err != nil {
		t.Fatal(err)
	}
	freshTag, err := lsag.Scheme{}.Verify(protocol.SignedMessage(c), ring, scope, fresh)
	if err != nil || !bytes.Equal(freshTag, tag) {
		t.Fatalf("new signature: tag %x, err %v; want the stored tag", freshTag, err)
	}

	// Client step 7 and server step 6: receipt d and keyed staging digest e.
	d := protocol.Receipt(c, sigma)
	check(t, "receipt", d[:], v.Receipt)
	e, err := protocol.StagingDigest(unhex(t, v.KEph), d)
	if err != nil {
		t.Fatal(err)
	}
	check(t, "staging digest", e[:], v.StagingDigest)

	// Evaluator steps 3 and 6: parse, match the round, open with the key file,
	// unpad strictly and check the text again.
	env, err := protocol.ParseEnvelope(c)
	if err != nil {
		t.Fatal(err)
	}
	if env.Header.RoundID != h.RoundID || env.Header.PKEHash != fp {
		t.Fatal("parsed header names another round or key")
	}
	opened, err := kem.Open(seed, env.C0, env.CT, hdr)
	if err != nil {
		t.Fatal(err)
	}
	got, err := pad.Unpad(opened)
	if err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("decrypted %q, %v; want %q", got, err, msg)
	}
	if err := protocol.ValidateMessage(got); err != nil {
		t.Fatal(err)
	}
}

// TestConstantsMatchLibraries checks the protocol's sizes against the
// libraries that produce the bytes.
func TestConstantsMatchLibraries(t *testing.T) {
	cases := map[string][2]int{
		"c0":       {protocol.KEMCiphertextSize, kem.CiphertextSize},
		"pk_E":     {protocol.EvaluatorKeySize, kem.EncapsulationKeySize},
		"key file": {protocol.KeyFileSize, keyfile.Size},
		"padded":   {protocol.PaddedSize, pad.Size},
		"message":  {protocol.MaxMessageSize, pad.MaxMessage},
		"AEAD tag": {protocol.AEADTagSize, kem.TagSize},
		"k_eph":    {protocol.RoundKeySize, wrap.KeySize},
	}
	for name, c := range cases {
		if c[0] != c[1] {
			t.Errorf("%s: protocol says %d, the library %d", name, c[0], c[1])
		}
	}
}

// sealWithStdlib encrypts p as client step 4 does, with the standard library
// alone: k_msg || nonce = HKDF-SHA3-256(ikm = ss), then AES-256-GCM with AAD
// hdr. It does not reuse crypto-envelope, so the two are checked against each
// other.
func sealWithStdlib(t *testing.T, ss, p, hdr []byte) []byte {
	t.Helper()
	okm, err := hkdf.Key(sha3.New256, ss, nil, "", 44)
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(okm[:32])
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	return aead.Seal(nil, okm[32:], p, hdr)
}

// goldenRing rebuilds the ring and checks that the vector lists it in
// canonical order.
func goldenRing(t *testing.T, keys []string) lrs.Ring {
	t.Helper()
	decoded := make([][]byte, len(keys))
	for i, k := range keys {
		decoded[i] = unhex(t, k)
	}
	ring, err := lrs.NewRing(decoded, lsag.PublicKeySize)
	if err != nil {
		t.Fatal(err)
	}
	for i, k := range keys {
		if hex.EncodeToString(ring.Key(i)) != k {
			t.Fatal("the vector's ring is not in canonical order")
		}
	}
	return ring
}

func check(t *testing.T, name string, got []byte, want string) {
	t.Helper()
	if hex.EncodeToString(got) != want {
		t.Fatalf("%s = %x, want %s", name, got, want)
	}
}

func loadGolden(t *testing.T) golden {
	t.Helper()
	data, err := os.ReadFile("testdata/golden-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v golden
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
