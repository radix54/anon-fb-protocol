package protocol

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha3"
	"errors"
	"hash"
)

var (
	// ErrEnvelopeSize means an envelope or one of its parts has the wrong size.
	ErrEnvelopeSize = errors.New("protocol: envelope has the wrong size")
	// ErrUnsupported means a header names a version or suite this code does
	// not implement.
	ErrUnsupported = errors.New("protocol: unsupported version or suite")
	// ErrKeySize means a key has the wrong size.
	ErrKeySize = errors.New("protocol: key has the wrong size")
)

// Envelope is one feedback item c = hdr || c0 || ct, split into its parts.
type Envelope struct {
	Header Header
	C0     []byte // ML-KEM ciphertext, KEMCiphertextSize bytes
	CT     []byte // AES-GCM ciphertext of the padded message, CiphertextSize bytes
}

// BuildEnvelope returns c = hdr || c0 || ct (client step 5). It refuses a
// header with another version or suite, and a c0 or ct of the wrong size, so
// whatever it returns, ParseEnvelope accepts.
func BuildEnvelope(h Header, c0, ct []byte) ([]byte, error) {
	if h.Version != Version || h.Suite != SuiteV1 {
		return nil, ErrUnsupported
	}
	if len(c0) != KEMCiphertextSize || len(ct) != CiphertextSize {
		return nil, ErrEnvelopeSize
	}
	hdr, err := h.MarshalBinary()
	if err != nil {
		return nil, err
	}
	return bytes.Join([][]byte{hdr, c0, ct}, nil), nil
}

// ParseEnvelope splits c into its header, c0 and ct (server step 3, Evaluator
// step 3). It accepts exactly EnvelopeSize bytes whose header has this
// Version and SuiteV1. The caller still compares the round id and H(pk_E)
// with the round's. C0 and CT are copies, not slices of c.
func ParseEnvelope(c []byte) (Envelope, error) {
	if len(c) != EnvelopeSize {
		return Envelope{}, ErrEnvelopeSize
	}
	var e Envelope
	if err := e.Header.UnmarshalBinary(c[:HeaderSize]); err != nil {
		return Envelope{}, err
	}
	if e.Header.Version != Version || e.Header.Suite != SuiteV1 {
		return Envelope{}, ErrUnsupported
	}
	e.C0 = bytes.Clone(c[HeaderSize : HeaderSize+KEMCiphertextSize])
	e.CT = bytes.Clone(c[HeaderSize+KEMCiphertextSize:])
	return e, nil
}

// SignedMessage returns the bytes the LSAG signature covers: TagSig || c
// (client step 6). The link scope is lrs.Scope(TagLink, rid).
func SignedMessage(c []byte) []byte {
	return bytes.Join([][]byte{[]byte(TagSig), c}, nil)
}

// Receipt returns d = SHA3-256(TagDigest || c || sigma). submission-service
// returns it, and the Participant later finds it in the published batch
// (client step 7, NFR3). c has a fixed size, so c || sigma is unambiguous.
func Receipt(c, sigma []byte) [HashSize]byte {
	return sha3.Sum256(bytes.Join([][]byte{[]byte(TagDigest), c, sigma}, nil))
}

// StagingDigest returns e = HMAC-SHA3-256(kEph, TagStage || d), the keyed
// digest that finds a repeated submission inside a round without storing d
// (server step 6, SR8, SR9). kEph must be RoundKeySize bytes.
func StagingDigest(kEph []byte, d [HashSize]byte) ([HashSize]byte, error) {
	if len(kEph) != RoundKeySize {
		return [HashSize]byte{}, ErrKeySize
	}
	mac := hmac.New(func() hash.Hash { return sha3.New256() }, kEph)
	mac.Write([]byte(TagStage))
	mac.Write(d[:])
	var e [HashSize]byte
	mac.Sum(e[:0])
	return e, nil
}
