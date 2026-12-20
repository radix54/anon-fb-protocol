package protocol

import (
	"encoding/json/v2"
	"testing"

	"github.com/radix54/crypto-lrs/lsag"
)

// TestSubmitRequestSize checks the formula against the real JSON encoding of
// a SubmitRequest and against the LSAG signature size, for small and large
// rings.
func TestSubmitRequestSize(t *testing.T) {
	for _, n := range []int{1, 2, 3, 10, 100, 1000, 1382, 1383, 5000} {
		sig := make([]byte, lsag.Scheme{}.SignatureSize(n))
		b, err := json.Marshal(SubmitRequest{Envelope: make([]byte, EnvelopeSize), Signature: sig})
		if err != nil {
			t.Fatal(err)
		}
		if got := SubmitRequestSize(n); got != len(b) {
			t.Errorf("SubmitRequestSize(%d) = %d, the JSON body is %d bytes", n, got, len(b))
		}
	}
}

// TestSubmitRequestSizeKnownAnswers pins the sizes around the default
// 64000-byte limit: a ring of 1382 fits it, one of 1383 does not.
func TestSubmitRequestSizeKnownAnswers(t *testing.T) {
	for _, c := range []struct{ n, want int }{{10, 5443}, {1000, 47683}, {1382, 63983}, {1383, 64027}} {
		if got := SubmitRequestSize(c.n); got != c.want {
			t.Errorf("SubmitRequestSize(%d) = %d, want %d", c.n, got, c.want)
		}
	}
}
