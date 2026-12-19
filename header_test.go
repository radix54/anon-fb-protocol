package protocol

import (
	"bytes"
	"testing"
)

func TestHeaderRoundTrip(t *testing.T) {
	h := Header{Version: Version, Suite: SuiteV1}
	h.RoundID[0], h.PKEHash[31] = 0xAA, 0xBB
	b, _ := h.MarshalBinary()
	if len(b) != HeaderSize {
		t.Fatalf("len = %d", len(b))
	}
	var got Header
	if err := got.UnmarshalBinary(b); err != nil {
		t.Fatal(err)
	}
	if got != h {
		t.Fatalf("got %+v, want %+v", got, h)
	}
}

func FuzzHeader(f *testing.F) {
	f.Add(make([]byte, HeaderSize))
	f.Fuzz(func(t *testing.T, in []byte) {
		var h Header
		if h.UnmarshalBinary(in) != nil {
			return
		}
		out, _ := h.MarshalBinary()
		if !bytes.Equal(out, in) {
			t.Fatal("re-encoding differs")
		}
	})
}
