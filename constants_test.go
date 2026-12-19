package protocol

import "testing"

func TestSizesMatchSpec(t *testing.T) {
	if HeaderSize != 51 {
		t.Errorf("HeaderSize = %d, want 51", HeaderSize)
	}
	if CiphertextSize != 2064 {
		t.Errorf("CiphertextSize = %d, want 2064", CiphertextSize)
	}
	if EnvelopeSize != 3203 {
		t.Errorf("EnvelopeSize = %d, want 3203", EnvelopeSize)
	}
}
