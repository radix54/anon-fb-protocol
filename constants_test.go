package protocol

import "testing"

func TestSizesMatchSpec(t *testing.T) {
	if HeaderSize != 51 {
		t.Errorf("HeaderSize = %d, want 51", HeaderSize)
	}
	if CiphertextSize != 2064 {
		t.Errorf("CiphertextSize = %d, want 2064", CiphertextSize)
	}
	if EnvelopeSize != 3683 {
		t.Errorf("EnvelopeSize = %d, want 3683", EnvelopeSize)
	}
	if KEMCiphertextSize != 1568 || EvaluatorKeySize != 1568 {
		t.Errorf("ML-KEM-1024 sizes: c0 %d, pk_E %d, want 1568 and 1568", KEMCiphertextSize, EvaluatorKeySize)
	}
}
