package protocol

import (
	"encoding/hex"
	"testing"
)

// Expected values computed independently with Python's hashlib.sha3_256.
func TestPKEHash(t *testing.T) {
	ramp := make([]byte, EvaluatorKeySize)
	for i := range 1024 {
		ramp[i] = byte(i)
	}
	tests := []struct {
		name string
		pkE  []byte
		want string
	}{
		{"zeros", make([]byte, EvaluatorKeySize), "1227011b125a1b52ca23f1e5fb4582a0f3457570d95e07d29c52ec056c03c1ed"},
		{"ramp", ramp, "e09b496708ad0e5d7ce6d1df24a9f72ad26b4e33b5bb24072a935b906c6de8c6"},
	}
	for _, tc := range tests {
		got := PKEHash(tc.pkE)
		if hex.EncodeToString(got[:]) != tc.want {
			t.Errorf("%s: PKEHash = %x, want %s", tc.name, got, tc.want)
		}
	}
}
