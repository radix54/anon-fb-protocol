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
		{"zeros", make([]byte, EvaluatorKeySize), "005559c8229ef4694dc401bbb3bf2fbdee957f7a0611a0d3c41204680bd945be"},
		{"ramp", ramp, "9c0ade0da55d5abf728ad0668e9ef954c85d0e60e6c5d12c46d87ed9e305f44b"},
	}
	for _, tc := range tests {
		got := PKEHash(tc.pkE)
		if hex.EncodeToString(got[:]) != tc.want {
			t.Errorf("%s: PKEHash = %x, want %s", tc.name, got, tc.want)
		}
	}
}
