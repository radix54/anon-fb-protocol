package protocol

import (
	"encoding/hex"
	"testing"
)

// The expected layouts were written out independently with Python.
func TestAADLayouts(t *testing.T) {
	var rid [RoundIDSize]byte
	var recID [RecordIDSize]byte
	pk := make([]byte, 32)
	for i := range rid {
		rid[i], recID[i] = byte(i), byte(16+i)
	}
	for i := range pk {
		pk[i] = byte(32 + i)
	}
	cases := map[string]struct {
		got  []byte
		want string
	}{
		"secret key": {SecretKeyAAD("user-1", pk), "61706f636d2f736b777261702f7631757365722d31202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"},
		"round key":  {RoundKeyAAD(rid), "61706f636d2f6b6570682f7631000102030405060708090a0b0c0d0e0f"},
		"staging":    {StagingAAD(rid, recID), "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"},
	}
	for name, tc := range cases {
		if got := hex.EncodeToString(tc.got); got != tc.want {
			t.Errorf("%s: AAD = %s, want %s", name, got, tc.want)
		}
	}
}
