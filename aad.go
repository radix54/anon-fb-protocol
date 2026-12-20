package protocol

import "bytes"

// The AAD layouts of the values wrapped with AES-256-GCM. Each binds a value
// to the row it is stored in, so a copied row fails to open. Two services
// must build the same bytes, so the layouts live here.

// SecretKeyAAD returns the AAD under which enrollment-service wraps x_i:
// TagSKWrap || sub || pk_i (enrollment step 4). pk_i has a fixed size, so the
// split between sub and pk_i is unambiguous.
func SecretKeyAAD(sub string, pk []byte) []byte {
	return bytes.Join([][]byte{[]byte(TagSKWrap), []byte(sub), pk}, nil)
}

// RoundKeyAAD returns the AAD under which tally-worker wraps k_eph and
// submission-service unwraps it: TagKeph || rid (D11).
func RoundKeyAAD(rid [RoundIDSize]byte) []byte {
	return bytes.Join([][]byte{[]byte(TagKeph), rid[:]}, nil)
}

// StagingAAD returns the AAD of a staged record, sealed by submission-service
// and opened by tally-worker: rid || rec_id (server step 7).
func StagingAAD(rid [RoundIDSize]byte, recID [RecordIDSize]byte) []byte {
	return bytes.Join([][]byte{rid[:], recID[:]}, nil)
}
