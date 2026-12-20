package protocol

import "crypto/sha3"

// PKEHash returns H(pk_E) = SHA3-256("apocm/pkE/v1" || pk_E), the Evaluator
// key fingerprint. It is carried in every envelope header, shown to the team as
// the round's fingerprint, and used by the Evaluator app to match a key file to
// its round, since the key file holds no round id (D25).
func PKEHash(pkE []byte) [HashSize]byte {
	msg := make([]byte, 0, len(TagPKE)+len(pkE))
	msg = append(msg, TagPKE...)
	msg = append(msg, pkE...)
	return sha3.Sum256(msg)
}
