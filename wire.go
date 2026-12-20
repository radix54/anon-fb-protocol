package protocol

import "time"

// Byte slices encode as base64 in JSON.

// EnrollResponse is POST /api/enroll/v1/me. Enrollment is refused while a
// round is open (D5).
type EnrollResponse struct {
	PublicKey []byte `json:"pk"`
}

// KeyResponse is GET /api/enroll/v1/me/key, called after every Participant
// login (D27).
type KeyResponse struct {
	PublicKey []byte `json:"pk"`
	SecretKey []byte `json:"sk"`
}

// CreateRoundRequest is POST /api/rounds/v1/rounds. round-service draws the
// round id (D25); t is the same for every round (D23).
type CreateRoundRequest struct {
	OpensAt      time.Time `json:"opens_at"`
	ClosesAt     time.Time `json:"closes_at"`
	EvaluatorKey []byte    `json:"pk_e"`
}

// RoundInfo describes one round. It is the answer to POST
// /api/rounds/v1/rounds, to GET /api/rounds/v1/rounds (as a list) and to
// GET /api/rounds/v1/rounds/open, which returns the single open round (D24).
type RoundInfo struct {
	RoundID          string    `json:"rid"`
	OpensAt          time.Time `json:"opens_at"`
	ClosesAt         time.Time `json:"closes_at"`
	EvaluatorKey     []byte    `json:"pk_e"`
	EvaluatorKeyHash []byte    `json:"pk_e_hash"`
	Ring             [][]byte  `json:"ring"`
	State            string    `json:"state"`
}

// SubmitRequest is POST /api/submit/v1/rounds/{rid}/feedback. It carries no
// credentials: the signature is the proof of eligibility.
type SubmitRequest struct {
	Envelope  []byte `json:"c"`
	Signature []byte `json:"sigma"`
}

// SubmitResponse returns the receipt d.
type SubmitResponse struct {
	Receipt []byte `json:"receipt"`
}

// Item is one published (c, sigma) pair.
type Item struct {
	Envelope  []byte `json:"c"`
	Signature []byte `json:"sigma"`
	Receipt   []byte `json:"receipt"`
}

// RoundResult is GET /api/rounds/v1/rounds/{rid}/result (owner only).
// Threshold is the deployment's t. A discarded round has state "discarded"
// and no items (FR5).
type RoundResult struct {
	Round     RoundInfo `json:"round"`
	Threshold int       `json:"t"`
	Items     []Item    `json:"items"`
}
