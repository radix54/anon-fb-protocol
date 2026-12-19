package protocol

import "time"

// Byte slices encode as base64 in JSON.

// KeyResponse is GET /api/enroll/v1/me/key.
type KeyResponse struct {
	PublicKey []byte `json:"pk"`
	SecretKey []byte `json:"sk"`
}

// CreateRoundRequest is POST /api/rounds/v1/rounds.
type CreateRoundRequest struct {
	RoundID      string    `json:"rid"`
	OpensAt      time.Time `json:"opens_at"`
	ClosesAt     time.Time `json:"closes_at"`
	Threshold    int       `json:"t"`
	EvaluatorKey []byte    `json:"pk_e"`
}

// RoundInfo is GET /api/rounds/v1/rounds/{rid}.
type RoundInfo struct {
	RoundID      string    `json:"rid"`
	OpensAt      time.Time `json:"opens_at"`
	ClosesAt     time.Time `json:"closes_at"`
	Threshold    int       `json:"t"`
	EvaluatorKey []byte    `json:"pk_e"`
	Ring         [][]byte  `json:"ring"`
	State        string    `json:"state"`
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
type RoundResult struct {
	Round RoundInfo `json:"round"`
	Items []Item    `json:"items"`
}
