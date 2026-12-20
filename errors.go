package protocol

// ErrorCode values returned in APIError. api/openapi.yaml lists which
// endpoint answers which code with which HTTP status.
const (
	CodeBadRequest    = "bad_request"    // malformed body or path value
	CodeRoundNotOpen  = "round_not_open" // submission to a round that is unknown or not open
	CodeInvalidSize   = "invalid_size"   // body, envelope or signature of the wrong size
	CodeInvalidHeader = "invalid_header" // envelope header names another round, key or suite
	CodeInvalidSig    = "invalid_signature"
	CodeDuplicate     = "duplicate"        // the same (c, sigma) was already staged (SR8)
	CodeRingTooSmall  = "ring_too_small"   // |R| < R_MIN or |R| < t (D6)
	CodeRingTooLarge  = "ring_too_large"   // |R| > R_MAX: its submissions would not fit the body limit
	CodeRoundOverlap  = "round_overlap"    // another round overlaps the interval (D24)
	CodeRoundTooShort = "round_too_short"  // closes_at - max(opens_at, now) < MIN_ROUND_SPAN
	CodeInvalidKey    = "invalid_key"      // pk_E is not an ML-KEM-1024 encapsulation key
	CodeRoundIsOpen   = "round_open"       // enrollment refused while a round is open (D5)
	CodeEnrolled      = "already_enrolled" // POST /me for a sub that has a key
	CodeNotFound      = "not_found"
	CodeForbidden     = "forbidden" // a round's result read by another Evaluator (SR7)
)

// APIError is the JSON body of every error response that carries a code.
// Messages never contain secrets or identities.
type APIError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}
