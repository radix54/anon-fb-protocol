package protocol

// ErrorCode values returned in APIError.
const (
	CodeBadRequest     = "bad_request"
	CodeRoundNotOpen   = "round_not_open"
	CodeInvalidSize    = "invalid_size"
	CodeInvalidHeader  = "invalid_header"
	CodeInvalidSig     = "invalid_signature"
	CodeDuplicate      = "duplicate"
	CodeRingTooSmall   = "ring_too_small"
	CodeRoundOverlap   = "round_overlap"    // another round overlaps the interval (D24)
	CodeRoundIsOpen    = "round_open"       // enrollment refused while a round is open (D5)
	CodeEnrolled       = "already_enrolled" // POST /me for a sub that has a key
	CodeNotFound       = "not_found"
	CodeNotImplemented = "not_implemented"
)

// APIError is the JSON body of every error response. Messages never contain
// secrets or identities.
type APIError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}
