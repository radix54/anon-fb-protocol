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
	CodeNotFound       = "not_found"
	CodeNotImplemented = "not_implemented"
)

// APIError is the JSON body of every error response. Messages never contain
// secrets or identities.
type APIError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}
