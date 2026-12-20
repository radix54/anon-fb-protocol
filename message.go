package protocol

import "errors"

// ErrMessage means a feedback message is empty, longer than MaxMessageSize, or
// holds a byte other than printable ASCII or a newline.
var ErrMessage = errors.New("protocol: message must be 1 to 2047 printable ASCII bytes")

// ValidateMessage checks a feedback message: 1 to MaxMessageSize bytes, each
// one printable ASCII (0x20 to 0x7E) or a newline. The Participant app checks
// it before padding (client step 2); the Evaluator app checks it again after
// decryption (Evaluator step 6, FR5).
func ValidateMessage(m []byte) error {
	if len(m) == 0 || len(m) > MaxMessageSize {
		return ErrMessage
	}
	for _, b := range m {
		if (b < 0x20 || b > 0x7e) && b != '\n' {
			return ErrMessage
		}
	}
	return nil
}
