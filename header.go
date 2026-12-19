package protocol

import (
	"encoding/binary"
	"errors"
)

// Header is the start of every envelope c. It is signed and used as AAD.
type Header struct {
	Version uint8
	Suite   uint16
	RoundID [RoundIDSize]byte
	PKEHash [HashSize]byte // SHA3-256(TagPKE || pk_E)
}

// ErrHeaderSize means the input is not exactly HeaderSize bytes.
var ErrHeaderSize = errors.New("protocol: header has the wrong size")

// MarshalBinary encodes the header in its fixed 51-byte layout.
func (h Header) MarshalBinary() ([]byte, error) {
	out := make([]byte, 0, HeaderSize)
	out = append(out, h.Version)
	out = binary.BigEndian.AppendUint16(out, h.Suite)
	out = append(out, h.RoundID[:]...)
	return append(out, h.PKEHash[:]...), nil
}

// UnmarshalBinary decodes exactly HeaderSize bytes. It does not judge the
// version or suite; callers compare them with what they support.
func (h *Header) UnmarshalBinary(b []byte) error {
	if len(b) != HeaderSize {
		return ErrHeaderSize
	}
	h.Version = b[0]
	h.Suite = binary.BigEndian.Uint16(b[1:3])
	copy(h.RoundID[:], b[3:3+RoundIDSize])
	copy(h.PKEHash[:], b[3+RoundIDSize:])
	return nil
}
