package protocol

import (
	"bytes"
	"errors"
	"regexp"
	"testing"
)

func TestValidateMessageAccepts(t *testing.T) {
	var printable []byte
	for b := byte(0x20); b <= 0x7e; b++ {
		printable = append(printable, b)
	}
	for name, m := range map[string][]byte{
		"one byte":     []byte("a"),
		"two lines":    []byte("Good course.\nMore examples, please."),
		"every byte":   append(printable, '\n'),
		"longest":      bytes.Repeat([]byte{'a'}, MaxMessageSize),
		"only newline": []byte("\n"),
	} {
		if err := ValidateMessage(m); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestValidateMessageRejects(t *testing.T) {
	for name, m := range map[string][]byte{
		"nil":         nil,
		"empty":       {},
		"too long":    bytes.Repeat([]byte{'a'}, MaxMessageSize+1),
		"tab":         []byte("a\tb"),
		"CRLF":        []byte("a\r\nb"),
		"NUL":         {'a', 0},
		"DEL":         {'a', 0x7f},
		"high byte":   {'a', 0x80},
		"UTF-8 è":     []byte("caffè"),
		"escape code": []byte("\x1b[31m"),
	} {
		if err := ValidateMessage(m); !errors.Is(err, ErrMessage) {
			t.Errorf("%s: err = %v, want ErrMessage", name, err)
		}
	}
}

// FuzzValidateMessage compares ValidateMessage with an independent definition:
// a regular expression over the allowed bytes, plus the length limits.
func FuzzValidateMessage(f *testing.F) {
	allowed := regexp.MustCompile(`^[\x20-\x7e\n]+$`)
	f.Add([]byte("Good course.\n"))
	f.Add([]byte("caffè"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, m []byte) {
		want := len(m) <= MaxMessageSize && allowed.Match(m)
		if got := ValidateMessage(m) == nil; got != want {
			t.Fatalf("ValidateMessage(%q) accepts = %v, want %v", m, got, want)
		}
	})
}
