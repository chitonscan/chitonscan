package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
)

func TestHash(t *testing.T) {
	h, err := Hash(bytes.NewReader([]byte("hello")), 5)
	want := sha256.Sum256([]byte("hello"))
	if err != nil || h.Size != 5 || hex.EncodeToString(h.SHA256) != hex.EncodeToString(want[:]) ||
		len(h.SHA1) != 20 || len(h.MD5) != 16 {
		t.Errorf("%+v, %v", h, err)
	}
	// The entropy is that of the windows, as the meter gives it: a byte of each value is 8 bits to the byte, and plain text
	// is far below.
	all := make([]byte, 4096)
	for i := range all {
		all[i] = byte(i)
	}
	if h, err := Hash(bytes.NewReader(all), 4096); err != nil || h.Entropy != 8 {
		t.Errorf("every byte value alike: %v, %v", h.Entropy, err)
	}
	if h, err := Hash(bytes.NewReader(bytes.Repeat([]byte("plain words "), 1000)), 12000); err != nil || h.Entropy > 4 {
		t.Errorf("plain text: %v, %v", h.Entropy, err)
	}
	if _, err := Hash(bytes.NewReader([]byte("hello!")), 5); !errors.Is(err, ErrTooLarge) {
		t.Errorf("a byte over the limit: %v", err)
	}
}
