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
	if _, err := Hash(bytes.NewReader([]byte("hello!")), 5); !errors.Is(err, ErrTooLarge) {
		t.Errorf("a byte over the limit: %v", err)
	}
}
