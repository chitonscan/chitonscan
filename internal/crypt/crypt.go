// Package crypt encrypts the stored credentials the service must read back, with AES-256-GCM under the application
// key in encryption.key_file.
package crypt

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Errors a caller can tell apart.
var (
	ErrUnknownKey = errors.New("crypt: no key with that version")  // the key file lacks the version
	ErrCorrupt    = errors.New("crypt: value cannot be decrypted") // malformed, or authentication failed
)

// Crypt encrypts and decrypts with the keys in the key file, read on every call so a changed Secret applies at once.
type Crypt struct{ path string }

// New returns a Crypt for the encryption.key_file path.
func New(path string) *Crypt { return &Crypt{path: path} }

const nonceSize = 12

// Encrypt seals plain with the highest key version, as the ASCII bytes of
// v<version>:<base64(nonce ‖ ciphertext ‖ tag)>.
func (c *Crypt) Encrypt(plain []byte) ([]byte, error) {
	keys, highest, err := c.keys()
	if err != nil {
		return nil, err
	}
	aead, err := newGCM(keys[highest])
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, nonceSize, nonceSize+len(plain)+aead.Overhead())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("crypt: reading random bytes: %w", err)
	}
	sealed := aead.Seal(nonce, nonce, plain, nil)
	return fmt.Appendf(nil, "v%d:%s", highest, base64.StdEncoding.EncodeToString(sealed)), nil
}

// Decrypt opens a value Encrypt made, with the key of its version.
func (c *Crypt) Decrypt(stored []byte) ([]byte, error) {
	keys, _, err := c.keys()
	if err != nil {
		return nil, err
	}
	version, sealed, err := parse(stored)
	if err != nil {
		return nil, err
	}
	key, ok := keys[version]
	if !ok {
		return nil, ErrUnknownKey
	}
	aead, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	if len(sealed) < nonceSize+aead.Overhead() {
		return nil, ErrCorrupt
	}
	plain, err := aead.Open(nil, sealed[:nonceSize], sealed[nonceSize:], nil)
	if err != nil {
		return nil, ErrCorrupt
	}
	return plain, nil
}

// Current reports whether stored was encrypted with the highest key version, for rekey.
func (c *Crypt) Current(stored []byte) (bool, error) {
	_, highest, err := c.keys()
	if err != nil {
		return false, err
	}
	version, _, err := parse(stored)
	if err != nil {
		return false, err
	}
	return version == highest, nil
}

// parse splits a stored value into its version and the decoded nonce ‖ ciphertext ‖ tag.
func parse(stored []byte) (int, []byte, error) {
	rest, ok := strings.CutPrefix(string(stored), "v")
	if !ok {
		return 0, nil, ErrCorrupt
	}
	v, b64, ok := strings.Cut(rest, ":")
	version, vok := parseVersion(v)
	if !ok || !vok {
		return 0, nil, ErrCorrupt
	}
	sealed, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return 0, nil, ErrCorrupt
	}
	return version, sealed, nil
}

// parseVersion reads a version: decimal digits, 1 to 255.
func parseVersion(s string) (int, bool) {
	if s == "" || strings.TrimLeft(s, "0123456789") != "" {
		return 0, false
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 255 {
		return 0, false
	}
	return n, true
}

// keys reads the key file: each non-empty line is <version>:<base64 of 32 bytes>. It returns the keys by version and
// the highest version. Errors name the line number, never its content.
func (c *Crypt) keys() (map[int][]byte, int, error) {
	b, err := os.ReadFile(c.path)
	if err != nil {
		return nil, 0, fmt.Errorf("crypt: reading the key file: %w", err)
	}
	keys := map[int][]byte{}
	highest := 0
	for i, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		v, b64, ok := strings.Cut(line, ":")
		version, vok := parseVersion(v)
		if !ok || !vok {
			return nil, 0, fmt.Errorf("crypt: key file line %d is not <version 1-255>:<base64 key>", i+1)
		}
		if _, dup := keys[version]; dup {
			return nil, 0, fmt.Errorf("crypt: key file line %d repeats a version", i+1)
		}
		key, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || len(key) != 32 {
			return nil, 0, fmt.Errorf("crypt: key file line %d does not hold the base64 of 32 bytes", i+1)
		}
		keys[version] = key
		highest = max(highest, version)
	}
	if highest == 0 {
		return nil, 0, errors.New("crypt: the key file holds no key")
	}
	return keys, highest, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("crypt: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("crypt: %w", err)
	}
	return aead, nil
}
