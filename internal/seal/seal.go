// Package seal encrypts the credentials of a job, so a copy of the queue's
// database or a dump of its memory exposes none of them.
//
// The plaintext is a JSON object of the three credentials. The algorithm is
// AES-256-GCM with a fresh random 12-byte nonce and the job key as additional
// authenticated data, so a sealed value cannot be moved onto another job. The
// stored form is base64 of one key-version byte, the nonce, and the
// ciphertext with its tag.
package seal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// KeySize is the size of a key in bytes.
const KeySize = 32

// JobKey identifies a job. It is bound into the ciphertext.
type JobKey string

// Credentials are the secrets of a job: the artefact's address, the callback's address and the token.
type Credentials struct {
	ArtifactURL string `json:"artifactUrl"`
	CallbackURL string `json:"callbackUrl"`
	Token       string `json:"token"`
	// A bundle job has no artefact and no callback: its credentials are the address of its
	// bundle, a token for it (in Token) and the bundle's SHA-256.
	BundleURL string `json:"bundleUrl,omitempty"`
	// Excepted is set on a bundle of an archive that an approver has accepted (FR-30): a password-protected archive among
	// its entries is skipped, not reported.
	Excepted bool   `json:"excepted,omitempty"`
	SHA256   string `json:"sha256,omitempty"`
}

// String and GoString never show the credentials, so a stray %v in a log call
// cannot leak them.
func (Credentials) String() string   { return "Credentials{redacted}" }
func (Credentials) GoString() string { return "Credentials{redacted}" }

// Errors. None carries any part of a credential or a key.
var (
	ErrUnknownKey = errors.New("seal: the value was sealed under a key version that is not configured")
	ErrOpen       = errors.New("seal: the value cannot be opened (wrong key, wrong job, or altered)")
	ErrMalformed  = errors.New("seal: malformed sealed value")
)

// Sealer encrypts and decrypts the credentials of a job.
type Sealer interface {
	Seal(key JobKey, c Credentials) (string, error)
	Open(key JobKey, sealed string) (Credentials, error)
}

// Keys are the configured keys by version, 1 to 255.
type Keys map[byte][KeySize]byte

// ParseKeys reads lines of `<version>:<base64 of 32 bytes>`. Blank lines and
// lines starting with # are ignored. This is start-up rule 14: at least one
// key, and every key exactly 32 bytes. Errors never quote a key.
func ParseKeys(data []byte) (Keys, error) {
	keys := Keys{}
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		ver, enc, ok := strings.Cut(line, ":")
		v, err := strconv.Atoi(ver)
		if !ok || err != nil || v < 1 || v > 255 {
			return nil, fmt.Errorf("rule 14: seal keys line %d: want <version 1 to 255>:<base64 key>", i+1)
		}
		raw, err := base64.StdEncoding.DecodeString(enc)
		if err != nil || len(raw) != KeySize {
			return nil, fmt.Errorf("rule 14: seal keys line %d: key version %d is not base64 of exactly %d bytes", i+1, v, KeySize)
		}
		if _, dup := keys[byte(v)]; dup {
			return nil, fmt.Errorf("rule 14: seal keys line %d: key version %d is repeated", i+1, v)
		}
		var k [KeySize]byte
		copy(k[:], raw)
		keys[byte(v)] = k
	}
	if len(keys) == 0 {
		return nil, errors.New("rule 14: the seal keys file holds no key")
	}
	return keys, nil
}

// LoadKeys reads and parses a seal keys file.
func LoadKeys(path string) (Keys, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("rule 1: seal keys file: %w", err)
	}
	return ParseKeys(b)
}

type sealer struct {
	aeads   map[byte]cipher.AEAD
	current byte
}

// New returns a Sealer that seals with the highest key version and opens with
// every version.
func New(keys Keys) (Sealer, error) {
	if len(keys) == 0 {
		return nil, errors.New("seal: no keys")
	}
	s := &sealer{aeads: map[byte]cipher.AEAD{}}
	for v, k := range keys {
		block, err := aes.NewCipher(k[:])
		if err != nil {
			return nil, err
		}
		a, err := cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
		s.aeads[v] = a
		if v > s.current {
			s.current = v
		}
	}
	return s, nil
}

func (s *sealer) Seal(key JobKey, c Credentials) (string, error) {
	plain, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	a := s.aeads[s.current]
	out := make([]byte, 1, 1+a.NonceSize()+len(plain)+a.Overhead())
	out[0] = s.current
	out = out[:1+a.NonceSize()]
	if _, err := rand.Read(out[1:]); err != nil {
		return "", err
	}
	out = a.Seal(out, out[1:], plain, []byte(key))
	return base64.StdEncoding.EncodeToString(out), nil
}

func (s *sealer) Open(key JobKey, sealed string) (Credentials, error) {
	raw, err := base64.StdEncoding.DecodeString(sealed)
	if err != nil || len(raw) < 1 {
		return Credentials{}, ErrMalformed
	}
	a, ok := s.aeads[raw[0]]
	if !ok {
		return Credentials{}, ErrUnknownKey
	}
	n := a.NonceSize()
	if len(raw) < 1+n+a.Overhead() {
		return Credentials{}, ErrMalformed
	}
	plain, err := a.Open(nil, raw[1:1+n], raw[1+n:], []byte(key))
	if err != nil {
		return Credentials{}, ErrOpen
	}
	var c Credentials
	if err := json.Unmarshal(plain, &c); err != nil {
		return Credentials{}, ErrMalformed
	}
	return c, nil
}
