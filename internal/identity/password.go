package identity

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed" // the common-password list
	"encoding/base64"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// The argon2id parameters of the system design: 64 MiB, 3 iterations, parallelism 2, a 16-byte salt.
const (
	argonMemory  = 64 * 1024
	argonTime    = 3
	argonThreads = 2
	argonSalt    = 16
	argonKey     = 32

	minPassword = 12
)

//go:embed common-passwords.txt
var commonList []byte

// common is the set of common passwords: those of the published list that are long enough to pass the length rule.
var common = sync.OnceValue(func() map[string]struct{} {
	m := map[string]struct{}{}
	sc := bufio.NewScanner(bytes.NewReader(commonList))
	for sc.Scan() {
		if w := sc.Text(); w != "" {
			m[w] = struct{}{}
		}
	}
	return m
})

// checkPassword applies the rules for a new password.
func checkPassword(pw string) error {
	if utf8.RuneCountInString(pw) < minPassword {
		return ErrPasswordTooShort
	}
	if _, ok := common()[strings.ToLower(pw)]; ok {
		return ErrPasswordCommon
	}
	return nil
}

// hashed counts argon2id computations; tests read it.
var hashed atomic.Int64

// derive runs argon2id, at most maxHashes at a time in this pod.
func (s *Service) derive(ctx context.Context, password string, salt []byte, memory, iterations uint32, threads uint8,
	length uint32) ([]byte, error) {
	select {
	case s.hashes <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-s.hashes }()
	hashed.Add(1)
	return argon2.IDKey([]byte(password), salt, iterations, memory, threads, length), nil
}

// hashPassword is the PHC string of a new hash: $argon2id$v=19$m=65536,t=3,p=2$<salt>$<hash>.
func (s *Service) hashPassword(ctx context.Context, password string) (string, error) {
	salt := make([]byte, argonSalt)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := s.derive(ctx, password, salt, argonMemory, argonTime, argonThreads, argonKey)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

type phc struct {
	memory, iterations uint32
	threads            uint8
	salt, key          []byte
}

func parsePHC(s string) (phc, bool) {
	parts := strings.Split(s, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v="+strconv.Itoa(argon2.Version) {
		return phc{}, false
	}
	var p phc
	for _, kv := range strings.Split(parts[3], ",") {
		k, v, ok := strings.Cut(kv, "=")
		n, err := strconv.ParseUint(v, 10, 32)
		if !ok || err != nil {
			return phc{}, false
		}
		switch k {
		case "m":
			p.memory = uint32(n)
		case "t":
			p.iterations = uint32(n)
		case "p":
			if n > 255 {
				return phc{}, false
			}
			p.threads = uint8(n)
		default:
			return phc{}, false
		}
	}
	var err1, err2 error
	p.salt, err1 = base64.RawStdEncoding.DecodeString(parts[4])
	p.key, err2 = base64.RawStdEncoding.DecodeString(parts[5])
	if err1 != nil || err2 != nil || len(p.key) == 0 || p.memory == 0 || p.iterations == 0 || p.threads == 0 ||
		p.memory > 1024*1024 {
		return phc{}, false
	}
	return p, true
}

// verifyPassword compares password with a PHC string in constant time. A string that does not parse never matches,
// but is still given the work of one hash, so a bad row does not answer faster than a good one.
func (s *Service) verifyPassword(ctx context.Context, password, stored string) (bool, error) {
	p, ok := parsePHC(stored)
	if !ok {
		_, err := s.derive(ctx, password, make([]byte, argonSalt), argonMemory, argonTime, argonThreads, argonKey)
		return false, err
	}
	key, err := s.derive(ctx, password, p.salt, p.memory, p.iterations, p.threads, uint32(len(p.key))) //nolint:gosec // the length of a decoded string
	if err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare(key, p.key) == 1, nil
}

// dummy is a hash of a password nobody has, checked when the username is unknown, so that an unknown name takes as long
// as a wrong password.
var dummy = sync.OnceValue(func() string {
	s := New(Deps{})
	h, err := s.hashPassword(context.Background(), "no one has this password")
	if err != nil {
		panic(err)
	}
	return h
})

const passwordAlphabet = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"

// randomPassword is a password of n characters from crypto/rand, without ambiguous ones.
func randomPassword(n int) (string, error) {
	out := make([]byte, n)
	max := big.NewInt(int64(len(passwordAlphabet)))
	for i := range out {
		v, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		out[i] = passwordAlphabet[v.Int64()]
	}
	return string(out), nil
}
