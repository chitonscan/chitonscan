package identity

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6238's default, and what authenticator apps implement
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
)

const (
	totpPeriod = 30
	totpDigits = 6
	totpSkew   = 1
	seedBytes  = 20
)

// hotp is RFC 4226 for a counter, truncated to digits.
func hotp(secret []byte, counter uint64, digits int) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, secret)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	code := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	mod := uint32(1)
	for range digits {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, code%mod)
}

// totpStep is the 30-second step that unix (seconds) falls in.
func totpStep(unix int64) uint64 { return uint64(max(unix, 0)) / totpPeriod } //nolint:gosec // not negative

// matchTOTP returns the step whose code is code, trying the current step and one either side. ok is false if none.
func matchTOTP(secret []byte, unix int64, code string) (step uint64, ok bool) {
	if len(code) != totpDigits {
		return 0, false
	}
	cur := totpStep(unix)
	found := false
	for d := -totpSkew; d <= totpSkew; d++ {
		st := cur + uint64(int64(d))
		// every candidate is compared, so the time taken does not say which step matched
		if subtle.ConstantTimeCompare([]byte(hotp(secret, st, totpDigits)), []byte(code)) == 1 && !found {
			step, found = st, true
		}
	}
	return step, found
}

func newSeed() ([]byte, error) {
	b := make([]byte, seedBytes)
	_, err := rand.Read(b)
	return b, err
}

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// otpauthURI is the enrolment URI an authenticator app reads.
func otpauthURI(username string, seed []byte) string {
	const issuer = "ChitonScan"
	q := url.Values{"secret": {b32.EncodeToString(seed)}, "issuer": {issuer}, "algorithm": {"SHA1"},
		"digits": {"6"}, "period": {"30"}}
	return "otpauth://totp/" + url.PathEscape(issuer+":"+username) + "?" + q.Encode()
}

// Recovery codes: 10 characters without the ambiguous i, l, o, 0 and 1, written xxxxx-xxxxx.
const (
	recoveryAlphabet = "abcdefghjkmnpqrstuvwxyz23456789"
	recoveryLen      = 10
	recoveryCount    = 10
)

func newRecoveryCode() (string, error) {
	b := make([]byte, recoveryLen)
	for i := range b {
		// 31 characters: reject bytes from the top of the range so each is equally likely
		for {
			var r [1]byte
			if _, err := rand.Read(r[:]); err != nil {
				return "", err
			}
			if int(r[0]) < 256-256%len(recoveryAlphabet) {
				b[i] = recoveryAlphabet[int(r[0])%len(recoveryAlphabet)]
				break
			}
		}
	}
	return string(b), nil
}

// formatRecovery writes a code as xxxxx-xxxxx.
func formatRecovery(code string) string { return code[:5] + "-" + code[5:] }

// normalRecovery returns the 10 characters of a code typed with or without the hyphen, or false if it is not one.
func normalRecovery(s string) (string, bool) {
	s = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s), "-", ""))
	if len(s) != recoveryLen {
		return "", false
	}
	for _, c := range s {
		if !strings.ContainsRune(recoveryAlphabet, c) {
			return "", false
		}
	}
	return s, true
}
