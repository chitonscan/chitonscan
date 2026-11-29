// Package console is the approval console (FR-30): a small web interface where a privileged approver accepts one
// password-protected archive on record. It is a role of chitond of its own, stateless (a session is a signed cookie), and
// it never sees an archive, reads a job or talks to a worker: it reads and writes the exception keys and reads the
// rejection records, and nothing else. The behaviour is specified in the low-level page "Approval console".
package console

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

const (
	sessionCookie = "chitonscan_console"
	loginCookie   = "chitonscan_login"
)

// session is what the signed cookie holds: who, until when, when they last signed in, and the token that every request
// that changes anything must carry.
type session struct {
	Name    string `json:"n"`
	Expires int64  `json:"e"`
	Auth    int64  `json:"a"`
	CSRF    string `json:"c"`
}

// login is the state of a sign-in under way, kept in a short-lived cookie: the state, the nonce, the PKCE verifier and
// where to go afterwards.
type login struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	Next     string `json:"x"`
	Expires  int64  `json:"e"`
}

// signer signs and checks cookie values with an HMAC-SHA256 key that only the console's pods hold.
type signer struct{ key []byte }

var errBadCookie = errors.New("console: the cookie is not ours or has been changed")

func (s signer) seal(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	body := base64.RawURLEncoding.EncodeToString(b)
	return body + "." + base64.RawURLEncoding.EncodeToString(s.mac(body)), nil
}

func (s signer) mac(body string) []byte {
	m := hmac.New(sha256.New, s.key)
	m.Write([]byte(body))
	return m.Sum(nil)
}

// open checks the signature, in constant time, and decodes the value.
func (s signer) open(value string, v any) error {
	body, sig, ok := strings.Cut(value, ".")
	if !ok {
		return errBadCookie
	}
	want, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil || subtle.ConstantTimeCompare(want, s.mac(body)) != 1 {
		return errBadCookie
	}
	b, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil || json.Unmarshal(b, v) != nil {
		return errBadCookie
	}
	return nil
}

// random is a token of n random bytes, URL-safe.
func random(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // the system's random source failing is not something to carry on from
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// setCookie sends a cookie that scripts cannot read, that goes only over HTTPS, and that is not sent on a cross-site
// request (the sign-in's own cookie is Lax, because the identity provider's redirect back is a cross-site navigation).
func setCookie(w http.ResponseWriter, name, value, path string, ttl time.Duration, lax bool) {
	site := http.SameSiteStrictMode
	if lax {
		site = http.SameSiteLaxMode
	}
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: path, MaxAge: int(ttl.Seconds()),
		HttpOnly: true, Secure: true, SameSite: site,
	})
}

func clearCookie(w http.ResponseWriter, name, path string) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: path, MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
}
