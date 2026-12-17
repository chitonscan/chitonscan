// Package notify makes one attempt at a signed callback, as the Standard Webhooks specification describes
// (docs/lld/notify.md). The queue's callback task decides when to try again.
package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // a UUIDv5 is defined with SHA-1; nothing is secured by it
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/netguard"
	"github.com/chitonscan/chitonscan/internal/obs"
)

// Secrets gives the secret a token's callbacks are signed with, decrypted, or says that the token is revoked.
type Secrets interface {
	CallbackSecret(ctx context.Context, tokenID string) (secret string, revoked bool, err error)
}

// Payload is what the callback task carries.
type Payload struct {
	URL     string          `json:"url"`
	TokenID string          `json:"tokenId"`
	Body    json.RawMessage `json:"body"`
}

// Result is how an attempt ended.
type Result int

// The results: the receiver has the callback, another attempt may deliver it, or none will.
const (
	Delivered Result = iota
	Retry
	Failed
)

// label is the result's value in callbacks_total.
func (r Result) label() string { return [...]string{"delivered", "retry", "failed"}[r] }

// ErrKeyRevoked is a callback whose signing key is revoked: nothing is sent.
var ErrKeyRevoked = errors.New("notify: the signing key is revoked")

// Why an attempt that may be made again failed. None holds the address or the HTTP library's error text, since the
// queue keeps a task's last error.
var (
	errConnection  = errors.New("notify: connection failed")
	errCertificate = errors.New("notify: certificate not trusted")
	errTimeout     = errors.New("notify: timed out")
	errSecret      = errors.New("notify: the signing secret is not in the whsec_ format")
)

// Notifier sends callbacks.
type Notifier struct {
	guard   *netguard.Guard
	client  *http.Client
	secrets Secrets
	timeout time.Duration
	now     func() time.Time
}

// New returns a notifier that connects where g allows.
func New(g *netguard.Guard, s Secrets) *Notifier {
	return &Notifier{
		guard: g, client: g.Client(config.CallbackTimeout, 0), secrets: s,
		timeout: config.CallbackTimeout, now: time.Now,
	}
}

// Send makes one attempt at the callback of scan scanID and counts it. With Retry the duration is the receiver's
// Retry-After, or zero.
func (n *Notifier) Send(ctx context.Context, scanID string, p Payload) (Result, time.Duration, error) {
	r, after, err := n.send(ctx, scanID, p)
	obs.Callbacks.WithLabelValues(r.label()).Inc()
	return r, after, err
}

func (n *Notifier) send(ctx context.Context, scanID string, p Payload) (Result, time.Duration, error) {
	secret, revoked, err := n.secrets.CallbackSecret(ctx, p.TokenID)
	switch {
	case err != nil:
		return Retry, 0, fmt.Errorf("notify: reading the signing secret: %w", err)
	case revoked:
		return Failed, 0, ErrKeyRevoked
	}
	// The client checks only the URLs it is redirected to.
	if _, err := n.guard.CheckURL(p.URL); err != nil {
		return Failed, 0, fmt.Errorf("notify: %w", err)
	}
	key, ok := strings.CutPrefix(secret, "whsec_")
	signingKey, err := base64.StdEncoding.DecodeString(key)
	if !ok || err != nil || len(signingKey) == 0 {
		return Retry, 0, errSecret
	}

	attempt, cancel := context.WithTimeout(ctx, n.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(attempt, http.MethodPost, p.URL, bytes.NewReader(p.Body))
	if err != nil {
		return Failed, 0, fmt.Errorf("notify: %w", netguard.ErrBadAddress)
	}
	id := messageID(scanID)
	timestamp := strconv.FormatInt(n.now().Unix(), 10)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("webhook-id", id)
	req.Header.Set("webhook-timestamp", timestamp)
	req.Header.Set("webhook-signature", sign(signingKey, id, timestamp, p.Body))

	// The transport alone, so that no redirect is followed or even read: a client parses Location first.
	resp, err := n.client.Transport.RoundTrip(req)
	if err != nil {
		if ctx.Err() != nil { // the task is being stopped, not the receiver failing
			return Retry, 0, ctx.Err()
		}
		return failure(err)
	}
	_ = resp.Body.Close()
	code := resp.StatusCode
	switch {
	case code >= 200 && code <= 299:
		return Delivered, 0, nil
	case code >= 300 && code <= 499 && code != http.StatusRequestTimeout && code != http.StatusTooManyRequests:
		return Failed, 0, status(code)
	}
	return Retry, n.retryAfter(resp.Header.Get("Retry-After")), status(code)
}

// failure classifies an error of the connection. An address the guard refuses is final, as for a fetch.
func failure(err error) (Result, time.Duration, error) {
	for _, refusal := range []error{netguard.ErrDenied, netguard.ErrBadAddress, netguard.ErrHostNotAllowed} {
		if errors.Is(err, refusal) {
			return Failed, 0, fmt.Errorf("notify: %w", refusal)
		}
	}
	var cert *tls.CertificateVerificationError
	var timeout net.Error
	switch {
	case errors.As(err, &cert):
		return Retry, 0, errCertificate
	case errors.As(err, &timeout) && timeout.Timeout():
		return Retry, 0, errTimeout
	}
	return Retry, 0, errConnection
}

func status(code int) error { return fmt.Errorf("notify: HTTP %d", code) }

// retryAfter reads a Retry-After header: seconds, or an HTTP date. Anything else, and a time that has passed, is zero.
func (n *Notifier) retryAfter(v string) time.Duration {
	if s, err := strconv.ParseUint(v, 10, 64); err == nil || errors.Is(err, strconv.ErrRange) {
		return time.Duration(min(s, uint64(math.MaxInt64/time.Second))) * time.Second
	}
	at, err := http.ParseTime(v)
	if err != nil {
		return 0
	}
	return max(at.Sub(n.now()), 0)
}

// messageID is the webhook-id: the same for every attempt at one scan's callback, so a receiver can discard a
// duplicate. It is msg_ and a UUIDv5 of the scan id, in the URL namespace.
func messageID(scanID string) string {
	namespace := []byte{0x6b, 0xa7, 0xb8, 0x11, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8}
	sum := sha1.Sum(append(namespace, scanID...)) //nolint:gosec // as above
	u := sum[:16]
	u[6] = u[6]&0x0f | 0x50 // version 5
	u[8] = u[8]&0x3f | 0x80 // the RFC's variant
	return fmt.Sprintf("msg_%x-%x-%x-%x-%x", u[:4], u[4:6], u[6:8], u[8:10], u[10:])
}

func sign(key []byte, id, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(id + "." + timestamp + "."))
	mac.Write(body)
	return "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
}
