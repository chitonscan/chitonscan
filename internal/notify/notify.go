// Package notify delivers a callback: one POST of the result, with retries.
package notify

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/chitonscan/chitonscan/internal/netguard"
)

// Result of delivering a callback.
type Result string

// Results.
const (
	Delivered Result = "delivered" // a 2xx
	Rejected  Result = "rejected"  // a 4xx: not retried
	Failed    Result = "failed"    // every attempt failed or timed out
)

// Delivery is what Deliver did.
type Delivery struct {
	Result   Result
	Status   int // the last HTTP status, 0 when there was none
	Attempts int
}

// Notifier delivers a callback body, with the retries of the wire formats.
type Notifier interface {
	Deliver(ctx context.Context, url, token string, body []byte) (Delivery, error)
}

// HTTP is the Notifier over HTTP and HTTPS.
type HTTP struct {
	client   *http.Client
	attempts int
	// Sleep waits between attempts; tests replace it.
	Sleep func(ctx context.Context, d time.Duration) error
}

// NewHTTP returns a notifier that makes up to attempts tries, each limited to
// timeout, 1, 2 and 4 seconds apart, and refuses the denied networks.
func NewHTTP(denied []*net.IPNet, attempts int, timeout time.Duration) *HTTP {
	return &HTTP{
		client: &http.Client{
			Transport:     netguard.NewTransport(denied, timeout),
			Timeout:       timeout,
			CheckRedirect: netguard.CheckRedirect,
		},
		attempts: attempts,
		Sleep:    sleep,
	}
}

// Allow limits the hosts a redirect may lead to; an empty list allows any.
func (h *HTTP) Allow(hosts []string) *HTTP {
	h.client.CheckRedirect = netguard.CheckRedirectAllowed(hosts)
	return h
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Deliver implements Notifier. It stops on a 2xx (delivered) or a 4xx
// (rejected) and retries a connection failure, a timeout or a 5xx. It returns
// an error only when ctx ends. The text of a failure never includes the address.
func (h *HTTP) Deliver(ctx context.Context, url, token string, body []byte) (Delivery, error) {
	d := Delivery{Result: Failed}
	wait := time.Second
	for d.Attempts < h.attempts {
		if d.Attempts > 0 {
			if err := h.Sleep(ctx, wait); err != nil {
				return d, err
			}
			wait *= 2
		}
		d.Attempts++
		status, err := h.post(ctx, url, token, body)
		if ctx.Err() != nil {
			return d, ctx.Err()
		}
		d.Status = status
		switch {
		case err != nil || status >= 500 || status < 200 || (status >= 300 && status < 400):
			continue
		case status < 300:
			d.Result = Delivered
			return d, nil
		default:
			d.Result = Rejected
			return d, nil
		}
	}
	return d, nil
}

func (h *HTTP) post(ctx context.Context, url, token string, body []byte) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("User-Agent", netguard.UserAgent)
	resp, err := h.client.Do(req)
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}
