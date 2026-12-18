// Package fetch fetches an artefact from its host, through netguard.
package fetch

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/netguard"
	"github.com/chitonscan/chitonscan/internal/obs"
)

// The redirects a fetch follows.
const redirects = 3

// The phrases of an Error's Detail, with "HTTP <status>". The submitter sees them, so none says what was connected to.
const (
	detailDenied      = "address not allowed"
	detailConnection  = "connection failed"
	detailCertificate = "certificate not trusted"
	detailTimeout     = "timed out"
)

// Error is why an artefact could not be retrieved. Its text is Detail: the cause, which names addresses and the URL,
// is for errors.Is only.
type Error struct {
	Detail string
	retry  bool
	cause  error
}

func (e *Error) Error() string { return "fetch: " + e.Detail }

func (e *Error) Unwrap() error { return e.cause }

// Fetcher fetches artefacts.
type Fetcher struct {
	guard    *netguard.Guard
	client   *http.Client
	attempts int
	idle     time.Duration
	wait     func(ctx context.Context, attempt int) error
	// afterFunc starts the idle timer; a test replaces it with one it fires itself.
	afterFunc func(d time.Duration, fn func()) idleTimer
}

// idleTimer is what the reader needs of its timer; *time.Timer satisfies it.
type idleTimer interface {
	Reset(d time.Duration) bool
	Stop() bool
}

// New returns a fetcher that connects where g allows.
func New(g *netguard.Guard) *Fetcher {
	return &Fetcher{
		guard: g, client: g.Client(config.FetchTimeout, redirects), attempts: config.FetchAttempts,
		idle: config.FetchIdleTimeout, wait: backoff,
		afterFunc: func(d time.Duration, fn func()) idleTimer { return time.AfterFunc(d, fn) },
	}
}

// Fetch gets the artefact at rawURL and gives its body to sink. token, when set, is sent as Authorization: Bearer to
// the URL's own origin only.
//
// A connection error, a timeout (a download that makes no progress for fetch_idle_timeout included) or a 5xx is tried
// again, up to fetch_attempts in all, so sink may be called more than once: each call reads the artefact from its
// start and replaces what an earlier one stored. An error that is sink's own, not the host's, is returned as it is. A
// failure to retrieve is an *Error.
func (f *Fetcher) Fetch(ctx context.Context, rawURL string, token obs.Secret, sink func(io.Reader) error) error {
	if _, err := f.guard.CheckURL(rawURL); err != nil {
		return &Error{Detail: detailDenied, cause: err}
	}
	for attempt := 1; ; attempt++ {
		err := f.once(ctx, rawURL, token, sink)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var fe *Error
		if !errors.As(err, &fe) || !fe.retry || attempt >= f.attempts {
			return err
		}
		if err := f.wait(ctx, attempt); err != nil {
			return err
		}
	}
}

func (f *Fetcher) once(ctx context.Context, rawURL string, token obs.Secret, sink func(io.Reader) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return &Error{Detail: detailDenied, cause: err}
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+string(token))
	}
	resp, err := f.client.Do(req) //nolint:gosec // netguard is what stops a request going where it must not
	if err != nil {
		return failure(resp, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return &Error{Detail: status(resp), retry: resp.StatusCode >= 500}
	}
	body := &reader{r: resp.Body, idle: f.idle}
	body.timer = f.afterFunc(f.idle, func() {
		body.stalled.Store(true)
		cancel()
	})
	body.timer.Stop()
	err = sink(body)
	switch {
	case body.err != nil && body.stalled.Load():
		return &Error{Detail: detailTimeout, retry: true, cause: body.err}
	case body.err != nil:
		return failure(nil, body.err)
	}
	return err
}

// failure classifies an error of the connection. resp is the last response, when a redirect was refused.
func failure(resp *http.Response, err error) *Error {
	var cert *tls.CertificateVerificationError
	var timeout net.Error
	switch {
	case errors.Is(err, netguard.ErrDenied), errors.Is(err, netguard.ErrBadAddress),
		errors.Is(err, netguard.ErrHostNotAllowed):
		return &Error{Detail: detailDenied, cause: err}
	case errors.Is(err, netguard.ErrRedirects) && resp != nil:
		return &Error{Detail: status(resp), cause: err}
	case errors.As(err, &cert):
		return &Error{Detail: detailCertificate, cause: err}
	case errors.As(err, &timeout) && timeout.Timeout():
		return &Error{Detail: detailTimeout, retry: true, cause: err}
	default:
		return &Error{Detail: detailConnection, retry: true, cause: err}
	}
}

func status(resp *http.Response) string { return "HTTP " + strconv.Itoa(resp.StatusCode) }

// reader remembers that the body failed, to tell that from a failure of whoever is reading it. Its timer runs only
// while a read waits for the host, so the time the reader takes with what it has read is not counted.
type reader struct {
	r       io.Reader
	idle    time.Duration
	timer   idleTimer
	stalled atomic.Bool
	err     error
}

func (r *reader) Read(p []byte) (int, error) {
	r.timer.Reset(r.idle)
	n, err := r.r.Read(p)
	r.timer.Stop()
	if err != nil && !errors.Is(err, io.EOF) {
		r.err = err
	}
	return n, err
}

// backoff waits 1 s after the first attempt, then twice as long after each.
func backoff(ctx context.Context, attempt int) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(time.Second << (attempt - 1)):
		return nil
	}
}
