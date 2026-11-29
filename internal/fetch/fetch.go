// Package fetch opens an artefact: one GET, no added credentials (the token
// is already in the address), with the redirect and address rules of netguard.
package fetch

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/chitonscan/chitonscan/internal/netguard"
)

// Artefact is the response to a fetch. The caller closes Body.
type Artefact struct {
	Status   int
	Size     int64  // Content-Length, or -1 when not known
	Checksum string // X-Checksum-Sha256 as offered, lower case, or empty
	// AcceptRanges is whether the response said `Accept-Ranges: bytes`, so that the artefact can be read by range requests.
	AcceptRanges bool
	Body         io.ReadCloser
}

// RangeFetcher is a Fetcher that can also read a part of an artefact: the bytes from offset, up to length of them.
// It is how a zip is read without being staged, directory first and then each entry. A server that does not answer
// 206 NotOpened Content with the bytes asked for is an error.
type RangeFetcher interface {
	Fetcher
	OpenRange(ctx context.Context, url string, offset, length int64) (io.ReadCloser, error)
}

// Fetcher opens the artefact. A non-200 status is not an error: the caller
// decides whether to retry. An error is a failure to connect or a timeout,
// or errors.Is(err, netguard.ErrNotAllowed) for a denied address.
type Fetcher interface {
	Open(ctx context.Context, url string) (*Artefact, error)
}

// HTTP is the Fetcher over HTTP and HTTPS.
type HTTP struct{ client *http.Client }

// NewHTTP returns a fetcher that refuses the denied networks and waits
// headerTimeout for the response headers. There is no timeout on the body: the
// job's deadline, carried by the context, bounds it.
func NewHTTP(denied []*net.IPNet, headerTimeout time.Duration) *HTTP {
	return &HTTP{client: &http.Client{
		Transport:     netguard.NewTransport(denied, headerTimeout),
		CheckRedirect: netguard.CheckRedirect,
	}}
}

// Allow limits the hosts a redirect may lead to; an empty list allows any.
func (h *HTTP) Allow(hosts []string) *HTTP {
	h.client.CheckRedirect = netguard.CheckRedirectAllowed(hosts)
	return h
}

// Open implements Fetcher.
func (h *HTTP) Open(ctx context.Context, url string) (*Artefact, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", netguard.UserAgent)
	resp, err := h.client.Do(req)
	if err != nil {
		return nil, redact(err)
	}
	return &Artefact{
		Status:       resp.StatusCode,
		Size:         resp.ContentLength,
		Checksum:     strings.ToLower(strings.TrimSpace(resp.Header.Get("X-Checksum-Sha256"))),
		Body:         resp.Body,
		AcceptRanges: strings.EqualFold(strings.TrimSpace(resp.Header.Get("Accept-Ranges")), "bytes"),
	}, nil
}

// OpenRange implements RangeFetcher.
func (h *HTTP) OpenRange(ctx context.Context, url string, offset, length int64) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", netguard.UserAgent)
	req.Header.Set("Range", "bytes="+strconv.FormatInt(offset, 10)+"-"+strconv.FormatInt(offset+length-1, 10))
	resp, err := h.client.Do(req)
	if err != nil {
		return nil, redact(err)
	}
	if resp.StatusCode != http.StatusPartialContent {
		_ = resp.Body.Close()
		return nil, &Error{cause: errors.New("range request refused")}
	}
	return resp.Body, nil
}

// redact removes the address from a client error: *url.Error carries the URL
// in its text, and the URL holds a credential. The cause stays reachable with
// errors.Is and errors.As.
func redact(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	return &Error{cause: err}
}

// Error is a fetch failure whose text never includes the address.
type Error struct{ cause error }

func (e *Error) Error() string {
	var t interface{ Timeout() bool }
	if errors.As(e.cause, &t) && t.Timeout() {
		return "fetch failed: timeout"
	}
	return "fetch failed: connection error"
}

// Unwrap returns the cause.
func (e *Error) Unwrap() error { return e.cause }
