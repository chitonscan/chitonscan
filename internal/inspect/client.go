package inspect

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync/atomic"
	"time"
)

// errorKept is how much of an error answer's body goes into the error.
const errorKept = 1 << 10

// Client is the worker's side of the inspector.
type Client struct {
	http     *http.Client
	timeout  time.Duration // inspect_timeout
	versions atomic.Pointer[map[string]string]
}

// NewClient reaches the inspector listening on the Unix socket. Each request carries timeout, the worker's
// inspect_timeout.
func NewClient(socket string, timeout time.Duration) *Client {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		},
		// One request for each connection, so that cancelling a job is closing its connection.
		DisableKeepAlives: true,
	}
	return &Client{http: &http.Client{Transport: transport}, timeout: timeout}
}

// do sends a request and returns the answer's body, to be closed by the caller.
func (c *Client) do(ctx context.Context, method, path string, query url.Values, body io.Reader) (io.ReadCloser, error) {
	u := url.URL{Scheme: "http", Host: "inspector", Path: path, RawQuery: query.Encode()}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("inspect: %s: %w", path, err)
	}
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, errorKept))
		_ = resp.Body.Close()
		return nil, fmt.Errorf("inspect: %s: %s: %s", path, resp.Status, bytes.TrimSpace(msg))
	}
	return resp.Body, nil
}

func (c *Client) query() url.Values { return url.Values{"timeout": {c.timeout.String()}} }

func (c *Client) get(ctx context.Context, path string, query url.Values, body io.Reader, method string, v any) error {
	b, err := c.do(ctx, method, path, query, body)
	if err != nil {
		return err
	}
	defer func() { _ = b.Close() }()
	if err := json.NewDecoder(b).Decode(v); err != nil {
		return fmt.Errorf("inspect: %s: %w", path, err)
	}
	return nil
}

// Ping is nil when the inspector is ready. It also reads the tools' versions, for Versions.
func (c *Client) Ping(ctx context.Context) error {
	b, err := c.do(ctx, http.MethodGet, "/ping", nil, nil)
	if err != nil {
		return err
	}
	_ = b.Close()
	var v map[string]string
	if err := c.get(ctx, "/versions", nil, nil, http.MethodGet, &v); err != nil {
		return err
	}
	c.versions.Store(&v)
	return nil
}

// RARVersion is the version of the RAR command at the path given, which the inspector runs once to ask.
func (c *Client) RARVersion(ctx context.Context, command string, memory int64) (string, error) {
	q := url.Values{"rar": {command}, "memory": {strconv.FormatInt(memory, 10)}}
	var v map[string]string
	if err := c.get(ctx, "/versions", q, nil, http.MethodGet, &v); err != nil {
		return "", err
	}
	if v["rar"] == "" {
		return "", errors.New("inspect: /versions: no version of the RAR command")
	}
	return v["rar"], nil
}

// Versions returns the tools' versions as the last successful Ping read them, for the scan profile.
func (c *Client) Versions() map[string]string {
	v := c.versions.Load()
	if v == nil {
		return nil
	}
	return maps.Clone(*v)
}

// Detect runs the three methods on an artefact. It reads in.Stream to its end when in.Head is nil, and otherwise only
// as far as the embedded search needs. A failure of the stream is returned as the stream gave it, wrapped.
func (c *Client) Detect(ctx context.Context, in DetectInput) (Detection, error) {
	var d Detection
	found, collected, skipped, err := c.search(ctx, in)
	if err != nil {
		return Detection{}, err
	}
	head, last, size := in.Head, in.Tail, in.Size
	if head == nil {
		head, last, size = collected.head, collected.tail, collected.n
	}
	d.EmbeddedSkipped = skipped

	q := c.query()
	q.Set("size", strconv.FormatInt(size, 10))
	var magic magicAnswer
	body := sample{size, head, last}.encode()
	if err := c.get(ctx, "/magic", q, bytes.NewReader(body), http.MethodPost, &magic); err != nil {
		return Detection{}, err
	}
	d.Magic = magicType(magic.Type)

	var model modelAnswer
	body = sample{size, head[:min(sampleSize, len(head))], last[max(0, len(last)-sampleSize):]}.encode()
	if err := c.get(ctx, "/model", q, bytes.NewReader(body), http.MethodPost, &model); err != nil {
		return Detection{}, err
	}
	d.Model = modelTypes[model.Type]

	d.Embedded = embeddedType(found)
	for _, s := range found {
		if s.Name == "rar" && s.Offset > 0 {
			d.RAROffsets = append(d.RAROffsets, s.Offset)
		}
	}
	// Magic answers text when it finds no signature and the bytes read as text, which is no evidence against a more
	// specific name, so the model's guess that they are a binary format is not compared.
	guess := d.Model
	if d.Magic == textType && !IsA(guess, textType) {
		guess = ""
	}
	d.Type, d.Reasons = agree(d.Magic, guess, d.Embedded)
	d.Unidentified = d.Magic == "" && d.Embedded == ""
	d.Hidden, d.Second = inspectFound(d.Type, size, found)
	if d.Hidden != nil {
		d.Reasons = append(d.Reasons, ReasonEmbedded)
	}
	if d.Second != nil {
		d.Reasons = append(d.Reasons, ReasonPolyglot)
	}
	return d, nil
}

// sourceReader remembers a failure of the reader, to tell it apart from a failure to write what it gave.
type sourceReader struct {
	r   io.Reader
	err error
}

func (s *sourceReader) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		s.err = err
	}
	return n, err
}

// limited passes what is written on to w until more than room bytes have come. Then it calls over, once, and drops the
// rest. A failure to write to w also ends the passing on: the request says what happened.
type limited struct {
	w    *io.PipeWriter
	room int64
	over func()
	done bool
}

func (l *limited) Write(p []byte) (int, error) {
	if l.done {
		return len(p), nil
	}
	if int64(len(p)) > l.room {
		l.done = true
		l.over()
		return len(p), nil
	}
	l.room -= int64(len(p))
	if _, err := l.w.Write(p); err != nil {
		l.done = true
	}
	return len(p), nil
}

// search runs the embedded search over an artefact of at most in.EmbeddedMax bytes, and collects its ends when the
// caller does not have them. skipped is an artefact that was too large to search.
func (c *Client) search(
	ctx context.Context,
	in DetectInput,
) (found []Signature, collected *ends, skipped bool, err error) {
	if in.Head == nil {
		collected = &ends{}
		if in.Stream == nil {
			return nil, nil, false, errors.New("inspect: neither the ends of the artefact nor a stream of it")
		}
	}
	searched := in.Size <= in.EmbeddedMax // -1, not known, is tried
	if !searched && collected == nil {
		return nil, nil, true, nil
	}
	if in.Stream == nil {
		return nil, nil, false, errors.New("inspect: no stream for the embedded search")
	}

	src := in.Stream
	if collected != nil {
		src = io.TeeReader(src, collected)
	}
	source := &sourceReader{r: src}
	if !searched {
		if _, err := io.Copy(io.Discard, source); err != nil {
			return nil, nil, false, fmt.Errorf("inspect: reading the stream: %w", err)
		}
		return nil, collected, true, nil
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	pr, pw := io.Pipe()
	type reply struct {
		found []Signature
		err   error
	}
	replies := make(chan reply, 1)
	go func() {
		found, err := c.embedded(ctx, pr)
		_ = pr.CloseWithError(errors.New("inspect: the request has ended")) // frees a write that nothing will read
		replies <- reply{found, err}
	}()

	out := &limited{w: pw, room: in.EmbeddedMax, over: func() {
		skipped = true
		cancel()
		_ = pw.CloseWithError(context.Canceled)
	}}
	_, err = io.Copy(out, source)
	if err != nil {
		cancel() // before the pipe closes: the inspector must not take a part of the artefact for all of it
		_ = pw.CloseWithError(err)
		<-replies
		return nil, nil, false, fmt.Errorf("inspect: reading the stream: %w", source.err)
	}
	_ = pw.Close()
	r := <-replies
	switch {
	case skipped:
		return nil, collected, true, nil
	case r.err != nil:
		return nil, nil, false, r.err
	}
	return r.found, collected, false, nil
}

// embedded asks for the signatures in body.
func (c *Client) embedded(ctx context.Context, body io.Reader) ([]Signature, error) {
	b, err := c.do(ctx, http.MethodPost, "/embedded", c.query(), body)
	if err != nil {
		return nil, err
	}
	defer func() { _ = b.Close() }()
	var found []Signature
	lines := bufio.NewScanner(b)
	for lines.Scan() {
		var s Signature
		if err := json.Unmarshal(lines.Bytes(), &s); err != nil {
			return nil, fmt.Errorf("inspect: /embedded: %w", err)
		}
		found = append(found, s)
	}
	if err := lines.Err(); err != nil {
		return nil, fmt.Errorf("inspect: /embedded: %w", err)
	}
	return found, nil
}
