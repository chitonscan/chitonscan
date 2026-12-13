package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

const (
	// maxRetries is how often one request is sent again.
	maxRetries = 5
	// pollFirst and pollMax bound the backoff between polls.
	pollFirst, pollMax = time.Second, 10 * time.Second
	// maxAnswer is the most read of an answer.
	maxAnswer = 16 << 20
	// maxName is the longest file name the service takes, in characters.
	maxName = 255
)

type client struct {
	base            *url.URL
	token, password string
	group           string
	async           bool
	http            *http.Client
	sleep           func(time.Duration)
}

// newHTTPClient follows no redirect: a redirect is answered as it is.
func newHTTPClient() *http.Client {
	return &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// answer is what the service said to one request.
type answer struct {
	status     int
	retryAfter time.Duration
	retry      bool // there was a Retry-After
	body       []byte
}

// refusal says why the service did not do what was asked.
func (a answer) refusal() error {
	var p Problem
	if json.Unmarshal(a.body, &p) != nil || p.Code == "" {
		return fmt.Errorf("the server answered %d %s", a.status, http.StatusText(a.status))
	}
	if p.Detail != nil && *p.Detail != "" {
		return fmt.Errorf("%s: %s", p.Code, *p.Detail)
	}
	return errors.New(string(p.Code))
}

// result is the scan an answer holds.
func (a answer) result() (*ScanResult, error) {
	var r ScanResult
	if err := json.Unmarshal(a.body, &r); err != nil || r.ScanId == "" || !r.State.Valid() {
		return nil, fmt.Errorf("the server answered %d with no scan result", a.status)
	}
	return &r, nil
}

// scan submits a file and waits for its result.
func (c *client) scan(ctx context.Context, path string) (*ScanResult, error) {
	// Stat comes first: opening a FIFO would wait for its writer.
	info, err := os.Stat(path)
	if err != nil {
		return nil, fileError(err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}

	var got answer
	for retries := 0; ; retries++ {
		// A failure with no answer is not sent again: the service may have taken the scan.
		if got, err = c.upload(ctx, path); err != nil {
			return nil, err
		}
		if got.status == http.StatusOK || got.status == http.StatusAccepted {
			break
		}
		if !got.retry || retries == maxRetries {
			return nil, got.refusal()
		}
		c.sleep(got.retryAfter)
	}
	result, err := got.result()
	if err != nil || result.State == Completed {
		return result, err
	}
	return c.poll(ctx, result.ScanId)
}

// poll asks for a scan until it has completed.
func (c *client) poll(ctx context.Context, id string) (*ScanResult, error) {
	backoff := pollFirst
	wait := backoff
	var refusals, failures int
	for {
		c.sleep(wait)
		backoff = min(2*backoff, pollMax)
		wait = backoff

		got, err := c.get(ctx, id)
		switch {
		case err == nil && got.status == http.StatusOK:
			result, err := got.result()
			if err != nil || result.State == Completed {
				return result, err
			}
			refusals, failures = 0, 0
		case err == nil && got.retry:
			if refusals++; refusals > maxRetries {
				return nil, got.refusal()
			}
			wait = got.retryAfter
		case err != nil || got.status >= http.StatusInternalServerError:
			if failures++; failures > maxRetries {
				if err != nil {
					return nil, err
				}
				return nil, got.refusal()
			}
		default:
			return nil, got.refusal()
		}
	}
}

func (c *client) get(ctx context.Context, id string) (answer, error) {
	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodGet,
		c.base.JoinPath("v1", "scans", url.PathEscape(id)).String(),
		nil,
	)
	if err != nil {
		return answer{}, err
	}
	return c.do(req)
}

// upload sends the file as a multipart body, streamed so that it is never held in memory.
func (c *client) upload(ctx context.Context, path string) (answer, error) {
	f, err := os.Open(path) //nolint:gosec // the file the user names
	if err != nil {
		return answer{}, fileError(err)
	}
	defer func() { _ = f.Close() }()

	u := c.base.JoinPath("v1", "scans")
	q := url.Values{}
	if c.group != "" {
		q.Set("group", c.group)
	}
	if c.async {
		q.Set("async", "true")
	}
	u.RawQuery = q.Encode()

	body, pipe := io.Pipe()
	form := multipart.NewWriter(pipe)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), body)
	if err != nil {
		return answer{}, err
	}
	req.Header.Set("Content-Type", form.FormDataContentType())

	written := make(chan struct{})
	go func() {
		defer close(written)
		pipe.CloseWithError(c.writeForm(form, sentName(path), f))
	}()
	// The writer is stopped and waited for before the file is closed. The answer has been read by then: stopping the
	// body sooner could lose it.
	defer func() {
		_ = body.Close()
		<-written
	}()
	return c.do(req)
}

// writeForm writes the password, which the service reads first, and then the file.
func (c *client) writeForm(form *multipart.Writer, name string, file io.Reader) error {
	if c.password != "" {
		if err := form.WriteField("archivePassword", c.password); err != nil {
			return err
		}
	}
	part, err := form.CreateFormFile("file", name)
	if err != nil {
		return err
	}
	if _, err := io.Copy(part, file); err != nil {
		return err
	}
	return form.Close()
}

// do sends a request with the token and reads the whole answer.
func (c *client) do(req *http.Request) (answer, error) {
	req.Header.Set("Authorization", "Bearer "+c.token)
	res, err := c.http.Do(req)
	if err != nil {
		return answer{}, err
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxAnswer))
	if err != nil {
		return answer{}, fmt.Errorf("reading the answer: %w", err)
	}
	a := answer{status: res.StatusCode, body: body}
	if s, err := strconv.Atoi(res.Header.Get("Retry-After")); err == nil && s >= 0 {
		a.retry, a.retryAfter = true, time.Duration(s)*time.Second
	}
	return a, nil
}

// sentName is the name the service is given: the file's base name, made acceptable to it so that the file is still
// scanned.
func sentName(path string) string {
	name := []rune(clean(filepath.Base(path)))
	return string(name[:min(len(name), maxName)])
}

// fileError drops the path from an error about the file, which its line of output already names.
func fileError(err error) error {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}
