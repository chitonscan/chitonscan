package inspect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	// maxResult bounds the result file of one embedded search.
	maxResult = 16 << 20
	// checkTimeout bounds asking a tool for its version.
	checkTimeout = 30 * time.Second
	// readHeaderTimeout bounds reading a request's header, and shutdownTimeout the requests left at a stop.
	readHeaderTimeout = 10 * time.Second
	shutdownTimeout   = 5 * time.Second
)

// Config is what the supervisor is given. It has no settings: the worker sends what each job needs.
type Config struct {
	Exec    string   // inspect-exec, which starts each tool under the filter
	Self    []string // the command that runs `chitond inspect`, such as {"/usr/local/bin/chitond", "inspect"}
	Magika  string   // magika-pipe
	Binwalk string   // binwalk-pipe
	// SevenZip is 7-Zip's program, which reads containers.
	SevenZip string
	WorkDir  string // scratch, for each job a directory of its own
	Log      *slog.Logger
}

// Supervisor runs the tools for the worker's requests.
type Supervisor struct {
	cfg          Config
	magic, model *pool
	versions     atomic.Pointer[map[string]string] // nil until every tool has answered under the filter

	rarMu       sync.Mutex
	rarVersions map[string]string // of the RAR command, by path, asked of each once
}

// NewSupervisor makes the process non-dumpable, so that a tool cannot read or write its memory, and returns a
// Supervisor that is not ready until Check succeeds.
func NewSupervisor(cfg Config) (*Supervisor, error) {
	if _, _, err := syscall.Syscall(syscall.SYS_PRCTL, syscall.PR_SET_DUMPABLE, 0, 0); err != 0 {
		return nil, fmt.Errorf("inspect: making the supervisor non-dumpable: %w", err)
	}
	magicArgs := append(append([]string{}, cfg.Self[1:]...), "magic")
	return &Supervisor{
		cfg:         cfg,
		magic:       &pool{launcher: cfg.Exec, dir: cfg.WorkDir, path: cfg.Self[0], args: magicArgs},
		model:       &pool{launcher: cfg.Exec, dir: cfg.WorkDir, path: cfg.Magika},
		rarVersions: map[string]string{},
	}, nil
}

// Close ends the long-lived processes.
func (s *Supervisor) Close() {
	s.magic.close()
	s.model.close()
}

// Check asks each tool for its version, under the filter. Only when all answer is the supervisor ready: a filter that
// cannot be installed leaves it not ready.
func (s *Supervisor) Check(ctx context.Context) error {
	versions := map[string]string{}
	for name, argv := range map[string][]string{
		"mimetype": append(append([]string{s.cfg.Self[0]}, s.cfg.Self[1:]...), "magic", "--version"),
		"magika":   {s.cfg.Magika, "--version"},
		"binwalk":  {s.cfg.Binwalk, "--version"},
		"7-zip":    {s.cfg.SevenZip}, // with no arguments it prints what it is, and how to use it
	} {
		v, err := s.version(ctx, argv)
		if err != nil {
			return fmt.Errorf("inspect: %s: %w", name, err)
		}
		if name == "7-zip" {
			if v, err = sevenZipVersion(v); err != nil {
				return err
			}
		}
		versions[name] = v
	}
	s.versions.Store(&versions)
	return nil
}

func (s *Supervisor) version(ctx context.Context, argv []string) (string, error) {
	out, err := os.CreateTemp(s.cfg.WorkDir, "version-*")
	if err != nil {
		return "", err
	}
	defer func() {
		_ = out.Close()
		_ = os.Remove(out.Name())
	}()
	p, err := start(s.cfg.Exec, s.cfg.WorkDir, nil, out, argv[0], argv[1:]...)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	select {
	case <-p.exited:
	case <-ctx.Done():
		p.kill()
		return "", ctx.Err()
	}
	if p.err != nil {
		return "", p.failure()
	}
	b, err := io.ReadAll(io.NewSectionReader(out, 0, stderrKept))
	if err != nil {
		return "", err
	}
	v := strings.TrimSpace(string(b))
	if v == "" {
		return "", errors.New("it reports no version")
	}
	return v, nil
}

// Handler serves the protocol. Until the supervisor is ready it runs no tool.
func (s *Supervisor) Handler() http.Handler {
	mux := http.NewServeMux()
	ready := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if s.versions.Load() == nil {
				http.Error(w, "not ready", http.StatusServiceUnavailable)
				return
			}
			h(w, r)
		}
	}
	mux.HandleFunc("GET /ping", ready(func(http.ResponseWriter, *http.Request) {}))
	mux.HandleFunc("GET /versions", ready(func(w http.ResponseWriter, r *http.Request) {
		// With rar, the version of the operator's RAR command alone: what it prints, which asking runs it.
		if command := r.URL.Query().Get("rar"); command != "" {
			s.rarVersionOf(w, r, command)
			return
		}
		s.answer(w, *s.versions.Load())
	}))
	mux.HandleFunc("POST /magic", ready(func(w http.ResponseWriter, r *http.Request) {
		var a magicAnswer
		s.ask(w, r, s.magic, EndsSize, &a)
	}))
	mux.HandleFunc("POST /model", ready(func(w http.ResponseWriter, r *http.Request) {
		var a modelAnswer
		s.ask(w, r, s.model, sampleSize, &a)
	}))
	mux.HandleFunc("POST /embedded", ready(s.embedded))
	mux.HandleFunc("POST /container", ready(s.container))
	mux.HandleFunc("POST /rar", ready(s.rar))
	return mux
}

func (s *Supervisor) answer(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		s.cfg.Log.Debug("answering", "error", err)
	}
}

func (s *Supervisor) fail(w http.ResponseWriter, r *http.Request, status int, err error) {
	s.cfg.Log.Warn("inspector request failed", "path", r.URL.Path, "error", err)
	http.Error(w, err.Error(), status)
}

// requestTimeout is the worker's inspect_timeout, sent with each request.
func requestTimeout(r *http.Request) (time.Duration, error) {
	d, err := time.ParseDuration(r.URL.Query().Get("timeout"))
	if err != nil || d <= 0 {
		return 0, errors.New("inspect: a request needs a positive timeout")
	}
	return d, nil
}

// ask passes a request's sample to a long-lived tool and its answer back.
func (s *Supervisor) ask(w http.ResponseWriter, r *http.Request, p *pool, limit int, answer any) {
	timeout, err := requestTimeout(r)
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, err)
		return
	}
	size, err := strconv.ParseInt(r.URL.Query().Get("size"), 10, 64)
	if err != nil || size < 0 {
		s.fail(w, r, http.StatusBadRequest, errors.New("inspect: a sample needs the artefact's size"))
		return
	}
	if err := http.NewResponseController(w).SetReadDeadline(time.Now().Add(timeout)); err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	parts, err := readSample(r.Body, limit)
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, err)
		return
	}
	parts.size = size
	// Read to the end, so that the server notices a client that gives up while the tool works.
	if _, err := io.Copy(io.Discard, r.Body); err != nil {
		s.fail(w, r, http.StatusBadRequest, err)
		return
	}
	err = p.ask(r.Context(), parts.encode(), timeout, func(line []byte) error {
		return strictJSON(line, answer)
	})
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	s.answer(w, answer)
}

// strictJSON decodes a tool's answer; a member the answer does not have, such as an error, fails it.
func strictJSON(line []byte, v any) error {
	d := json.NewDecoder(strings.NewReader(string(line)))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return fmt.Errorf("answer %q: %w", line, err)
	}
	return nil
}

// embedded searches the request's body with a binwalk of its own.
func (s *Supervisor) embedded(w http.ResponseWriter, r *http.Request) {
	timeout, err := requestTimeout(r)
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, err)
		return
	}
	dir, err := os.MkdirTemp(s.cfg.WorkDir, "job-*")
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	defer func() {
		if err := os.RemoveAll(dir); err != nil {
			s.cfg.Log.Warn("removing scratch", "error", err)
		}
	}()
	found, err := s.search(r.Context(), dir, r.Body, http.NewResponseController(w).SetReadDeadline, timeout)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	enc := json.NewEncoder(w)
	for _, f := range found {
		if err := enc.Encode(f); err != nil {
			s.cfg.Log.Debug("answering", "error", err)
			return
		}
	}
}

// errStalled ends a search that has moved no bytes and given no result for the request's timeout.
var errStalled = errors.New("inspect: no progress within inspect_timeout")

// progress is a request's body: each read of it must bring something within the request's timeout, and each that does
// resets the job's timer.
type progress struct {
	r        io.Reader
	deadline func(time.Time) error
	timer    *time.Timer
	d        time.Duration
}

func (p progress) Read(b []byte) (int, error) {
	if err := p.deadline(time.Now().Add(p.d)); err != nil {
		return 0, err
	}
	n, err := p.r.Read(b)
	if n > 0 {
		p.timer.Reset(p.d)
	}
	return n, err
}

func (s *Supervisor) search(ctx context.Context, dir string, body io.Reader, deadline func(time.Time) error,
	timeout time.Duration) ([]Signature, error) {
	inR, inW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer func() { _ = inW.Close() }()
	result := filepath.Join(dir, "result.json")
	out, err := os.Create(result) //nolint:gosec // the job's own scratch
	if err != nil {
		_ = inR.Close()
		return nil, err
	}
	p, err := start(s.cfg.Exec, dir, inR, out, s.cfg.Binwalk)
	_ = inR.Close()
	_ = out.Close()
	if err != nil {
		return nil, err
	}
	// Before the pipe closes: a tool must not take what it has had of a failed stream for the whole of it.
	defer p.kill()

	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	timer := time.AfterFunc(timeout, func() { cancel(errStalled) })
	defer timer.Stop()
	defer context.AfterFunc(ctx, p.kill)()

	src := &sourceReader{r: progress{body, deadline, timer, timeout}}
	sent, err := io.Copy(inW, src)
	stopped := err != nil // binwalk did not take all of it
	switch {
	case ctx.Err() != nil:
		return nil, context.Cause(ctx)
	case src.err != nil:
		return nil, fmt.Errorf("inspect: reading the artefact: %w", src.err)
	case err != nil:
		s.cfg.Log.Debug("the search stopped reading", "error", err) // its exit and result say why
	}
	if err := inW.Close(); err != nil {
		return nil, err
	}
	<-p.exited
	switch {
	case ctx.Err() != nil:
		return nil, context.Cause(ctx)
	case p.err != nil:
		return nil, fmt.Errorf("inspect: %s: %w", s.cfg.Binwalk, p.failure())
	}
	found, read, err := readResult(result)
	switch {
	case err != nil:
		return nil, err
	case stopped || read != sent:
		return nil, fmt.Errorf("inspect: the search read %d of the artefact's %d bytes", read, sent)
	}
	return found, nil
}

// readResult reads binwalk-pipe's answer: what it found, and in how many bytes. No answer is an error, never an answer
// that found nothing.
func readResult(path string) ([]Signature, int64, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, 0, fmt.Errorf("inspect: the search left no result: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() > maxResult {
		return nil, 0, fmt.Errorf("inspect: the search's result is not a regular file of at most %d bytes", maxResult)
	}
	if info.Size() == 0 {
		return nil, 0, errors.New("inspect: the search left no result")
	}
	b, err := os.ReadFile(path) //nolint:gosec // the job's own scratch, checked above
	if err != nil {
		return nil, 0, err
	}
	var result struct {
		Size    *int64       `json:"size"`
		FileMap *[]Signature `json:"file_map"`
	}
	if err := json.Unmarshal(b, &result); err != nil {
		return nil, 0, fmt.Errorf("inspect: the search's result: %w", err)
	}
	if result.Size == nil || result.FileMap == nil {
		return nil, 0, errors.New("inspect: the search's result holds no analysis")
	}
	return *result.FileMap, *result.Size, nil
}

// Serve listens on the Unix socket and serves until ctx ends. A check that fails leaves the inspector not ready, and is
// tried again.
func (s *Supervisor) Serve(ctx context.Context, socket string, retry time.Duration) error {
	if err := os.Remove(socket); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var lc net.ListenConfig
	l, err := lc.Listen(ctx, "unix", socket)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: readHeaderTimeout}
	go func() {
		for ctx.Err() == nil {
			err := s.Check(ctx)
			if err == nil {
				return
			}
			s.cfg.Log.Error("not ready", "error", err)
			select {
			case <-ctx.Done():
			case <-time.After(retry):
			}
		}
	}()
	stopped := make(chan struct{})
	defer context.AfterFunc(ctx, func() {
		defer close(stopped)
		stop, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
		defer cancel()
		if err := srv.Shutdown(stop); err != nil {
			_ = srv.Close()
		}
	})()
	defer s.Close()
	if err := srv.Serve(l); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	<-stopped
	return nil
}
