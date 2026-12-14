package inspect

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

// shortDir is a directory with a short path, as a Unix socket needs.
func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "i")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

type inspector struct {
	*Supervisor
	client *Client
	work   string
	socket string
}

// newInspector serves a supervisor whose launcher and tools are those given, waits until it is ready and returns a client for it.
func newInspector(t *testing.T, launcher, magika, binwalk, sevenZip string, timeout time.Duration) inspector {
	t.Helper()
	dir := shortDir(t)
	work := filepath.Join(dir, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	s, err := NewSupervisor(Config{
		Exec: launcher, Self: []string{standIn(t, dir, "chitond")}, Magika: magika, Binwalk: binwalk, WorkDir: work,
		SevenZip: sevenZip,
		Log:      slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "s")
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, socket, time.Second) }()
	t.Cleanup(func() {
		stop()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	c := NewClient(socket, timeout)
	for until := time.Now().Add(time.Minute); ; time.Sleep(10 * time.Millisecond) {
		err := c.Ping(t.Context())
		if err == nil {
			break
		}
		if time.Now().After(until) {
			t.Fatalf("not ready: %v", err)
		}
	}
	return inspector{Supervisor: s, client: c, work: work, socket: socket}
}

func fakes(t *testing.T, timeout time.Duration) inspector {
	t.Helper()
	dir := shortDir(t)
	return newInspector(t, standIn(t, dir, "inspect-exec"), standIn(t, dir, "fake-magika"), standIn(t, dir, "fake-binwalk"),
		standIn(t, dir, "fake-7z"), timeout)
}

const anySize = 1 << 30

func detect(ctx context.Context, i inspector, content string) (Detection, error) {
	return i.client.Detect(ctx, DetectInput{Size: int64(len(content)), Stream: strings.NewReader(content), EmbeddedMax: anySize})
}

// identify asks magic and the model only: the artefact is past the embedded search's limit.
func identify(ctx context.Context, i inspector, content string) (Detection, error) {
	return i.client.Detect(ctx, DetectInput{Head: []byte(content), Tail: []byte(content), Size: int64(len(content))})
}

func idlePID(t *testing.T, p *pool) int {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.idle) != 1 {
		t.Fatalf("%d idle processes, want 1", len(p.idle))
	}
	return p.idle[0].cmd.Process.Pid
}

// gone reports that a process has ended. One that nothing has reaped yet has ended too.
func gone(pid int) bool {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return true
	}
	_, state, _ := strings.Cut(string(b), ") ")
	return strings.HasPrefix(state, "Z")
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for until := time.Now().Add(10 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(until) {
			t.Fatalf("waited in vain until %s", what)
		}
	}
}

// scratchEmpty waits for the supervisor to have removed every job's directory.
func scratchEmpty(t *testing.T, work string) {
	t.Helper()
	eventually(t, "the jobs' scratch was removed", func() bool {
		jobs, err := filepath.Glob(filepath.Join(work, "job-*"))
		return err == nil && len(jobs) == 0
	})
}

func readPID(t *testing.T, path string) int {
	t.Helper()
	var pid int
	eventually(t, path+" was written", func() bool {
		b, err := os.ReadFile(path) //nolint:gosec // the test's own directory
		if err != nil {
			return false
		}
		pid, err = strconv.Atoi(string(b))
		return err == nil
	})
	return pid
}

func TestDetectAndVersions(t *testing.T) {
	i := fakes(t, time.Minute)
	want := map[string]string{"mimetype": magicVersion, "magika": "magika fake", "binwalk": "binwalk fake"}
	got := i.client.Versions()
	for tool, v := range want {
		if got[tool] != v {
			t.Errorf("version of %s is %q, want %q", tool, got[tool], v)
		}
	}
	d, err := detect(t.Context(), i, "just some text\n")
	if err != nil {
		t.Fatal(err)
	}
	// The fake embedded search reports a ZIP at offset 1 that ends where the artefact does.
	if d.Type != "text" || d.Magic != "text" || d.Model != "text" || d.Embedded != "" || d.EmbeddedSkipped {
		t.Errorf("Detect gave %+v", d)
	}
	if got := strings.Join(d.Reasons, ","); got != "embedded,polyglot" {
		t.Errorf("reasons %q, want embedded,polyglot", got)
	}
	scratchEmpty(t, i.work)
}

func TestLongLivedProcessesAreReused(t *testing.T) {
	i := fakes(t, time.Minute)
	var model, magic []int
	for range 3 {
		if _, err := detect(t.Context(), i, "text"); err != nil {
			t.Fatal(err)
		}
		model, magic = append(model, idlePID(t, i.model)), append(magic, idlePID(t, i.magic))
	}
	if model[0] != model[2] || magic[0] != magic[2] {
		t.Errorf("model processes %v, magic processes %v: want one of each, reused", model, magic)
	}
	// One that has ended while idle is replaced without failing a request.
	i.magic.mu.Lock()
	w := i.magic.idle[0]
	i.magic.mu.Unlock()
	w.kill()
	if _, err := detect(t.Context(), i, "text"); err != nil {
		t.Fatal(err)
	}
	if pid := idlePID(t, i.magic); pid == magic[0] {
		t.Error("the ended process is still in use")
	}
}

func TestModelProcessIsReplacedAfterAFailure(t *testing.T) {
	i := fakes(t, 2*time.Second)
	for _, what := range []string{"crash", "hang", "twice", "error", "junk", "cancel"} {
		t.Run(what, func(t *testing.T) {
			if _, err := identify(t.Context(), i, "text"); err != nil {
				t.Fatal(err)
			}
			before := idlePID(t, i.model)
			ctx := t.Context()
			content := what
			if what == "cancel" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 500*time.Millisecond)
				defer cancel()
				content = "hang"
			}
			if _, err := identify(ctx, i, content); err == nil {
				t.Fatal("no error")
			}
			eventually(t, "the process was killed", func() bool { return gone(before) })
			if _, err := identify(t.Context(), i, "text"); err != nil {
				t.Fatal(err)
			}
			if pid := idlePID(t, i.model); pid == before {
				t.Error("the same process answered again")
			}
		})
	}
}

func TestSearchFailures(t *testing.T) {
	i := fakes(t, time.Minute)
	for what, says := range map[string]string{
		"crash":   "exit status 3",
		"silent":  "left no result",
		"bracket": "the search's result: invalid character",
		"cut":     "the search's result: unexpected end of JSON input",
		"link":    "not a regular file",
		"unread":  "read 0 of the artefact's 6 bytes",
		"short":   "read 4 of the artefact's 5 bytes",
		"nosize":  "holds no analysis",
	} {
		t.Run(what, func(t *testing.T) {
			if _, err := detect(t.Context(), i, what); err == nil || !strings.Contains(err.Error(), says) {
				t.Errorf("error %v, want one saying %q", err, says)
			}
			scratchEmpty(t, i.work)
		})
	}
}

func TestCancelKillsTheSearchsProcessGroup(t *testing.T) {
	i := fakes(t, time.Minute)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := detect(ctx, i, "hang")
		done <- err
	}()
	pid, child := readPID(t, filepath.Join(i.work, "pid")), readPID(t, filepath.Join(i.work, "child"))
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("Detect: %v, want cancelled", err)
	}
	eventually(t, "the tool and its child were killed", func() bool { return gone(pid) && gone(child) })
	scratchEmpty(t, i.work)
}

func TestSearchIsKilledAtItsTimeout(t *testing.T) {
	i := fakes(t, time.Second)
	if _, err := detect(t.Context(), i, "hang"); err == nil || !strings.Contains(err.Error(), "inspect_timeout") {
		t.Errorf("Detect: %v, want no progress within inspect_timeout", err)
	}
	scratchEmpty(t, i.work)
}

// A client that sends part of a body and then nothing is given up on.
func TestStalledBodyIsGivenUp(t *testing.T) {
	i := fakes(t, time.Second)
	for _, path := range []string{"/embedded", "/magic"} {
		t.Run(path, func(t *testing.T) {
			body, w := io.Pipe()
			defer func() { _ = w.Close() }()
			go func() { _, _ = w.Write([]byte("some bytes")) }()
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			// Frees the client, which would otherwise wait on its own writer, if the inspector does not give up.
			defer context.AfterFunc(ctx, func() { _ = w.CloseWithError(ctx.Err()) })()
			q := i.client.query()
			q.Set("size", "100")
			if _, err := i.client.do(ctx, http.MethodPost, path, q, body); err == nil || ctx.Err() != nil {
				t.Errorf("the request ended with %v, the test's deadline %v", err, ctx.Err())
			}
			scratchEmpty(t, i.work)
		})
	}
}

func TestEmbeddedLimit(t *testing.T) {
	i := fakes(t, time.Minute)
	searched := filepath.Join(i.work, "searched")
	large := strings.Repeat("a", 3*EndsSize) + "the end"
	for name, in := range map[string]DetectInput{
		"known size":   {Size: int64(len(large)), Stream: strings.NewReader(large), EmbeddedMax: 100},
		"unknown size": {Size: -1, Stream: iotest.HalfReader(strings.NewReader(large)), EmbeddedMax: int64(len(large) - 1)},
		"understated":  {Size: 10, Stream: strings.NewReader(large), EmbeddedMax: 100},
		"ends given":   {Head: []byte(large[:EndsSize]), Tail: []byte(large[len(large)-EndsSize:]), Size: int64(len(large)), Stream: strings.NewReader(large), EmbeddedMax: 100},
	} {
		t.Run(name, func(t *testing.T) {
			d, err := i.client.Detect(t.Context(), in)
			if err != nil {
				t.Fatal(err)
			}
			if !d.EmbeddedSkipped || len(d.Reasons) != 0 || d.Type != "text" {
				t.Errorf("Detect gave %+v, want text, skipped, with no reason", d)
			}
			// The caller hashes what Detect reads: it must have read all of a stream it took the ends from.
			if r, ok := in.Stream.(*strings.Reader); ok && in.Head == nil && r.Len() != 0 {
				t.Errorf("%d bytes of the stream were not read", r.Len())
			}
			scratchEmpty(t, i.work)
			if _, err := os.Stat(searched); !errors.Is(err, os.ErrNotExist) {
				t.Error("a part of the artefact was searched as if it were all of it")
			}
		})
	}
	// At the limit it is searched.
	d, err := i.client.Detect(t.Context(), DetectInput{Size: -1, Stream: strings.NewReader(large), EmbeddedMax: int64(len(large))})
	if err != nil || d.EmbeddedSkipped {
		t.Errorf("at the limit: %+v, %v", d, err)
	}
}

// onceReader gives its content once, with no way back, and counts what it gave.
type onceReader struct {
	r io.Reader
	n int
}

func (o *onceReader) Read(p []byte) (int, error) {
	n, err := o.r.Read(p)
	o.n += n
	return n, err
}

// The walker hashes and stores an entry from the same single read that Detect takes its ends from.
func TestAStreamPassesThroughOnce(t *testing.T) {
	i := fakes(t, time.Minute)
	content := make([]byte, 5*EndsSize+3)
	for n := range content {
		content[n] = byte(n % 251)
	}
	for name, limit := range map[string]int64{"searched": anySize, "too large to search": 100} {
		t.Run(name, func(t *testing.T) {
			source := &onceReader{r: bytes.NewReader(content)}
			var onward bytes.Buffer
			_, err := i.client.Detect(t.Context(), DetectInput{Size: -1, Stream: io.TeeReader(source, &onward), EmbeddedMax: limit})
			if err != nil {
				t.Fatal(err)
			}
			if source.n != len(content) || !bytes.Equal(onward.Bytes(), content) {
				t.Errorf("read %d bytes and passed on %d, want the artefact's %d, once", source.n, onward.Len(), len(content))
			}
		})
	}
}

func TestAFailingStreamIsNotSearched(t *testing.T) {
	i := fakes(t, time.Minute)
	broken := errors.New("the store went away")
	_, err := i.client.Detect(t.Context(), DetectInput{
		Size: -1, Stream: io.MultiReader(bytes.NewReader(make([]byte, 1<<20)), iotest.ErrReader(broken)),
		EmbeddedMax: anySize,
	})
	if !errors.Is(err, broken) {
		t.Errorf("Detect: %v, want the stream's error", err)
	}
	scratchEmpty(t, i.work)
	if _, err := os.Stat(filepath.Join(i.work, "searched")); !errors.Is(err, os.ErrNotExist) {
		t.Error("a part of the artefact was searched as if it were all of it")
	}
}

func TestNotReadyWithoutTheFilter(t *testing.T) {
	dir := shortDir(t)
	magika := standIn(t, dir, "fake-magika")
	s, err := NewSupervisor(Config{
		Exec: standIn(t, dir, "nofilter"), Self: []string{standIn(t, dir, "chitond")}, Magika: magika,
		Binwalk: standIn(t, dir, "fake-binwalk"),
		WorkDir: shortDir(t), Log: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	err = s.Check(t.Context())
	if err == nil || !strings.Contains(err.Error(), "no filter here") {
		t.Fatalf("Check: %v, want the filter's error", err)
	}
	h := s.Handler()
	for _, r := range []string{"GET /ping", "GET /versions", "POST /magic", "POST /model", "POST /embedded"} {
		method, path, _ := strings.Cut(r, " ")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), method, path+"?timeout=1s&size=0", nil))
		if w.Code != http.StatusServiceUnavailable {
			t.Errorf("%s answers %d, want 503", r, w.Code)
		}
	}
}

// Without this a tool could read the memory of the supervisor, which is not confined.
func TestToolCannotReadTheSupervisorsMemory(t *testing.T) {
	dir := shortDir(t)
	if _, err := NewSupervisor(Config{Self: []string{"chitond"}}); err != nil {
		t.Fatal(err)
	}
	out, err := os.CreateTemp(dir, "out")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = out.Close() }()
	p, err := start(standIn(t, dir, "inspect-exec"), dir, nil, out, standIn(t, dir, "probe"))
	if err != nil {
		t.Fatal(err)
	}
	<-p.exited
	if p.err != nil {
		t.Fatalf("the probe: %v", p.failure())
	}
	got, err := os.ReadFile(out.Name())
	if err != nil {
		t.Fatal(err)
	}
	// The kernel allows root to read any process.
	if os.Getuid() != 0 && string(got) != "supervisor_memory=EACCES\n" {
		t.Errorf("the supervisor's memory could be opened: %s", got)
	}
}
