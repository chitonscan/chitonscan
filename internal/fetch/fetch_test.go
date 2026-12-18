package fetch

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/netguard"
)

// hosts resolves every name but bad.example to a public address, and bad.example to a private one.
type hosts struct{}

func (hosts) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if host == "bad.example" {
		return []netip.Addr{netip.MustParseAddr("10.0.0.1")}, nil
	}
	return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
}

// fetcher connects to server whatever it dials, and does not wait between attempts.
func fetcher(t *testing.T, server string) *Fetcher {
	t.Helper()
	dir := t.TempDir()
	file := filepath.Join(dir, "f")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	y := strings.ReplaceAll(`
database: {url_file: F}
encryption: {key_file: F}
valkey: {address: "valkey:6379", password_file: F}
s3: {url: "https://s3.example/b", credentials_file: F}
tls: {cert_file: F, key_file: F}
web: {public_url: "https://scan.example"}
net: {cluster_ranges: ["10.244.0.0/16"], allow_http: true}
`, "F", file)
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	dep, err := config.LoadDeployment(path, config.RoleWorker, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	g, err := netguard.New(dep, netguard.WithNetwork(hosts{}, func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, server)
	}))
	if err != nil {
		t.Fatal(err)
	}
	f := New(g)
	f.wait = func(context.Context, int) error { return nil }
	return f
}

// serve starts a server for h and returns a fetcher that reaches it, and a count of its requests.
func serve(t *testing.T, h http.HandlerFunc) (*Fetcher, *atomic.Int32) {
	t.Helper()
	n := new(atomic.Int32)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		h(w, r)
	}))
	t.Cleanup(srv.Close)
	return fetcher(t, srv.Listener.Addr().String()), n
}

const artefact = "http://repo.example/files/app.tar.gz?sig=urlsecret"

func into(b *strings.Builder) func(io.Reader) error {
	return func(r io.Reader) error {
		b.Reset()
		_, err := io.Copy(b, r)
		return err
	}
}

// detail checks err is a failure to retrieve with the detail want, and that its text holds nothing of the request.
func detail(t *testing.T, err error, want string) {
	t.Helper()
	var fe *Error
	if !errors.As(err, &fe) || fe.Detail != want {
		t.Errorf("%v, want the detail %q", err, want)
		return
	}
	for _, secret := range []string{"urlsecret", "repo.example", "bad.example", "10.0.0.1", "203.0.113", "127.0.0"} {
		if strings.Contains(err.Error(), secret) {
			t.Errorf("the text %q holds %q", err, secret)
		}
	}
}

func TestFetch(t *testing.T) {
	var auth atomic.Value
	f, n := serve(t, func(w http.ResponseWriter, r *http.Request) {
		auth.Store(r.Header.Get("Authorization"))
		if r.Header.Get("Accept-Encoding") != "" {
			t.Error("the fetch asks for an encoding")
		}
		w.Header().Set("Content-Encoding", "gzip") // the bytes are still what is scanned
		_, _ = io.WriteString(w, "not really gzip")
	})
	var got strings.Builder
	if err := f.Fetch(context.Background(), artefact, "tok", into(&got)); err != nil {
		t.Fatal(err)
	}
	if got.String() != "not really gzip" || auth.Load() != "Bearer tok" || n.Load() != 1 {
		t.Errorf("body %q, Authorization %v, %d requests", got.String(), auth.Load(), n.Load())
	}
	if err := f.Fetch(context.Background(), artefact, "", into(&got)); err != nil || auth.Load() != "" {
		t.Errorf("without a token: %v, Authorization %v", err, auth.Load())
	}
}

func TestStatus(t *testing.T) {
	for code, attempts := range map[int]int32{404: 1, 401: 1, 429: 1, 500: 3, 503: 3, 300: 1} {
		f, n := serve(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) })
		err := f.Fetch(context.Background(), artefact, "tok", func(io.Reader) error {
			t.Error("sink called for a failure")
			return nil
		})
		detail(t, err, "HTTP "+strconv.Itoa(code))
		if n.Load() != attempts {
			t.Errorf("%d: %d attempts, want %d", code, n.Load(), attempts)
		}
	}
}

// A body cut off part way is retried from its start, so a sink never sees a part of one attempt before another's.
func TestCutBody(t *testing.T) {
	var cut atomic.Int32
	cut.Store(1)
	f, n := serve(t, func(w http.ResponseWriter, _ *http.Request) {
		if cut.Add(-1) >= 0 {
			w.Header().Set("Content-Length", "100")
			_, _ = io.WriteString(w, "half")
			return
		}
		_, _ = io.WriteString(w, "the whole artefact")
	})
	var got strings.Builder
	calls := 0
	err := f.Fetch(context.Background(), artefact, "", func(r io.Reader) error {
		calls++
		return into(&got)(r)
	})
	if err != nil || got.String() != "the whole artefact" || calls != 2 || n.Load() != 2 {
		t.Errorf("%v, body %q, %d calls, %d requests", err, got.String(), calls, n.Load())
	}

	cut.Store(100)
	detail(t, f.Fetch(context.Background(), artefact, "", into(&got)), detailConnection)
}

// An error of the sink's own, such as a store that is down or an artefact too large, is not the host's.
func TestSinkError(t *testing.T) {
	f, n := serve(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "body") })
	mine := errors.New("store: down")
	err := f.Fetch(context.Background(), artefact, "", func(io.Reader) error { return mine })
	var fe *Error
	if !errors.Is(err, mine) || errors.As(err, &fe) || n.Load() != 1 {
		t.Errorf("%v, %d requests", err, n.Load())
	}
}

func TestDetails(t *testing.T) {
	ctx := context.Background()
	f, n := serve(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/again?sig=urlsecret", http.StatusFound)
	})
	none := func(io.Reader) error { return nil }
	detail(t, f.Fetch(ctx, artefact, "", none), "HTTP 302")
	if n.Load() != 4 {
		t.Errorf("redirects: %d requests", n.Load())
	}
	n.Store(0)
	for _, url := range []string{"http://bad.example/x?sig=urlsecret", "http://10.0.0.1/x", "ftp://repo.example/x"} {
		detail(t, f.Fetch(ctx, url, "", none), detailDenied)
	}
	if n.Load() != 0 {
		t.Errorf("a refused address was asked: %d requests", n.Load())
	}

	// Nothing listening.
	l, err := net.Listen("tcp", "127.0.0.1:0") //nolint:noctx // a test
	if err != nil {
		t.Fatal(err)
	}
	gone := l.Addr().String()
	_ = l.Close()
	detail(t, fetcher(t, gone).Fetch(ctx, artefact, "", none), detailConnection)

	// A certificate from no root the guard has.
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer tlsSrv.Close()
	detail(t, fetcher(t, tlsSrv.Listener.Addr().String()).Fetch(ctx, "https://example.com/x", "", none), detailCertificate)
}

func TestTimeout(t *testing.T) {
	release := make(chan struct{})
	f, _ := serve(t, func(http.ResponseWriter, *http.Request) { <-release })
	defer close(release)
	f.client = f.guard.Client(50*time.Millisecond, redirects)
	detail(t, f.Fetch(context.Background(), artefact, "", func(io.Reader) error { return nil }), detailTimeout)
}

// A host that stops sending part way through fails the attempt.
func TestStalled(t *testing.T) {
	f, n := serve(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "half")
		_ = http.NewResponseController(w).Flush()
		<-r.Context().Done()
	})
	f.idle = 50 * time.Millisecond
	var got strings.Builder
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	detail(t, f.Fetch(ctx, artefact, "", into(&got)), detailTimeout)
	if n.Load() != 3 {
		t.Errorf("%d attempts", n.Load())
	}
}

// The limit is on waiting for the host: a download longer than it succeeds while bytes keep coming, and so does one
// whose reader takes longer than it between reads.
// fakeTimer is the idle timer, fired by the test: nothing here depends on how long anything takes.
type fakeTimer struct {
	mu     sync.Mutex
	active bool
	fn     func()
}

func (f *fakeTimer) Reset(time.Duration) bool {
	f.mu.Lock()
	was := f.active
	f.active = true
	f.mu.Unlock()
	return was
}

func (f *fakeTimer) Stop() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	was := f.active
	f.active = false
	return was
}

func (f *fakeTimer) running() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.active
}

// fire is the timer running out: it does what the timer's function does if the timer is running, and nothing if not.
func (f *fakeTimer) fire() bool {
	f.mu.Lock()
	run := f.active
	f.active = false
	f.mu.Unlock()
	if run {
		f.fn()
	}
	return run
}

// waitRunning returns once the reader is waiting for the host. It waits for that, not for a time: the limit is only
// there so that a broken test fails and does not hang.
func (f *fakeTimer) waitRunning(t *testing.T) {
	t.Helper()
	for stop := time.Now().Add(time.Minute); !f.running(); runtime.Gosched() {
		if time.Now().After(stop) {
			t.Error("the reader never waited for the host")
			return
		}
	}
}

func useFakeTimer(f *Fetcher) *fakeTimer {
	ft := &fakeTimer{}
	f.afterFunc = func(_ time.Duration, fn func()) idleTimer { ft.fn = fn; return ft }
	return ft
}

// The idle timer runs only while a read waits for the host, so a reader that takes its time between reads, however
// long, does not fail a fetch that is going on.
func TestIdleTimerRunsOnlyWhileReading(t *testing.T) {
	var ft *fakeTimer
	chunks := make(chan struct{})
	f, n := serve(t, func(w http.ResponseWriter, r *http.Request) {
		_ = http.NewResponseController(w).Flush() // the headers, so that the reader can start
		for range 3 {
			ft.waitRunning(t) // the reader is waiting for the next chunk, with the timer running
			_, _ = io.WriteString(w, "part ")
			_ = http.NewResponseController(w).Flush()
			select {
			case chunks <- struct{}{}:
			case <-r.Context().Done(): // the reader has gone
				return
			}
		}
	})
	ft = useFakeTimer(f)
	var got strings.Builder
	err := f.Fetch(context.Background(), artefact, "", func(r io.Reader) error {
		got.Reset()
		buf := make([]byte, 5)
		for range 3 {
			k, err := io.ReadFull(r, buf)
			if err != nil {
				return err
			}
			got.Write(buf[:k])
			<-chunks
			if ft.running() {
				t.Error("the timer is still running once the read has what it waited for")
			}
			// The reader is away with what it has read: the timer running out now does nothing.
			if ft.fire() {
				t.Error("the timer ran out while the reader was not reading")
			}
		}
		return nil
	})
	if err != nil || got.String() != "part part part " || n.Load() != 1 {
		t.Errorf("a reader that takes its time: %v, %q, %d requests", err, got.String(), n.Load())
	}
}

// A read that waits for the host until the timer runs out ends the attempt as a timeout.
func TestIdleTimerRunsOutWhileReading(t *testing.T) {
	var ft *fakeTimer
	f, _ := serve(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "part ")
		_ = http.NewResponseController(w).Flush()
		<-r.Context().Done() // then nothing more
	})
	ft = useFakeTimer(f)
	f.attempts = 1
	err := f.Fetch(context.Background(), artefact, "", func(r io.Reader) error {
		buf := make([]byte, 5)
		if _, err := io.ReadFull(r, buf); err != nil {
			return err
		}
		go func() {
			ft.waitRunning(t) // the second read is waiting for the host
			ft.fire()
		}()
		_, err := io.ReadAll(r)
		return err
	})
	detail(t, err, detailTimeout)
}

// A cancelled task is not a failure to retrieve.
func TestCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	f, _ := serve(t, func(_ http.ResponseWriter, r *http.Request) {
		cancel()
		<-r.Context().Done()
	})
	err := f.Fetch(ctx, artefact, "", func(io.Reader) error { return nil })
	var fe *Error
	if !errors.Is(err, context.Canceled) || errors.As(err, &fe) {
		t.Errorf("%v", err)
	}
}
