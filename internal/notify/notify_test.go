package notify

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	standardwebhooks "github.com/standard-webhooks/standard-webhooks/libraries/go"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/netguard"
	"github.com/chitonscan/chitonscan/internal/obs"
	"github.com/chitonscan/chitonscan/internal/token"
)

// hosts resolves every name but bad.example to a public address, and bad.example to a private one.
type hosts struct{}

func (hosts) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if host == "bad.example" {
		return []netip.Addr{netip.MustParseAddr("10.0.0.1")}, nil
	}
	return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
}

type secrets struct {
	secret  string
	revoked bool
	err     error
	asked   string
}

func (s *secrets) CallbackSecret(_ context.Context, id string) (string, bool, error) {
	s.asked = id
	return s.secret, s.revoked, s.err
}

const (
	scanID = "019389a6-6e8f-7c3a-9a35-5f0d2c1b7e44"
	target = "http://receiver.example/hook?key=in-the-url"
)

var payload = Payload{URL: target, TokenID: "token-1", Body: json.RawMessage(`{"scanId":"` + scanID + `"}`)}

// notifier connects to server whatever it dials, and returns it with its secrets and a count of the connections.
func notifier(t *testing.T, server string) (*Notifier, *secrets, *atomic.Int32) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "f")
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
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	dep, err := config.LoadDeployment(path, config.RoleWorker, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	dials := new(atomic.Int32)
	g, err := netguard.New(dep, netguard.WithNetwork(hosts{}, func(ctx context.Context, network, _ string) (net.Conn, error) {
		dials.Add(1)
		return (&net.Dialer{}).DialContext(ctx, network, server)
	}))
	if err != nil {
		t.Fatal(err)
	}
	secret, err := token.NewWebhookSecret()
	if err != nil {
		t.Fatal(err)
	}
	s := &secrets{secret: secret}
	return New(g, s), s, dials
}

func serve(t *testing.T, h http.HandlerFunc) (*Notifier, *secrets, *atomic.Int32) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return notifier(t, srv.Listener.Addr().String())
}

func answer(code int, header ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		for i := 0; i+1 < len(header); i += 2 {
			w.Header().Set(header[i], header[i+1])
		}
		w.WriteHeader(code)
	}
}

// send makes one attempt, checking that it was counted once and that its error says nothing of the address.
func send(t *testing.T, n *Notifier, p Payload) (Result, time.Duration, error) {
	t.Helper()
	count := func() (c [3]float64) {
		for i := range c {
			c[i] = testutil.ToFloat64(obs.Callbacks.WithLabelValues(Result(i).label()))
		}
		return c
	}
	before := count()
	r, after, err := n.Send(t.Context(), scanID, p)
	want := before
	want[r]++
	if got := count(); got != want {
		t.Errorf("callbacks_total (delivered, retry, failed) = %v, want %v", got, want)
	}
	if err != nil {
		for _, leak := range []string{"receiver.example", "bad.example", "in-the-url", "10.0.0.1", "203.0.113", "127.0.0.1"} {
			if strings.Contains(err.Error(), leak) {
				t.Errorf("the error holds %q: %v", leak, err)
			}
		}
	}
	return r, after, err
}

// Every attempt is verified by the specification's own library, under one webhook-id and its own timestamp.
func TestSignature(t *testing.T) {
	type got struct {
		header http.Header
		body   []byte
		method string
	}
	var requests []got
	n, s, _ := serve(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		requests = append(requests, got{r.Header.Clone(), body, r.Method})
	})
	wh, err := standardwebhooks.NewWebhook(s.secret)
	if err != nil {
		t.Fatal(err)
	}
	for _, at := range []time.Time{time.Now().Add(-time.Minute), time.Now()} {
		n.now = func() time.Time { return at }
		if r, _, err := send(t, n, payload); r != Delivered || err != nil {
			t.Fatalf("Send = %v, %v", r, err)
		}
	}
	if s.asked != payload.TokenID {
		t.Errorf("the secret asked for is %q", s.asked)
	}
	for _, r := range requests {
		if err := wh.Verify(r.body, r.header); err != nil {
			t.Errorf("Verify: %v", err)
		}
		if r.method != http.MethodPost || r.header.Get("Content-Type") != "application/json" {
			t.Errorf("%s with Content-Type %q", r.method, r.header.Get("Content-Type"))
		}
		if string(r.body) != string(payload.Body) {
			t.Errorf("body %s", r.body)
		}
		if r.header.Get("Authorization") != "" {
			t.Error("a callback carries an Authorization header")
		}
	}
	a, b := requests[0].header, requests[1].header
	if a.Get("webhook-id") != b.Get("webhook-id") || a.Get("webhook-timestamp") == b.Get("webhook-timestamp") {
		t.Errorf("ids %q, %q; timestamps %q, %q", a.Get("webhook-id"), b.Get("webhook-id"),
			a.Get("webhook-timestamp"), b.Get("webhook-timestamp"))
	}
}

// The value is Python's uuid.uuid5(uuid.NAMESPACE_URL, scanID).
func TestMessageID(t *testing.T) {
	const want = "msg_c5aa23fd-a015-5ae8-98b2-96a5dea955a1"
	if got := messageID(scanID); got != want {
		t.Errorf("messageID = %s, want %s", got, want)
	}
}

func TestStatusCodes(t *testing.T) {
	for code, want := range map[int]Result{
		200: Delivered, 201: Delivered, 204: Delivered, 299: Delivered,
		300: Failed, 304: Failed, 400: Failed, 401: Failed, 404: Failed, 410: Failed, 499: Failed,
		408: Retry, 429: Retry, 500: Retry, 502: Retry, 503: Retry, 599: Retry,
	} {
		n, _, _ := serve(t, answer(code))
		r, after, err := send(t, n, payload)
		if r != want || after != 0 || (err == nil) != (want == Delivered) {
			t.Errorf("%d: %v, %v, %v; want %v", code, r, after, err, want)
		}
		if err != nil && !strings.Contains(err.Error(), strconv.Itoa(code)) {
			t.Errorf("%d: the error does not say the status: %v", code, err)
		}
	}
}

func TestRetryAfter(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, c := range []struct {
		code   int
		header string
		want   time.Duration
	}{
		{429, "120", 2 * time.Minute},
		{503, now.Add(time.Hour).Format(http.TimeFormat), time.Hour},
		{503, now.Add(-time.Hour).Format(http.TimeFormat), 0},
		{500, "-5", 0},
		{500, "soon", 0},
		{429, "99999999999999999999999", 9223372036 * time.Second},
		{404, "120", 0}, // nothing is retried
		{200, "120", 0},
	} {
		n, _, _ := serve(t, answer(c.code, "Retry-After", c.header))
		n.now = func() time.Time { return now }
		if _, after, _ := send(t, n, payload); after != c.want {
			t.Errorf("%d, Retry-After %q: %v, want %v", c.code, c.header, after, c.want)
		}
	}
}

func TestRefusedAddress(t *testing.T) {
	for _, c := range []struct {
		url  string
		want error
	}{
		{"ftp://receiver.example/x", netguard.ErrBadAddress},
		{"http://user:pw@receiver.example/x", netguard.ErrBadAddress},
		{"http://receiver.example:9999/x", netguard.ErrBadAddress},
		{"http://10.0.0.1/x", netguard.ErrBadAddress},
		{"http://bad.example/x?key=in-the-url", netguard.ErrDenied},
	} {
		n, _, dials := serve(t, answer(200))
		p := payload
		p.URL = c.url
		r, _, err := send(t, n, p)
		if r != Failed || !errors.Is(err, c.want) {
			t.Errorf("%s: %v, %v; want failed, %v", c.url, r, err, c.want)
		}
		if dials.Load() != 0 {
			t.Errorf("%s: connected", c.url)
		}
	}
}

func TestRevokedKey(t *testing.T) {
	n, s, dials := serve(t, answer(200))
	s.revoked = true
	if r, _, err := send(t, n, payload); r != Failed || !errors.Is(err, ErrKeyRevoked) {
		t.Errorf("Send = %v, %v", r, err)
	}
	if dials.Load() != 0 {
		t.Error("a request was sent")
	}
}

func TestUnreadableSecret(t *testing.T) {
	down := errors.New("down")
	for _, c := range []struct {
		secret string
		err    error
	}{{err: down}, {secret: ""}, {secret: "whsec_"}, {secret: "whsec_!!"}, {secret: "c2VjcmV0"}} { //nolint:gosec // not credentials
		n, s, dials := serve(t, answer(200))
		s.secret, s.err = c.secret, c.err
		r, _, err := send(t, n, payload)
		if r != Retry || err == nil || (c.err != nil && !errors.Is(err, down)) {
			t.Errorf("%+v: %v, %v", c, r, err)
		}
		if dials.Load() != 0 {
			t.Errorf("%+v: a request was sent", c)
		}
	}
}

func TestNoRedirects(t *testing.T) {
	var paths []string
	n, _, _ := serve(t, func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		if r.URL.Path == "/hook" {
			http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
		}
	})
	if r, _, err := send(t, n, payload); r != Failed || err == nil {
		t.Errorf("Send = %v, %v", r, err)
	}
	if len(paths) != 1 {
		t.Errorf("requests: %v", paths)
	}

	// A redirect whose Location does not parse is a redirect too.
	n, _, _ = serve(t, answer(http.StatusFound, "Location", "http://[::1"))
	if r, _, err := send(t, n, payload); r != Failed || err == nil {
		t.Errorf("bad Location: %v, %v", r, err)
	}
}

func TestConnectionFailures(t *testing.T) {
	// Nothing listens.
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	n, _, _ := notifier(t, addr)
	if r, _, err := send(t, n, payload); r != Retry || !errors.Is(err, errConnection) {
		t.Errorf("refused connection: %v, %v", r, err)
	}

	// A certificate from no authority the service trusts.
	srv := httptest.NewUnstartedServer(answer(200))
	srv.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	n, _, _ = notifier(t, srv.Listener.Addr().String())
	p := payload
	p.URL = "https://receiver.example/hook?key=in-the-url"
	if r, _, err := send(t, n, p); r != Retry || !errors.Is(err, errCertificate) {
		t.Errorf("untrusted certificate: %v, %v", r, err)
	}
}

// The attempt as a whole is bounded: a receiver that never answers is given up on.
func TestTimeout(t *testing.T) {
	release := make(chan struct{})
	n, _, _ := serve(t, func(http.ResponseWriter, *http.Request) { <-release })
	t.Cleanup(func() { close(release) })
	if n.timeout != config.CallbackTimeout {
		t.Errorf("timeout %v", n.timeout)
	}
	n.timeout = 100 * time.Millisecond
	start := time.Now()
	if r, _, err := send(t, n, payload); r != Retry || !errors.Is(err, errTimeout) {
		t.Errorf("Send = %v, %v", r, err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %v", d)
	}
}

// A worker that is stopping says so, so that the task is not mistaken for a receiver's failure.
func TestCancelled(t *testing.T) {
	n, _, _ := serve(t, answer(200))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	r, _, err := n.Send(ctx, scanID, payload)
	if r != Retry || !errors.Is(err, context.Canceled) {
		t.Errorf("Send = %v, %v", r, err)
	}
}
