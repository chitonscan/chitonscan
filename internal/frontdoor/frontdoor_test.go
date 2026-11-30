package frontdoor

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/obs"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/seal"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/redis/go-redis/v9"
)

// These tests need a real Valkey (7.2 or later): set CHITOND_TEST_VALKEY to
// its host:port. Every test empties database 2.

const (
	exampleSecret = "example-shared-secret"
	secondSecret  = "a-second-consumers-secret-of-32-chars!!"
)

var (
	// The worked example's clock: 15 minutes before its credential expires.
	exampleNow = time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	sentinels  = []string{"SENTINEL-TOKEN", "sentinel-artefact.example", "sentinel-callback.example", exampleSecret, secondSecret}
)

type safeBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *safeBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// failingQueue wraps the real queue to provoke the failures a real Valkey will not on demand.
type failingQueue struct {
	Queue
	mu        sync.Mutex
	admitErr  error
	admitWait time.Duration
	acked     int64
	waited    int
	pingErr   error
}

func (f *failingQueue) Admit(ctx context.Context, j queue.NewJob) (queue.AdmitResult, error) {
	f.mu.Lock()
	err, wait := f.admitErr, f.admitWait
	f.mu.Unlock()
	if wait > 0 {
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	if err != nil {
		return "", err
	}
	return f.Queue.Admit(ctx, j)
}

func (f *failingQueue) WaitReplica(context.Context, int, time.Duration) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.waited++
	return f.acked, nil
}

func (f *failingQueue) Ping(ctx context.Context) error {
	f.mu.Lock()
	err := f.pingErr
	f.mu.Unlock()
	if err != nil {
		return err
	}
	return f.Queue.Ping(ctx)
}

type rig struct {
	t      *testing.T
	admin  *redis.Client
	q      *failingQueue
	real   *queue.Valkey
	front  *Front
	health *obs.Health
	cfg    *config.Config
	mux    *http.ServeMux
	logs   *safeBuf
	sealer seal.Sealer
	now    time.Time
}

func defaultDeny(t *testing.T) []*net.IPNet {
	var nets []*net.IPNet
	for _, s := range []string{"127.0.0.0/8", "::1/128", "169.254.0.0/16", "fe80::/10", "0.0.0.0/32", "::/128"} {
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatal(err)
		}
		nets = append(nets, n)
	}
	return nets
}

func newRig(t *testing.T, mod func(*config.Config)) *rig {
	t.Helper()
	addr := os.Getenv("CHITOND_TEST_VALKEY")
	if addr == "" {
		t.Skip("CHITOND_TEST_VALKEY is not set")
	}
	admin := redis.NewClient(&redis.Options{Addr: addr, DB: 2, Protocol: 2, DisableIdentity: true})
	t.Cleanup(func() { _ = admin.Close() })
	ctx := context.Background()
	if err := admin.FlushDB(ctx).Err(); err != nil {
		t.Fatalf("cannot reach the test Valkey: %v", err)
	}
	_ = admin.ConfigSet(ctx, "maxmemory", "0").Err()
	_ = admin.ConfigSet(ctx, "maxmemory-policy", "noeviction").Err()

	cfg := &config.Config{
		Role: config.RoleIngress, Lanes: []config.Lane{{Name: "default", Weight: 1}, {Name: "bulk", Weight: 1}},
		DenyNets: defaultDeny(t),
		Ingress: config.Ingress{
			Consumers: []config.Consumer{{Name: "entrepot", Secret: exampleSecret}},
			MaxBody:   1 << 20, QueueLimit: 100, ConsumerShare: 100, ConsumerLimit: 100,
			AdmitTimeout: 500 * time.Millisecond, RetryAfter: 30 * time.Second, MaxExpiry: 24 * time.Hour,
			ReplicaWaitTime: 200 * time.Millisecond,
		},
	}
	if mod != nil {
		mod(cfg)
	}
	var lanes []string
	for _, l := range cfg.Lanes {
		lanes = append(lanes, l.Name)
	}
	real, _, err := queue.New(ctx, admin, queue.Options{Lanes: lanes, Lease: time.Minute, ReapInterval: time.Second, MaxAttempts: 3, MaxYields: 10})
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	keys, _ := seal.ParseKeys([]byte("1:" + base64.StdEncoding.EncodeToString(key)))
	sealer, _ := seal.New(keys)

	r := &rig{t: t, admin: admin, real: real, cfg: cfg, logs: &safeBuf{}, sealer: sealer, now: exampleNow}
	r.q = &failingQueue{Queue: real}
	var consumers []string
	for _, c := range cfg.Ingress.Consumers {
		consumers = append(consumers, c.Name)
	}
	m := obs.New(obs.Options{Role: config.RoleIngress, Version: "test", Consumers: consumers, Lanes: lanes})
	r.front = New(Deps{Cfg: cfg, Queue: r.q, Sealer: sealer, Metrics: m, Log: obs.NewLogger(r.logs, slog.LevelDebug, "ingress"), Now: func() time.Time { return r.now }})
	r.mux = http.NewServeMux()
	r.health = obs.NewHealth("ingress", "test", m.Registry)
	r.front.Register(r.mux, r.health)
	return r
}

func sign(secret string, body []byte) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write(body)
	return "sha256=" + hex.EncodeToString(m.Sum(nil))
}

// scan is a valid job; mod changes it.
func scan(id string, mod func(map[string]any)) map[string]any {
	j := map[string]any{
		"type": "scan", "jobId": id, "scanner": "chitonscan", "repository": "npm-proxy", "target": "package",
		"component":   map[string]any{"id": "c1", "name": "lodash", "version": "4.17.20", "format": "npm"},
		"artifactUrl": "https://sentinel-artefact.example/a?token=SENTINEL-TOKEN", "callbackUrl": "https://sentinel-callback.example/cb",
		"token": "SENTINEL-TOKEN", "expiresAt": "2026-11-26T12:15:00Z",
	}
	if mod != nil {
		mod(j)
	}
	return j
}

func (r *rig) post(path string, body any, secret string) *httptest.ResponseRecorder {
	r.t.Helper()
	var raw []byte
	switch b := body.(type) {
	case []byte:
		raw = b
	case string:
		raw = []byte(b)
	default:
		var err error
		if raw, err = json.Marshal(body); err != nil {
			r.t.Fatal(err)
		}
	}
	req := httptest.NewRequest("POST", path, bytes.NewReader(raw))
	req.RemoteAddr = "203.0.113.9:4444"
	req.Header.Set("Content-Type", "application/json")
	if secret != "" {
		req.Header.Set(SignatureHeader, sign(secret, raw))
	}
	rec := httptest.NewRecorder()
	r.mux.ServeHTTP(rec, req)
	return rec
}

func (r *rig) job(j map[string]any) *httptest.ResponseRecorder {
	return r.post(WebhookPath, j, exampleSecret)
}

func (r *rig) want(rec *httptest.ResponseRecorder, code int, text string) {
	r.t.Helper()
	if rec.Code != code || (text != "\x00" && strings.TrimSpace(rec.Body.String()) != text) {
		r.t.Fatalf("got %d %q, want %d %q", rec.Code, rec.Body.String(), code, text)
	}
}

func (r *rig) record(consumer, id string) (queue.Job, bool) {
	rec, ok, err := r.real.Get(context.Background(), queue.KeyOf(consumer, id))
	if err != nil {
		r.t.Fatal(err)
	}
	return rec, ok
}

func (r *rig) noLeaks() {
	r.t.Helper()
	for _, s := range sentinels {
		if strings.Contains(r.logs.String(), s) {
			r.t.Fatalf("a log line contains %q:\n%s", s, r.logs.String())
		}
	}
}

func exampleBody(t *testing.T) []byte {
	b, err := os.ReadFile("testdata/example-job.json")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// FR-1, wire formats: the worked example, byte for byte.
func TestWorkedExample(t *testing.T) {
	r := newRig(t, nil)
	body := exampleBody(t)
	if len(body) != 633 {
		t.Fatalf("the example is %d bytes, not 633", len(body))
	}
	const want = "sha256=29378b0e3404f8538b9841f845ce401e66cf178762f0206c0e05691fdb7c87e9"
	if got := sign(exampleSecret, body); got != want {
		t.Fatalf("the documented signature is not what the secret produces: %s", got)
	}
	req := httptest.NewRequest("POST", WebhookPath+"?onlimit=warn", bytes.NewReader(body))
	req.Header.Set(SignatureHeader, want)
	rec := httptest.NewRecorder()
	r.mux.ServeHTTP(rec, req)
	r.want(rec, 202, "")

	job, ok := r.record("entrepot", "3f2a9c1e-7b64-4d0a-9a55-0c1d2e3f4a5b")
	if !ok || job.State != queue.StateQueued || job.Lane != "default" || job.Repo != "npm-proxy" || job.Name != "lodash" ||
		job.Version != "4.17.20" || job.Format != "npm" || job.Opts != "onlimit=warn" || !job.Expires.Equal(time.Date(2026, 11, 26, 12, 15, 0, 0, time.UTC)) {
		t.Fatalf("record = %+v", job)
	}
	// The credentials are sealed, bound to the job, and open to what was sent.
	for _, leak := range []string{"esj_0123", "consumer.example"} {
		if strings.Contains(job.Sealed, leak) {
			t.Fatal("the record holds a credential in the clear")
		}
	}
	c, err := r.sealer.Open(job.Key, job.Sealed)
	if err != nil || !strings.HasPrefix(c.ArtifactURL, "https://consumer.example/api/v1/scan-jobs/3f2a9c1e") || !strings.HasSuffix(c.CallbackURL, "/result") || !strings.HasPrefix(c.Token, "esj_0123") {
		t.Fatalf("%v %v", c, err)
	}
	// One changed byte of the body is a bad signature.
	changed := append([]byte(nil), body...)
	changed[10] ^= 1
	req = httptest.NewRequest("POST", WebhookPath, bytes.NewReader(changed))
	req.Header.Set(SignatureHeader, want)
	rec = httptest.NewRecorder()
	r.mux.ServeHTTP(rec, req)
	r.want(rec, 401, "bad signature")
}

// FR-1: authentication gives one text for every way of failing, and nothing is stored.
func TestAuthentication(t *testing.T) {
	r := newRig(t, nil)
	body, _ := json.Marshal(scan("a1", nil))
	good := sign(exampleSecret, body)
	for name, header := range map[string]string{
		"missing":       "",
		"wrong prefix":  "sha1=" + good[7:],
		"no prefix":     good[7:],
		"short":         good[:len(good)-1],
		"long":          good + "0",
		"upper case":    "sha256=" + strings.ToUpper(good[7:]),
		"mismatch":      sign("another-secret-of-at-least-32-characters", body),
		"not hex":       "sha256=" + strings.Repeat("z", 64),
		"empty digest":  "sha256=",
		"padded prefix": " " + good,
	} {
		req := httptest.NewRequest("POST", WebhookPath, bytes.NewReader(body))
		if header != "" {
			req.Header.Set(SignatureHeader, header)
		}
		rec := httptest.NewRecorder()
		r.mux.ServeHTTP(rec, req)
		if rec.Code != 401 || strings.TrimSpace(rec.Body.String()) != "bad signature" {
			t.Errorf("%s: %d %q", name, rec.Code, rec.Body)
		}
	}
	if _, ok := r.record("entrepot", "a1"); ok {
		t.Fatal("a refused job was stored")
	}
	if v := testutil.ToFloat64(r.front.Metrics.JobsRejected.WithLabelValues("bad_signature")); v != float64(10) {
		t.Fatalf("bad_signature = %v", v)
	}
	// The peer address is logged for a bad signature, and nothing from the body.
	if !strings.Contains(r.logs.String(), `"remote":"203.0.113.9"`) && !strings.Contains(r.logs.String(), `"event":"job.rejected"`) {
		t.Fatalf("logs:\n%s", r.logs.String())
	}
	// The same body, rightly signed, is accepted.
	r.want(r.job(scan("a1", nil)), 202, "")
}

// Two consumers: the secret that matches identifies the consumer and gives its lane.
func TestSeveralConsumers(t *testing.T) {
	r := newRig(t, func(c *config.Config) {
		c.Ingress.Consumers = []config.Consumer{{Name: "first", Secret: exampleSecret}, {Name: "second", Secret: secondSecret, Lane: "bulk"}}
	})
	r.want(r.post(WebhookPath, scan("same-id", nil), secondSecret), 202, "")
	r.want(r.post(WebhookPath, scan("same-id", nil), exampleSecret), 202, "")
	a, ok1 := r.record("second", "same-id")
	b, ok2 := r.record("first", "same-id")
	if !ok1 || !ok2 || a.Key == b.Key {
		t.Fatal("the same jobId from two consumers must be two jobs")
	}
	if a.Lane != "bulk" || b.Lane != "default" {
		t.Fatalf("lanes %q %q", a.Lane, b.Lane)
	}
	// A lane option beats the consumer's lane.
	r.want(r.post(WebhookPath+"?lane=default", scan("other", nil), secondSecret), 202, "")
	if rec, _ := r.record("second", "other"); rec.Lane != "default" {
		t.Fatalf("lane = %q", rec.Lane)
	}
}

// FR-2: every reply row, and the 400 reasons.
func TestReplies(t *testing.T) {
	r := newRig(t, nil)
	// ping
	rec := r.post(WebhookPath, map[string]any{"type": "ping", "scanner": "chitonscan"}, exampleSecret)
	r.want(rec, 200, `{"ok":true}`)
	if rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("content type %q", rec.Header().Get("Content-Type"))
	}
	for name, tc := range map[string]struct {
		body any
		text string
	}{
		"not json":         {"{nope", "bad json"},
		"not an object":    {"[1,2]", "bad json"},
		"wrong field type": {`{"type":"scan","scanner":1}`, "bad json"},
		"no type":          {map[string]any{"scanner": "x"}, "incomplete scan job"},
		"unknown type":     {map[string]any{"type": "run", "scanner": "x"}, "incomplete scan job"},
		"no scanner":       {scan("a", func(j map[string]any) { delete(j, "scanner") }), "incomplete scan job"},
		"no jobId":         {scan("a", func(j map[string]any) { delete(j, "jobId") }), "incomplete scan job"},
		"jobId 129":        {scan(strings.Repeat("j", 129), nil), "incomplete scan job"},
		"no artifactUrl":   {scan("a", func(j map[string]any) { delete(j, "artifactUrl") }), "incomplete scan job"},
		"no callbackUrl":   {scan("a", func(j map[string]any) { delete(j, "callbackUrl") }), "incomplete scan job"},
		"no token":         {scan("a", func(j map[string]any) { delete(j, "token") }), "incomplete scan job"},
		"token 513":        {scan("a", func(j map[string]any) { j["token"] = strings.Repeat("t", 513) }), "incomplete scan job"},
		"no expiresAt":     {scan("a", func(j map[string]any) { delete(j, "expiresAt") }), "incomplete scan job"},
		"bad target":       {scan("a", func(j map[string]any) { j["target"] = "folder" }), "incomplete scan job"},
		"ftp artefact":     {scan("a", func(j map[string]any) { j["artifactUrl"] = "ftp://x.example/a" }), "bad address"},
		"relative":         {scan("a", func(j map[string]any) { j["callbackUrl"] = "/result" }), "bad address"},
		"no host":          {scan("a", func(j map[string]any) { j["callbackUrl"] = "https:///x" }), "bad address"},
		"expired":          {scan("a", func(j map[string]any) { j["expiresAt"] = "2026-11-26T11:59:59Z" }), "expired"},
		"expiring now":     {scan("a", func(j map[string]any) { j["expiresAt"] = "2026-11-26T12:00:00Z" }), "expired"},
		"too far":          {scan("a", func(j map[string]any) { j["expiresAt"] = "2026-11-27T12:00:01Z" }), "bad expiry"},
		"not a time":       {scan("a", func(j map[string]any) { j["expiresAt"] = "tomorrow" }), "bad expiry"},
	} {
		rec := r.post(WebhookPath, tc.body, exampleSecret)
		if rec.Code != 400 || strings.TrimSpace(rec.Body.String()) != tc.text {
			t.Errorf("%s: %d %q, want 400 %q", name, rec.Code, rec.Body, tc.text)
		}
	}
	// What is accepted: unknown fields are ignored; an image target; the other spelling of the address.
	r.want(r.job(scan("ok1", func(j map[string]any) { j["extra"] = map[string]any{"a": 1}; j["target"] = "image" })), 202, "")
	r.want(r.job(scan("ok2", func(j map[string]any) { j["expiresAt"] = "2026-11-27T12:00:00Z" })), 202, "") // exactly the maximum
	// artefactUrl wins over artifactUrl.
	r.want(r.job(scan("ok3", func(j map[string]any) {
		j["artefactUrl"] = "https://sentinel-artefact.example/the-winner"
	})), 202, "")
	rec3, _ := r.record("entrepot", "ok3")
	if c, _ := r.sealer.Open(rec3.Key, rec3.Sealed); c.ArtifactURL != "https://sentinel-artefact.example/the-winner" {
		t.Fatalf("artefactUrl did not win: %q", c.ArtifactURL)
	}
	// Only artefactUrl, no artifactUrl, is complete.
	r.want(r.job(scan("ok4", func(j map[string]any) { j["artefactUrl"] = j["artifactUrl"]; delete(j, "artifactUrl") })), 202, "")
	// Nothing refused was stored.
	if _, ok := r.record("entrepot", "a"); ok {
		t.Fatal("a refused job was stored")
	}
	// A GET is not a job.
	req := httptest.NewRequest("GET", WebhookPath, nil)
	g := httptest.NewRecorder()
	r.mux.ServeHTTP(g, req)
	if g.Code != 405 {
		t.Fatalf("GET = %d", g.Code)
	}
	// The metric counts each reason.
	for reason, min := range map[string]float64{"bad_json": 3, "incomplete": 10, "bad_address": 3, "expired": 2, "bad_expiry": 2} {
		if v := testutil.ToFloat64(r.front.Metrics.JobsRejected.WithLabelValues(reason)); v < min {
			t.Errorf("%s = %v, want at least %v", reason, v, min)
		}
	}
	r.noLeaks()
}

// The body limit: 1 MiB is accepted, one byte more is 413 before anything is read as JSON.
func TestBodyLimit(t *testing.T) {
	r := newRig(t, nil)
	pad := func(n int) []byte {
		j := scan("big", func(j map[string]any) { j["padding"] = "" })
		b, _ := json.Marshal(j)
		b = bytes.Replace(b, []byte(`"padding":""`), []byte(`"padding":"`+strings.Repeat("p", n)+`"`), 1)
		return b
	}
	base := len(pad(0))
	exact := pad(1<<20 - base)
	if len(exact) != 1<<20 {
		t.Fatalf("test body is %d bytes", len(exact))
	}
	r.want(r.post(WebhookPath, exact, exampleSecret), 202, "")
	over := pad(1<<20 - base + 1)
	r.want(r.post(WebhookPath, over, exampleSecret), 413, "too large")
	// Not even authenticated first: a huge unsigned body is refused as too large.
	r.want(r.post(WebhookPath, over, ""), 413, "too large")
	if v := testutil.ToFloat64(r.front.Metrics.JobsRejected.WithLabelValues("too_large")); v != 2 {
		t.Fatalf("too_large = %v", v)
	}
}

// FR-26: options on the request line, on a ping as well as a scan.
func TestOptions(t *testing.T) {
	r := newRig(t, nil)
	for _, q := range []string{"archives=open", "archives=skip", "onlimit=warn", "onlimit=fail", "onlimit=ignore", "heavy=auto", "heavy=always", "heavy=never", "lane=bulk", "archives=skip&onlimit=fail&heavy=never&lane=bulk"} {
		r.want(r.post(WebhookPath+"?"+q, map[string]any{"type": "ping", "scanner": "x"}, exampleSecret), 200, `{"ok":true}`)
	}
	for _, q := range []string{"archives=maybe", "onlimit=loud", "heavy=sometimes", "lane=nonexistent", "colour=red", "archives=open&archives=skip", "archives=", "lane="} {
		r.want(r.post(WebhookPath+"?"+q, map[string]any{"type": "ping", "scanner": "x"}, exampleSecret), 400, "bad option")
		r.want(r.post(WebhookPath+"?"+q, scan("o", nil), exampleSecret), 400, "bad option")
	}
	// The canonical string holds what was given, sorted, without the lane.
	r.want(r.post(WebhookPath+"?onlimit=fail&lane=bulk&archives=skip", scan("canon", nil), exampleSecret), 202, "")
	rec, _ := r.record("entrepot", "canon")
	if rec.Opts != "archives=skip&onlimit=fail" || rec.Lane != "bulk" {
		t.Fatalf("opts %q lane %q", rec.Opts, rec.Lane)
	}
	r.want(r.job(scan("none", nil)), 202, "")
	if rec, _ := r.record("entrepot", "none"); rec.Opts != "" {
		t.Fatalf("opts %q", rec.Opts)
	}
	// A refused ping queues nothing, and neither does an accepted one.
	if n, _, _ := r.q.Depth(context.Background()); n != 2 {
		t.Fatalf("waiting = %d", n)
	}
}

// FR-31: a job's groups and user are accepted only as the consumer's entry allows; they are labels, not scanner options.
func TestGroupAndUserOptions(t *testing.T) {
	r := newRig(t, func(c *config.Config) {
		c.Ingress.Consumers = []config.Consumer{{
			Name: "entrepot", Secret: exampleSecret, Groups: []string{"platform"},
			AllowedGroups: []string{"cust:*", "security"}, AllowedUsers: []string{"*@example.org"},
		}, {Name: "plain", Secret: secondSecret}}
	})
	ping := map[string]any{"type": "ping", "scanner": "x"}
	eight := "group=cust:1&group=cust:2&group=cust:3&group=cust:4&group=cust:5&group=cust:6&group=cust:7&group=security"
	for _, q := range []string{"group=cust:1", "group=cust:1&group=security", eight, "user=ann@example.org", "group=cust:9&user=bob@example.org&archives=skip"} {
		r.want(r.post(WebhookPath+"?"+q, ping, exampleSecret), 200, `{"ok":true}`)
	}
	for _, q := range []string{
		eight + "&group=cust:8",       // a ninth
		"group=cust:1&group=cust:1",   // repeated
		"group=other",                 // not allowed
		"group=a%20b",                 // not a group name
		"group=",                      // empty
		"user=ann@example.com",        // not allowed
		"user=ann@example.org&user=x", // twice
		"user=a%20b@example.org",      // not a user name
	} {
		r.want(r.post(WebhookPath+"?"+q, ping, exampleSecret), 400, "bad option")
		r.want(r.post(WebhookPath+"?"+q, scan("g", nil), exampleSecret), 400, "bad option")
	}
	// A consumer with no allowances may name neither.
	r.want(r.post(WebhookPath+"?group=security", ping, secondSecret), 400, "bad option")
	r.want(r.post(WebhookPath+"?user=ann@example.org", ping, secondSecret), 400, "bad option")
	// They are not scanner options.
	r.want(r.post(WebhookPath+"?group=security&user=ann@example.org&archives=skip", scan("labelled", nil), exampleSecret), 202, "")
	if rec, _ := r.record("entrepot", "labelled"); rec.Opts != "archives=skip" {
		t.Fatalf("opts %q", rec.Opts)
	}
}

// The scan's labels: the groups the job named, or else the consumer's own.
func TestLabels(t *testing.T) {
	c := config.Consumer{Groups: []string{"platform"}}
	if g, u := (Options{Groups: []string{"a", "b"}, User: "ann"}).Labels(c); len(g) != 2 || g[0] != "a" || u != "ann" {
		t.Fatalf("named: %v %q", g, u)
	}
	if g, u := (Options{}).Labels(c); len(g) != 1 || g[0] != "platform" || u != "" {
		t.Fatalf("consumer's: %v %q", g, u)
	}
	if g, _ := (Options{}).Labels(config.Consumer{}); len(g) != 0 {
		t.Fatalf("none: %v", g)
	}
}

// FR-18: where a job may point.
func TestAddresses(t *testing.T) {
	denied := []string{"http://127.0.0.1/a", "http://127.1.2.3:8080/a", "http://[::1]/a", "http://169.254.169.254/latest", "http://[fe80::1]/a", "http://0.0.0.0/a"}
	r := newRig(t, nil)
	for _, u := range denied {
		r.want(r.job(scan("h", func(j map[string]any) { j["artifactUrl"] = u })), 400, "host not allowed")
		r.want(r.job(scan("h", func(j map[string]any) { j["callbackUrl"] = u })), 400, "host not allowed")
	}
	// Private ranges are not denied by default, and a name is not checked here: the worker checks what it dials.
	r.want(r.job(scan("p1", func(j map[string]any) { j["artifactUrl"] = "http://10.1.2.3/a" })), 202, "")
	r.want(r.job(scan("p2", func(j map[string]any) { j["artifactUrl"] = "http://localhost/a" })), 202, "")

	r = newRig(t, func(c *config.Config) { c.AllowedHosts = []string{"artefacts.example", "*.cdn.example"} })
	ok := func(a, cb string) *httptest.ResponseRecorder {
		return r.job(scan("w", func(j map[string]any) { j["artifactUrl"] = a; j["callbackUrl"] = cb }))
	}
	r.want(ok("https://artefacts.example/a", "https://a.cdn.example/cb"), 202, "")
	r.want(ok("https://ARTEFACTS.example:8443/a", "https://x.y.cdn.example/cb"), 202, "")
	r.want(ok("https://cdn.example/a", "https://a.cdn.example/cb"), 400, "host not allowed")      // a wildcard is not the bare domain
	r.want(ok("https://artefacts.example/a", "https://evil.example/cb"), 400, "host not allowed") // the callback is checked too
	r.want(ok("https://artefacts.example.evil.example/a", "https://a.cdn.example/cb"), 400, "host not allowed")
	r.want(ok("https://evilcdn.example/a", "https://a.cdn.example/cb"), 400, "host not allowed")
	if !HostMatches([]string{"*.example.com"}, "a.example.com.") || HostMatches([]string{"*.example.com"}, "example.com") {
		t.Fatal("HostMatches")
	}
}

// FR-11, wire formats: repeats.
func TestRepeats(t *testing.T) {
	r := newRig(t, func(c *config.Config) { c.Ingress.QueueLimit = 1 })
	r.want(r.job(scan("r1", nil)), 202, "")
	r.want(r.job(scan("r1", nil)), 202, "") // a repeat queues nothing
	if n, _, _ := r.q.Depth(context.Background()); n != 1 {
		t.Fatalf("waiting = %d", n)
	}
	// The queue is full for a new job, but a repeat is answered 202 whatever the load.
	rec := r.job(scan("r2", nil))
	r.want(rec, 503, "busy")
	r.want(r.job(scan("r1", nil)), 202, "")
	r.front.memOver.Store(true)
	r.want(r.job(scan("r1", nil)), 202, "")
	if v := testutil.ToFloat64(r.front.Metrics.Admissions.WithLabelValues("duplicate")); v != 3 {
		t.Fatalf("duplicates = %v", v)
	}
}

// FR-28, NFR-13: refusals are one 503 with a retry hint, whatever the cause.
func TestRefusals(t *testing.T) {
	r := newRig(t, func(c *config.Config) {
		c.Ingress.QueueLimit = 4
		c.Ingress.RetryAfter = 12500 * time.Millisecond
		c.Ingress.Consumers = []config.Consumer{{Name: "first", Secret: exampleSecret}, {Name: "second", Secret: secondSecret}}
		c.Ingress.ConsumerLimit = 2
	})
	busy := func(rec *httptest.ResponseRecorder) {
		r.t.Helper()
		r.want(rec, 503, "busy")
		if rec.Header().Get("Retry-After") != "13" { // rounded up to whole seconds
			r.t.Fatalf("Retry-After = %q", rec.Header().Get("Retry-After"))
		}
	}
	r.want(r.post(WebhookPath, scan("a1", nil), exampleSecret), 202, "")
	r.want(r.post(WebhookPath, scan("a2", nil), exampleSecret), 202, "")
	// The first consumer is at its share: refused alone.
	busy(r.post(WebhookPath, scan("a3", nil), exampleSecret))
	r.want(r.post(WebhookPath, scan("b1", nil), secondSecret), 202, "")
	if v := testutil.ToFloat64(r.front.Metrics.ConsumerRefused.WithLabelValues("first")); v != 1 {
		t.Fatalf("consumer_refused = %v", v)
	}
	if v := testutil.ToFloat64(r.front.Metrics.ConsumerRefused.WithLabelValues("second")); v != 0 {
		t.Fatalf("consumer_refused(second) = %v", v)
	}
	r.want(r.post(WebhookPath, scan("b2", nil), secondSecret), 202, "")
	// The queue is full (4 waiting): the second consumer is refused too, with the same answer.
	busy(r.post(WebhookPath, scan("b3", nil), secondSecret))
	for _, res := range []string{"admitted", "consumer_full", "full"} {
		if testutil.ToFloat64(r.front.Metrics.Admissions.WithLabelValues(res)) == 0 {
			t.Errorf("admissions{%s} is 0", res)
		}
	}
	if !strings.Contains(r.logs.String(), `"event":"job.admission_failed"`) {
		t.Fatal("no job.admission_failed")
	}
	// Memory over the ceiling refuses a new job, with the same text.
	r2 := newRig(t, nil)
	r2.front.memOver.Store(true)
	busy2 := r2.job(scan("m1", nil))
	r2.want(busy2, 503, "busy")
	if v := testutil.ToFloat64(r2.front.Metrics.Admissions.WithLabelValues("memory")); v != 1 {
		t.Fatalf("memory = %v", v)
	}
	if _, ok := r2.record("entrepot", "m1"); ok {
		t.Fatal("a refused job was stored")
	}
	r.noLeaks()
}

// Failure handling: Valkey slow or down is a 503 and nothing else.
func TestValkeyUnavailable(t *testing.T) {
	r := newRig(t, nil)
	r.q.admitErr = errors.New("connection refused")
	r.want(r.job(scan("u1", nil)), 503, "busy")
	r.q.admitErr, r.q.admitWait = nil, 2*time.Second
	begin := time.Now()
	r.want(r.job(scan("u2", nil)), 503, "busy") // the admit timeout, 500 ms
	if d := time.Since(begin); d < 400*time.Millisecond || d > 1500*time.Millisecond {
		t.Fatalf("took %v", d)
	}
	if v := testutil.ToFloat64(r.front.Metrics.Admissions.WithLabelValues("unavailable")); v != 2 {
		t.Fatalf("unavailable = %v", v)
	}
	if !strings.Contains(r.logs.String(), `"result":"unavailable"`) {
		t.Fatalf("logs:\n%s", r.logs.String())
	}
	r.noLeaks()
}

// FR-29, NFR-5: the optional replica wait.
func TestReplicaWait(t *testing.T) {
	r := newRig(t, func(c *config.Config) { c.Ingress.ReplicaWait = true })
	r.q.acked = 0
	r.want(r.job(scan("w1", nil)), 202, "") // the wait times out: still 202
	if v := testutil.ToFloat64(r.front.Metrics.ReplicaWaitMiss); v != 1 || r.q.waited != 1 {
		t.Fatalf("misses %v, waits %d", v, r.q.waited)
	}
	r.q.acked = 1
	r.want(r.job(scan("w2", nil)), 202, "")
	if v := testutil.ToFloat64(r.front.Metrics.ReplicaWaitMiss); v != 1 {
		t.Fatalf("misses %v", v)
	}
	r.want(r.job(scan("w2", nil)), 202, "") // a repeat does not wait
	if r.q.waited != 2 {
		t.Fatalf("waits = %d", r.q.waited)
	}
	// Off by default.
	r = newRig(t, nil)
	r.want(r.job(scan("w3", nil)), 202, "")
	if r.q.waited != 0 {
		t.Fatal("waited with the wait off")
	}
}

// A job sent again after it finished undelivered is accepted and its verdict redelivered.
func TestRedelivery(t *testing.T) {
	r := newRig(t, nil)
	// A worker compares the expiry with the server's clock, so this job's must be real.
	r.now = time.Now()
	soon := func(j map[string]any) { j["expiresAt"] = r.now.Add(time.Hour).UTC().Format(time.RFC3339) }
	r.want(r.job(scan("d1", soon)), 202, "")
	ctx := context.Background()
	es, err := r.real.Read(ctx, "w", 1, time.Second)
	if err != nil || len(es) != 1 {
		t.Fatal(es, err)
	}
	tr, err := r.real.Take(ctx, "w", es[0])
	if err != nil || tr.Status != queue.TakeOK {
		t.Fatal(tr, err)
	}
	if ok, err := r.real.Report(ctx, tr.Hold, tr.Job.Key, queue.Result{Outcome: queue.OutcomeClean, Body: "{}"}); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if ok, err := r.real.Complete(ctx, tr.Hold, tr.Job.Key, queue.OutcomeUndelivered); err != nil || !ok {
		t.Fatal(ok, err)
	}
	r.want(r.job(scan("d1", soon)), 202, "")
	if v := testutil.ToFloat64(r.front.Metrics.Admissions.WithLabelValues("redelivered")); v != 1 {
		t.Fatalf("redelivered = %v", v)
	}
	if rec, ok := r.record("entrepot", "d1"); !ok || rec.Result != "{}" {
		t.Fatalf("%+v", rec)
	}
}

func TestReadinessAndBackground(t *testing.T) {
	r := newRig(t, nil)
	if err := r.front.Ready(); err == nil {
		t.Fatal("ready before the first ping")
	}
	r.front.Ping(context.Background())
	if err := r.front.Ready(); err != nil {
		t.Fatal(err)
	}
	if v := testutil.ToFloat64(r.front.Metrics.ValkeyUp); v != 1 {
		t.Fatalf("valkey_up = %v", v)
	}
	// Valkey stops answering: the failure is logged once, and readiness lapses after 5 seconds.
	r.q.pingErr = errors.New("connection refused")
	r.front.Ping(context.Background())
	r.front.Ping(context.Background())
	if v := testutil.ToFloat64(r.front.Metrics.ValkeyUp); v != 0 {
		t.Fatalf("valkey_up = %v", v)
	}
	if n := strings.Count(r.logs.String(), `"event":"valkey.down"`); n != 1 {
		t.Fatalf("valkey.down logged %d times", n)
	}
	r.front.lastPing.Store(time.Now().Add(-6 * time.Second).UnixNano())
	if err := r.front.Ready(); err == nil {
		t.Fatal("ready with valkey down for 6 seconds")
	}
	r.q.pingErr = nil
	r.front.Ping(context.Background())
	if err := r.front.Ready(); err != nil || !strings.Contains(r.logs.String(), `"event":"valkey.up"`) {
		t.Fatalf("%v\n%s", err, r.logs.String())
	}
	r.front.Stop()
	if err := r.front.Ready(); err == nil || err.Error() != "stopping" {
		t.Fatalf("%v", err)
	}
}

// Ingress records the queue's depth, the age of the oldest waiting job, each
// consumer's unfinished jobs and the memory ratio, and gates admission on memory.
func TestSample(t *testing.T) {
	r := newRig(t, func(c *config.Config) {
		c.Ingress.Consumers = []config.Consumer{{Name: "entrepot", Secret: exampleSecret}, {Name: "second", Secret: secondSecret}}
	})
	r.want(r.job(scan("s1", nil)), 202, "")
	r.want(r.job(scan("s2", func(j map[string]any) {})), 202, "")
	r.want(r.post(WebhookPath+"?lane=bulk", scan("s3", nil), secondSecret), 202, "")
	time.Sleep(150 * time.Millisecond)
	ctx := context.Background()
	r.front.Sample(ctx)
	m := r.front.Metrics
	if v := testutil.ToFloat64(m.QueueWaiting.WithLabelValues("default")); v != 2 {
		t.Errorf("waiting{default} = %v", v)
	}
	if v := testutil.ToFloat64(m.QueueWaiting.WithLabelValues("bulk")); v != 1 {
		t.Errorf("waiting{bulk} = %v", v)
	}
	if v := testutil.ToFloat64(m.QueueOldestWait.WithLabelValues("default")); v < 0.1 || v > 5 {
		t.Errorf("oldest{default} = %v", v)
	}
	if v := testutil.ToFloat64(m.ConsumerUnfinish.WithLabelValues("entrepot")); v != 2 {
		t.Errorf("unfinished{entrepot} = %v", v)
	}
	if v := testutil.ToFloat64(m.ConsumerUnfinish.WithLabelValues("second")); v != 1 {
		t.Errorf("unfinished{second} = %v", v)
	}
	if v := testutil.ToFloat64(m.QueueLimit); v != 100 {
		t.Errorf("queue_limit = %v", v)
	}
	// No maxmemory: no ratio is recorded and nothing is refused.
	if r.front.MemoryOver() {
		t.Fatal("memory over with no ceiling")
	}
	// With a maxmemory close to what is used, admission refuses.
	used, _, err := r.real.MemoryUse(ctx)
	if err != nil || used == 0 {
		t.Fatalf("%d %v", used, err)
	}
	if err := r.admin.ConfigSet(ctx, "maxmemory", strconv.FormatInt(used+used/20, 10)).Err(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.admin.ConfigSet(context.Background(), "maxmemory", "0").Err() })
	r.front.Sample(ctx)
	if !r.front.MemoryOver() {
		t.Fatal("memory not over a ceiling at 95% of maxmemory")
	}
	r.want(r.job(scan("s4", nil)), 503, "busy")
	r.want(r.job(scan("s1", nil)), 202, "") // a repeat still gets 202
	if v := testutil.ToFloat64(m.Admissions.WithLabelValues("memory")); v != 1 {
		t.Errorf("admissions{memory} = %v", v)
	}
	// Room again: admission resumes.
	_ = r.admin.ConfigSet(ctx, "maxmemory", "0").Err()
	r.front.Sample(ctx)
	if r.front.MemoryOver() {
		t.Fatal("still over the ceiling")
	}
	r.want(r.job(scan("s5", nil)), 202, "")
}

// When every worker that reports is scratch-low in two samples in a row, new jobs are refused with the protocol's busy
// and the reason, scratch, is only in the metrics; a repeat of a queued job still gets 202; no workers is not a scratch
// problem; and the refusal ends as soon as one worker recovers.
func TestAdmissionRefusesWhenEveryWorkerIsScratchLow(t *testing.T) {
	r := newRig(t, nil)
	ctx := context.Background()
	m := r.front.Metrics
	status := func(worker, state string) {
		t.Helper()
		if err := r.admin.HSet(ctx, "chiton:w:"+worker, "scratch", state).Err(); err != nil {
			t.Fatal(err)
		}
		_ = r.admin.Expire(ctx, "chiton:w:"+worker, time.Minute).Err()
	}
	t.Cleanup(func() { _ = r.admin.Del(context.Background(), "chiton:w:a", "chiton:w:b").Err() })

	// No worker reports: nothing is refused for scratch space, however many samples are taken.
	r.front.Sample(ctx)
	r.front.Sample(ctx)
	if r.front.ScratchOver() {
		t.Fatal("refused for scratch space with no worker")
	}
	r.want(r.job(scan("c1", nil)), 202, "")

	// One worker low, one not: not a condition of the whole service.
	status("a", "low")
	status("b", "ok")
	r.front.Sample(ctx)
	r.front.Sample(ctx)
	if r.front.ScratchOver() {
		t.Fatal("refused while one worker has room")
	}

	// Every worker low, but only in one sample: not yet.
	status("b", "low")
	r.front.Sample(ctx)
	if r.front.ScratchOver() {
		t.Fatal("refused on the first sample")
	}
	// In two in a row: refused. The reply is the protocol's busy.
	r.front.Sample(ctx)
	if !r.front.ScratchOver() {
		t.Fatal("not refused after two samples with every worker low")
	}
	r.want(r.job(scan("c2", nil)), 503, "busy")
	r.want(r.job(scan("c1", nil)), 202, "") // a repeat of a queued job still gets 202
	if v := testutil.ToFloat64(m.Admissions.WithLabelValues("scratch")); v != 1 {
		t.Errorf("admissions{scratch} = %v", v)
	}
	if v := testutil.ToFloat64(m.Admissions.WithLabelValues("full")); v != 0 {
		t.Errorf("admissions{full} = %v", v)
	}

	// One worker recovers: the refusal ends at the next sample.
	status("b", "ok")
	r.front.Sample(ctx)
	if r.front.ScratchOver() {
		t.Fatal("still refusing after a worker recovered")
	}
	r.want(r.job(scan("c3", nil)), 202, "")
}

// T7, NFR-12: with sentinel credentials, no code path leaves one in the logs or in a reply.
func TestNoCredentialsInLogsOrReplies(t *testing.T) {
	r := newRig(t, func(c *config.Config) { c.AllowedHosts = []string{"allowed.example"} })
	var replies strings.Builder
	record := func(rec *httptest.ResponseRecorder) {
		replies.WriteString(rec.Body.String())
		replies.WriteString(fmt.Sprint(rec.Header()))
	}
	record(r.job(scan("n1", nil))) // host not allowed
	record(r.job(scan("n2", func(j map[string]any) { j["expiresAt"] = "2020-01-01T00:00:00Z" })))
	record(r.job(scan("n3", func(j map[string]any) { delete(j, "jobId") })))
	record(r.post(WebhookPath, scan("n4", nil), "wrong-secret-wrong-secret-wrong-secret!"))
	r.q.admitErr = errors.New("connection refused")
	r.cfg.AllowedHosts = nil
	record(r.job(scan("n5", nil)))
	r.q.admitErr = nil
	record(r.job(scan("n6", nil)))
	record(r.post(WebhookPath+"?bogus=1", scan("n7", nil), exampleSecret))
	r.noLeaks()
	for _, s := range sentinels {
		if strings.Contains(replies.String(), s) {
			t.Fatalf("a reply contains %q", s)
		}
	}
	// Every log line is one JSON object with the role.
	for _, line := range strings.Split(strings.TrimSpace(r.logs.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil || m["role"] != "ingress" || m["event"] == nil {
			t.Fatalf("bad log line %q", line)
		}
	}
}

func TestAdmitDurationIsObserved(t *testing.T) {
	r := newRig(t, nil)
	r.want(r.job(scan("t1", nil)), 202, "")
	r.want(r.job(scan("t1", func(j map[string]any) { delete(j, "token") })), 400, "incomplete scan job")
	if n := testutil.CollectAndCount(r.front.Metrics.AdmitDuration); n == 0 {
		t.Fatal("admit_duration_seconds is not recorded")
	}
}

// The autoscaler reads the queue's demand from ingress's own /status: the jobs waiting, the bundle
// jobs waiting and the jobs running, added together, and the age of the oldest waiting job.
func TestStatusQueue(t *testing.T) {
	r := newRig(t, nil)
	for _, id := range []string{"q1", "q2", "q3"} {
		r.want(r.job(scan(id, nil)), 202, "")
	}
	ctx := context.Background()
	es, err := r.real.Read(ctx, "w1", 1, time.Second)
	if err != nil || len(es) != 1 {
		t.Fatalf("Read = %v, %v", es, err)
	}
	// A bundle job is waiting in its lane's bundle stream.
	if err := r.admin.XAdd(ctx, &redis.XAddArgs{Stream: "chiton:b:default", Values: map[string]any{"j": "k.0"}}).Err(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	r.front.Sample(ctx)
	mux := http.NewServeMux()
	r.health.Register(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/status", nil))
	var st struct {
		Queue map[string]float64 `json:"queue"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("%v: %s", err, rec.Body.String())
	}
	q := st.Queue
	if q["waiting"] != 2 || q["bundlesWaiting"] != 1 || q["running"] != 1 || q["demand"] != 4 || q["limit"] != 100 || q["oldestWaitSeconds"] < 0.05 {
		t.Fatalf("queue = %v", q)
	}
}

// The test queue passes the rate calls to the real one.
func (f *failingQueue) SetIngressRate(ctx context.Context, pod string, perSecond float64) error {
	return f.Queue.(RateStore).SetIngressRate(ctx, pod, perSecond)
}

func (f *failingQueue) IngressRates(ctx context.Context) (float64, int, error) {
	return f.Queue.(RateStore).IngressRates(ctx)
}

// status reads /status.
func (r *rig) status() map[string]map[string]float64 {
	r.t.Helper()
	mux := http.NewServeMux()
	r.health.Register(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/status", nil))
	var st map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		r.t.Fatalf("%v: %s", err, rec.Body.String())
	}
	out := map[string]map[string]float64{}
	for k, v := range st {
		var m map[string]float64
		if json.Unmarshal(v, &m) == nil {
			out[k] = m
		}
	}
	return out
}

// Every ingress replica records its webhook requests per second over the last 15 seconds, and each reports them all
// together, with how many replicas reported, on /status for the autoscaler. A replica that stops drops out.
func TestIngressRequestRate(t *testing.T) {
	r := newRig(t, nil)
	r.front.Pod = "in-1"
	// A second replica on the same Valkey.
	other := New(Deps{Cfg: r.cfg, Queue: r.q, Sealer: r.sealer, Metrics: obs.New(obs.Options{Role: config.RoleIngress, Version: "test", Lanes: []string{"default", "bulk"}}),
		Log: obs.NewLogger(&safeBuf{}, slog.LevelDebug, "ingress"), Now: func() time.Time { return r.now }, Pod: "in-2"})
	ctx := context.Background()
	if st := r.status(); st["ingress"]["replicas"] != 0 || st["ingress"]["requestsPerSecond"] != 0 {
		t.Fatalf("before any step: %v", st["ingress"])
	}
	// 30 requests to the first, accepted or not; 15 to the second.
	for i := range 30 {
		if i%2 == 0 {
			r.want(r.job(scan(fmt.Sprintf("r%d", i), nil)), 202, "")
		} else {
			r.want(r.post(WebhookPath, scan("x", nil), "wrong-secret-wrong-secret-wrong-secret"), 401, "bad signature")
		}
	}
	for range 15 {
		other.requests.Add(1)
	}
	other.Rate(ctx)
	r.front.Rate(ctx)
	ing := r.status()["ingress"]
	if ing["replicas"] != 2 || ing["requestsPerSecond"] != 3 { // (30 + 15) / 15 seconds
		t.Fatalf("ingress = %v", ing)
	}
	// The rate is over three steps: after three more steps with no requests it is 0.
	for range 3 {
		r.front.Rate(ctx)
	}
	if v, _ := r.admin.Get(ctx, "chiton:ing:in-1").Float64(); v != 0 {
		t.Fatalf("in-1 after 15 quiet seconds: %v", v)
	}
	// A replica that stops drops out when its key expires.
	if ttl, _ := r.admin.TTL(ctx, "chiton:ing:in-2").Result(); ttl <= 0 || ttl > 30*time.Second {
		t.Fatalf("lifetime %v", ttl)
	}
	r.admin.Del(ctx, "chiton:ing:in-2")
	r.front.Rate(ctx)
	if ing := r.status()["ingress"]; ing["replicas"] != 1 {
		t.Fatalf("after in-2 stopped: %v", ing)
	}
}
