package app

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/cache"
	"github.com/chitonscan/chitonscan/internal/clamd/clamdtest"
	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/console"
	"github.com/chitonscan/chitonscan/internal/engine"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/redis/go-redis/v9"
)

// These tests need a real Valkey (7.2 or later): set CHITOND_TEST_VALKEY to its
// host:port. They use database 3 and the account chitonscan-itest, which they
// create with the rules the queue documents, so the whole process runs under
// the restricted account.

const (
	secret   = "an-integration-test-secret-of-32-chars!"
	password = "itest-password"
)

type safeBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *safeBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

type callback struct{ path, auth, body string }

type env struct {
	t       *testing.T
	valkey  string
	dir     string
	vars    map[string]string
	admin   *redis.Client
	cacheDB *redis.Client
	srv     *httptest.Server
	// scanner and sig are what the engine reports for a clean scan and for the test marker.
	scanner, sig string
	mu           sync.Mutex
	got          []callback
	identity     console.Identity // the console's identity provider, when a test runs one
}

func newEnv(t *testing.T) *env {
	t.Helper()
	addr := os.Getenv("CHITOND_TEST_VALKEY")
	if addr == "" {
		t.Skip("CHITOND_TEST_VALKEY is not set")
	}
	e := &env{t: t, valkey: addr, dir: t.TempDir()}
	ctx := context.Background()
	e.admin = redis.NewClient(&redis.Options{Addr: addr, DB: 3, Protocol: 2, DisableIdentity: true})
	t.Cleanup(func() { _ = e.admin.Close() })
	if err := e.admin.FlushDB(ctx).Err(); err != nil {
		t.Fatalf("cannot reach the test Valkey: %v", err)
	}
	_ = e.admin.ConfigSet(ctx, "maxmemory", "0").Err()
	_ = e.admin.ConfigSet(ctx, "maxmemory-policy", "noeviction").Err()
	// The documented rules, plus SELECT for the test's own database: production uses database 0 and never selects.
	args := append([]any{"ACL", "SETUSER", "chitonscan-itest", "reset", "on", ">" + password}, toAny(strings.Fields(queue.ACLRules))...)
	args = append(args, "+select") // after the rules: they begin with -@all
	if err := e.admin.Do(ctx, args...).Err(); err != nil {
		t.Fatal(err)
	}

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	e.vars = map[string]string{
		"CHITOND_LISTEN":               "127.0.0.1:0",
		"CHITOND_VALKEY_ADDR":          addr,
		"CHITOND_VALKEY_USER":          "chitonscan-itest",
		"CHITOND_VALKEY_PASSWORD_FILE": e.file("pw", password),
		"CHITOND_SEAL_KEYS_FILE":       e.file("keys", "1:"+base64.StdEncoding.EncodeToString(key)),
		"CHITOND_CONSUMERS_FILE":       e.file("consumers", `[{"name":"entrepot","secret":"`+secret+`"}]`),
		"CHITOND_CLAMD_ADDR":           clamdtest.Start(t),
		"CHITOND_WORK_DIR":             filepath.Join(e.dir, "work"),
		"CHITOND_DENY_NETS":            "169.254.0.0/16", // the test servers are on loopback
		"CHITOND_MAX_FILE_BYTES":       "200M",
		"CHITOND_CHUNK_SIZE":           "100M",
		"CHITOND_CHUNK_OVERLAP":        "16M",
		"CHITOND_STREAM_CHUNK":         "64M",
		"CHITOND_STREAM_WHOLE_MAX":     "150M",
		"CHITOND_MAX_TOTAL_BYTES":      "256M",
		"CHITOND_BUNDLE_BYTES":         "64M",
		"CHITOND_UNPACK":               "false", // inline mode: no bundle port, which several workers in one test would share
		"CHITOND_SHUTDOWN_GRACE":       "1s",
		"CHITOND_STOP_DELAY":           "0s",
		"CHITOND_BLOCK":                "200ms",
	}
	e.scanner, e.sig = "ClamAV 1.5.5 / 28192", clamdtest.Signature
	if eaddr, edir := os.Getenv("CHITOND_TEST_CLAMD"), os.Getenv("CHITOND_TEST_CLAMD_DIR"); eaddr != "" {
		// A real engine: it sees the work directory under its own mount, and a signature
		// from an unsigned database carries the suffix ".UNOFFICIAL".
		e.vars["CHITOND_CLAMD_ADDR"] = eaddr
		if edir != "" {
			d, err := os.MkdirTemp(edir, "work")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(d) })
			e.vars["CHITOND_WORK_DIR"] = d
		}
		eng, err := engine.NewClamd(eaddr)
		if err != nil {
			t.Fatal(err)
		}
		v, err := eng.Version(context.Background())
		if err != nil {
			t.Fatalf("the real engine: %v", err)
		}
		e.scanner, e.sig = v.Scanner(), clamdtest.Signature+".UNOFFICIAL"
	}
	_ = os.MkdirAll(e.vars["CHITOND_WORK_DIR"], 0o755)

	mux := http.NewServeMux()
	mux.HandleFunc("/clean", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("hello")) })
	mux.HandleFunc("/gone", func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	mux.HandleFunc("/bad", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(clamdtest.Marker)) })
	mux.HandleFunc("/enc", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(encryptedZip()) })
	mux.HandleFunc("/cb/", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		e.mu.Lock()
		e.got = append(e.got, callback{r.URL.Path, r.Header.Get("Authorization"), string(b)})
		e.mu.Unlock()
	})
	e.srv = httptest.NewServer(mux)
	t.Cleanup(e.srv.Close)
	return e
}

func toAny(s []string) []any {
	out := make([]any, len(s))
	for i, v := range s {
		out[i] = v
	}
	return out
}

func (e *env) file(name, content string) string {
	p := filepath.Join(e.dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		e.t.Fatal(err)
	}
	return p
}

// dial connects to the test Valkey's database 3 as the account under test.
func (e *env) dial(c config.Valkey) (*redis.Client, error) {
	pw, err := os.ReadFile(c.PasswordFile)
	if err != nil {
		return nil, err
	}
	return redis.NewClient(&redis.Options{Addr: c.Addr, Username: c.User, Password: string(pw), DB: 3, Protocol: 2, DisableIdentity: true}), nil
}

// dialCache connects to the verdict cache in its own database, with the cache's own account.
func (e *env) dialCache(c config.Valkey, timeout time.Duration) (*redis.Client, error) {
	rdb, err := cache.Dial(c, timeout)
	if err != nil {
		return nil, err
	}
	rdb.Options().DB = 5
	return rdb, nil
}

// cacheVars give a worker the verdict cache in database 5, under an account with the documented
// rules, and empty it.
func (e *env) cacheVars() map[string]string {
	ctx := context.Background()
	args := append([]any{"ACL", "SETUSER", "chitonscan-cache-itest", "reset", "on", ">" + password}, toAny(strings.Fields(cache.ACLRules))...)
	args = append(args, "+select")
	if err := e.admin.Do(ctx, args...).Err(); err != nil {
		e.t.Fatal(err)
	}
	e.cacheDB = redis.NewClient(&redis.Options{Addr: e.valkey, DB: 5, Protocol: 2, DisableIdentity: true})
	e.t.Cleanup(func() { _ = e.cacheDB.Close() })
	if err := e.cacheDB.FlushDB(ctx).Err(); err != nil {
		e.t.Fatal(err)
	}
	return map[string]string{
		"CHITOND_CACHE_ADDR": e.valkey, "CHITOND_CACHE_USER": "chitonscan-cache-itest",
		"CHITOND_CACHE_PASSWORD_FILE": e.vars["CHITOND_VALKEY_PASSWORD_FILE"],
	}
}

type proc struct {
	addr   string
	cancel context.CancelFunc
	done   chan error
	logs   *safeBuf
}

func (e *env) start(role string, extra map[string]string) *proc {
	e.t.Helper()
	vars := map[string]string{"CHITOND_ROLE": role}
	for k, v := range e.vars {
		vars[k] = v
	}
	for k, v := range extra {
		vars[k] = v
	}
	p := &proc{logs: &safeBuf{}, done: make(chan error, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	p.cancel = cancel
	listening := make(chan net.Addr, 1)
	go func() {
		p.done <- Run(ctx, func(k string) string { return vars[k] }, Options{
			Stdout: p.logs, Dial: e.dial, DialCache: e.dialCache, EngineWait: 3 * time.Second, Identity: e.identity, Listening: func(a net.Addr) { listening <- a },
		})
	}()
	select {
	case a := <-listening:
		p.addr = a.String()
	case err := <-p.done:
		e.t.Fatalf("%s did not start: %v\n%s", role, err, p.logs)
	case <-time.After(10 * time.Second):
		e.t.Fatalf("%s did not start\n%s", role, p.logs)
	}
	e.t.Cleanup(func() { p.stop(e.t) })
	return p
}

func (p *proc) stop(t *testing.T) error {
	p.cancel()
	select {
	case err := <-p.done:
		p.done <- err
		return err
	case <-time.After(15 * time.Second):
		t.Fatalf("a process did not stop\n%s", p.logs)
		return nil
	}
}

func (p *proc) get(path string) (int, string) {
	resp, err := http.Get("http://" + p.addr + path)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func eventually(t *testing.T, what string, within time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(within)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (e *env) job(id, artefact string) []byte {
	b, _ := json.Marshal(map[string]any{
		"type": "scan", "jobId": id, "scanner": "chitonscan", "repository": "repo",
		"component":   map[string]any{"name": "lodash", "version": "4.17.20", "format": "npm"},
		"artifactUrl": e.srv.URL + artefact + "?token=SENTINEL-TOKEN", "callbackUrl": e.srv.URL + "/cb/" + id,
		"token": "tok-" + id, "expiresAt": time.Now().Add(10 * time.Minute).UTC().Format(time.RFC3339),
	})
	return b
}

func post(addr string, body []byte) (*http.Response, error) {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write(body)
	req, _ := http.NewRequest("POST", "http://"+addr+"/v1/webhook", bytes.NewReader(body))
	req.Header.Set("X-Entrepot-Signature", "sha256="+hex.EncodeToString(m.Sum(nil)))
	return http.DefaultClient.Do(req)
}

func (e *env) callbacks() []callback {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]callback(nil), e.got...)
}

// The whole system in one process: a signed job goes in through ingress, a
// worker scans it, and the verdict is posted to the callback, with both roles
// running as the restricted account.
func TestIngressAndWorker(t *testing.T) {
	e := newEnv(t)
	ing := e.start("ingress", nil)
	wk := e.start("worker", nil)

	eventually(t, "ingress ready", 10*time.Second, func() bool { c, _ := ing.get("/readyz"); return c == 200 })
	eventually(t, "worker ready", 10*time.Second, func() bool { c, _ := wk.get("/readyz"); return c == 200 })
	if c, b := ing.get("/healthz"); c != 200 || b != "ok" {
		t.Fatalf("healthz %d %q", c, b)
	}

	for _, j := range []struct{ id, path string }{{"good", "/clean"}, {"bad", "/bad"}, {"gone", "/gone"}} {
		resp, err := post(ing.addr, e.job(j.id, j.path))
		if err != nil || resp.StatusCode != 202 {
			t.Fatalf("post %s: %v %v", j.id, resp, err)
		}
	}
	eventually(t, "both callbacks", 15*time.Second, func() bool { return len(e.callbacks()) == 3 })
	for _, c := range e.callbacks() {
		switch c.path {
		case "/cb/good":
			if c.auth != "Bearer tok-good" || c.body != `{"format":"entrepot","findings":[],"scannerVersion":"`+e.scanner+`"}` {
				t.Errorf("good: %+v", c)
			}
		case "/cb/bad":
			if !strings.Contains(c.body, `"vulnId":"`+e.sig+`"`) || c.auth != "Bearer tok-bad" {
				t.Errorf("bad: %+v", c)
			}
		case "/cb/gone":
			// A failure the consumer can read, with no address or token in it (NFR-12).
			if c.auth != "Bearer tok-gone" || !strings.HasPrefix(c.body, `{"error":"artefact fetch: HTTP 404`) || strings.Contains(c.body, e.srv.URL) || strings.Contains(c.body, "SENTINEL") {
				t.Errorf("gone: %+v", c)
			}
		default:
			t.Errorf("unexpected %+v", c)
		}
	}
	// A repeat is answered 202 and nothing is scanned again.
	if resp, err := post(ing.addr, e.job("good", "/clean")); err != nil || resp.StatusCode != 202 {
		t.Fatalf("repeat: %v %v", resp, err)
	}
	// The metrics and the status are served by both.
	eventually(t, "the finished metric", 5*time.Second, func() bool {
		_, m := wk.get("/metrics")
		return strings.Contains(m, `chitond_jobs_finished_total{format="npm",mode="whole",outcome="clean",repository="repo"} 1`)
	})
	if _, m := ing.get("/metrics"); !strings.Contains(m, `chitond_admissions_total{result="admitted"} 3`) || !strings.Contains(m, `chitond_admissions_total{result="duplicate"} 1`) {
		t.Errorf("ingress metrics:\n%s", m)
	}
	var st map[string]any
	_, body := wk.get("/status")
	if err := json.Unmarshal([]byte(body), &st); err != nil || st["role"] != "worker" || st["stopping"] != false {
		t.Errorf("status %s %v", body, err)
	}
	// Neither process logged an address, a token or a secret.
	for _, p := range []*proc{ing, wk} {
		for _, bad := range []string{"SENTINEL-TOKEN", "tok-good", "tok-bad", "tok-gone", secret, e.srv.URL} {
			if strings.Contains(p.logs.String(), bad) {
				t.Errorf("a log contains %q:\n%s", bad, p.logs)
			}
		}
		for _, line := range strings.Split(strings.TrimSpace(p.logs.String()), "\n") {
			var m map[string]any
			if json.Unmarshal([]byte(line), &m) != nil || m["role"] == nil || m["event"] == nil {
				t.Errorf("not a log object: %q", line)
			}
		}
	}

	// Stopping: ingress reports not ready first, then both exit cleanly.
	if err := ing.stop(t); err != nil {
		t.Errorf("ingress: %v", err)
	}
	if err := wk.stop(t); err != nil {
		t.Errorf("worker: %v", err)
	}
	for _, p := range []*proc{ing, wk} {
		if !strings.Contains(p.logs.String(), `"event":"process.started"`) {
			t.Errorf("no process.started:\n%s", p.logs)
		}
	}
	if !strings.Contains(wk.logs.String(), `"event":"process.stopped"`) {
		t.Errorf("worker: no process.stopped:\n%s", wk.logs)
	}
}

// NFR-10: a broken rule stops the process and names the rule.
func TestRefusesToStart(t *testing.T) {
	e := newEnv(t)
	for name, tc := range map[string]struct {
		role string
		vars map[string]string
		want string
	}{
		"lease":        {"worker", map[string]string{"CHITOND_LEASE": "10s"}, "rule 8"},
		"overlap":      {"worker", map[string]string{"CHITOND_CHUNK_OVERLAP": "100M"}, "rule 3"},
		"no role":      {"both", nil, "CHITOND_ROLE"},
		"no consumers": {"ingress", map[string]string{"CHITOND_CONSUMERS_FILE": filepath.Join(e.dir, "missing")}, "rule 1"},
		"share":        {"ingress", map[string]string{"CHITOND_CONSUMER_SHARE": "0"}, "rule 17"},
		"eviction":     {"worker", nil, "rule 18"},
	} {
		t.Run(name, func(t *testing.T) {
			vars := map[string]string{"CHITOND_ROLE": tc.role}
			for k, v := range e.vars {
				vars[k] = v
			}
			for k, v := range tc.vars {
				vars[k] = v
			}
			if name == "eviction" {
				if err := e.admin.ConfigSet(context.Background(), "maxmemory-policy", "allkeys-lru").Err(); err != nil {
					t.Fatal(err)
				}
				defer e.admin.ConfigSet(context.Background(), "maxmemory-policy", "noeviction")
			}
			logs := &safeBuf{}
			err := Run(context.Background(), func(k string) string { return vars[k] }, Options{Stdout: logs, Dial: e.dial, EngineWait: time.Second})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to name %q", err, tc.want)
			}
			if !strings.Contains(logs.String(), `"event":"config.invalid"`) || !strings.Contains(logs.String(), tc.want) {
				t.Fatalf("the refusal was not logged:\n%s", logs)
			}
		})
	}
}

// A worker whose engine never answers exits with an error, so the pod restarts; meanwhile it is alive but not ready.
func TestWorkerWithoutEngine(t *testing.T) {
	e := newEnv(t)
	dead := filepath.Join(e.dir, "no-engine.sock")
	vars := map[string]string{"CHITOND_ROLE": "worker"}
	for k, v := range e.vars {
		vars[k] = v
	}
	vars["CHITOND_CLAMD_ADDR"] = "unix://" + dead
	listening := make(chan net.Addr, 1)
	done := make(chan error, 1)
	logs := &safeBuf{}
	go func() {
		done <- Run(context.Background(), func(k string) string { return vars[k] }, Options{
			Stdout: logs, Dial: e.dial, EngineWait: 3 * time.Second, Listening: func(a net.Addr) { listening <- a },
		})
	}()
	var addr string
	select {
	case a := <-listening:
		addr = a.String()
	case err := <-done:
		t.Fatalf("did not start: %v\n%s", err, logs)
	case <-time.After(10 * time.Second):
		t.Fatal("did not start")
	}
	resp, err := http.Get("http://" + addr + "/healthz")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("not alive while waiting for the engine: %v %v", resp, err)
	}
	if resp, err = http.Get("http://" + addr + "/readyz"); err != nil || resp.StatusCode != 503 {
		t.Fatalf("ready without an engine: %v %v", resp, err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("exited cleanly")
		}
	case <-time.After(15 * time.Second):
		t.Fatal("did not give up waiting for the engine")
	}
	if !strings.Contains(logs.String(), `"event":"engine.down"`) {
		t.Fatalf("logs:\n%s", logs)
	}
}

// The restricted account can really be dialled with the production dialler.
func TestDialAsRestrictedAccount(t *testing.T) {
	e := newEnv(t)
	c, err := queue.Dial(config.Valkey{Addr: e.valkey, User: "chitonscan-itest", PasswordFile: e.vars["CHITOND_VALKEY_PASSWORD_FILE"]})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Ping(context.Background()).Err(); err != nil {
		t.Fatalf("the production dialler cannot connect as the restricted account: %v", err)
	}
}

// encryptedZip is a zip with a password-protected entry (the entry is marked as one; the data is not).
func encryptedZip() []byte {
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	w, _ := zw.CreateRaw(&zip.FileHeader{Name: "secret.txt", Method: zip.Store, Flags: 1, CompressedSize64: 4, UncompressedSize64: 4})
	_, _ = w.Write([]byte("abcd"))
	_ = zw.Close()
	return b.Bytes()
}
