package worker

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/clamd/clamdtest"
	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/pipeline"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/schemas"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// FR-12: the direct scan API, over a worker with the real pipeline, a fake engine and a real Valkey.

const (
	tokenA = "chk_keyaaaaa_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	tokenB = "chk_keybbbbb_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// mirrored is an API key as the admin console mirrors it into Valkey.
type mirrored struct {
	key, id, name, groups string
	concurrency           int
}

type apiRig struct {
	*rig
	srv *httptest.Server
}

func hexSum(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

func newAPIRig(t *testing.T, keys []mirrored, mods ...func(*config.Worker)) *apiRig {
	t.Helper()
	return newAPIRigQ(t, keys, nil, mods...)
}

// newAPIRigQ is newAPIRig with the worker's queue wrapped before it starts.
func newAPIRigQ(t *testing.T, keys []mirrored, wrap func(Queue) Queue, mods ...func(*config.Worker)) *apiRig {
	t.Helper()
	r := unpackRig(t, nil, append([]func(*config.Worker){func(c *config.Worker) {
		c.APISlots, c.APIResultTTL, c.APISyncMax = 2, time.Hour, 64<<10
		c.Slots = 4
	}}, mods...)...)
	for _, k := range keys {
		args := []any{"id", k.id, "name", k.name, "groups", k.groups}
		if k.concurrency > 0 {
			args = append(args, "concurrency", k.concurrency)
		}
		if err := r.admin.HSet(t.Context(), queue.APIKeyPrefix+hexSum(k.key), args...).Err(); err != nil {
			t.Fatal(err)
		}
	}
	if wrap != nil {
		r.w.Queue = wrap(r.w.Queue)
	}
	mux := http.NewServeMux()
	r.w.RegisterAPI(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	r.start()
	return &apiRig{rig: r, srv: srv}
}

func twoTokens() []mirrored {
	return []mirrored{
		{key: tokenA, id: "keyaaaaa", name: "ci-main", groups: `["team-a","security"]`, concurrency: 2},
		{key: tokenB, id: "keybbbbb", name: "other", groups: `[]`},
	}
}

func (a *apiRig) do(method, path, token string, body []byte) (*http.Response, []byte) {
	a.t.Helper()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, _ := http.NewRequest(method, a.srv.URL+path, rd)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		a.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	// NFR-9: a result matches the design's schema.
	if resp.StatusCode == 200 && strings.HasPrefix(path, "/v1/") && strings.Contains(resp.Header.Get("Content-Type"), "json") {
		set, err := schemas.Load()
		if err != nil {
			a.t.Fatal(err)
		}
		if err := set.Validate(schemas.ScanResult, b); err != nil {
			a.t.Fatalf("the result does not match the schema: %v\n%s", err, b)
		}
	}
	return resp, b
}

func decode(t *testing.T, b []byte) apiResultBody {
	t.Helper()
	var r apiResultBody
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatalf("%v: %s", err, b)
	}
	return r
}

func TestAPIAuthentication(t *testing.T) {
	a := newAPIRig(t, twoTokens())
	unknown := "chk_keyzzzzz_" + strings.Repeat("z", 43)
	for name, tok := range map[string]string{"none": "", "malformed": "chk_zzzz", "unknown": unknown, "the hash": hexSum(tokenA)} {
		resp, b := a.do("POST", "/v1/scan", tok, []byte("hello"))
		if resp.StatusCode != 401 || strings.TrimSpace(string(b)) != "unauthorised" {
			t.Errorf("%s: %d %s", name, resp.StatusCode, b)
		}
	}
	if resp, _ := a.do("GET", "/v1/results/"+strings.Repeat("a", 32), "", nil); resp.StatusCode != 401 {
		t.Errorf("results with no token: %d", resp.StatusCode)
	}
	if v := testutil.ToFloat64(a.w.Metrics.APIRequests.WithLabelValues("none", "unauthorised")); v != 5 {
		t.Errorf("unauthorised = %v", v)
	}
	// A revoked key is deleted from the mirror, and refused from the next request.
	if resp, _ := a.do("POST", "/v1/scan", tokenB, []byte("hello")); resp.StatusCode != 200 {
		t.Fatalf("before revocation: %d", resp.StatusCode)
	}
	a.admin.Del(t.Context(), queue.APIKeyPrefix+hexSum(tokenB))
	if resp, _ := a.do("POST", "/v1/scan", tokenB, []byte("hello")); resp.StatusCode != 401 {
		t.Fatalf("after revocation: %d", resp.StatusCode)
	}
}

// FR-31: a direct scan's groups must be among its service account's; with none named it takes them all, up to 8.
func TestAPIGroups(t *testing.T) {
	nine := `["a","b","c","d","e","f","g","h","i"]`
	a := newAPIRig(t, append(twoTokens(), mirrored{key: "chk_keyccccc_" + strings.Repeat("c", 43), id: "keyccccc", name: "many", groups: nine}))
	for q, want := range map[string]int{
		"?group=team-a":                200,
		"?group=team-a&group=security": 200,
		"":                             200,
		"?group=other":                 403,
		"?group=team-a&group=team-a":   400,
		"?group=a%20b":                 400,
		"?group=a&group=b&group=c&group=d&group=e&group=f&group=g&group=h&group=i": 400,
	} {
		if resp, b := a.do("POST", "/v1/scan"+q, tokenA, []byte("hello")); resp.StatusCode != want {
			t.Errorf("%q: %d %s, want %d", q, resp.StatusCode, b, want)
		}
	}
	many := "chk_keyccccc_" + strings.Repeat("c", 43)
	if resp, _ := a.do("POST", "/v1/scan", many, []byte("hello")); resp.StatusCode != 400 {
		t.Errorf("nine groups and none named: %d", resp.StatusCode)
	}
	if resp, _ := a.do("POST", "/v1/scan?group=c", many, []byte("hello")); resp.StatusCode != 200 {
		t.Errorf("nine groups and one named: %d", resp.StatusCode)
	}
}

// With the mirror unreadable, a request is busy, not refused as unauthorised.
func TestAPIMirrorUnavailable(t *testing.T) {
	a := newAPIRigQ(t, twoTokens(), func(q Queue) Queue { return noKeys{q} })
	if resp, _ := a.do("POST", "/v1/scan", tokenA, []byte("hello")); resp.StatusCode != 503 || resp.Header.Get("Retry-After") != "5" {
		t.Fatalf("%d %v", resp.StatusCode, resp.Header)
	}
}

// noKeys is a queue whose API-key mirror cannot be read.
type noKeys struct{ Queue }

func (noKeys) GetAPIKey(context.Context, string) (queue.APIKey, bool, error) {
	return queue.APIKey{}, false, errors.New("valkey down")
}

func TestAPISyncScan(t *testing.T) {
	a := newAPIRig(t, twoTokens())
	resp, b := a.do("POST", "/v1/scan?name=hello.txt", tokenA, []byte("hello"))
	if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("%d %s", resp.StatusCode, b)
	}
	r := decode(t, b)
	sum := sha256.Sum256([]byte("hello"))
	if r.Outcome != "clean" || len(r.Findings) != 0 || r.SHA256 != hex.EncodeToString(sum[:]) || r.Size != 5 || r.Mode != "whole" || r.Chunks != 0 || r.ScannerVersion == "" {
		t.Fatalf("result: %+v", r)
	}
	// An infected file is reported with the name the caller gave.
	resp, b = a.do("POST", "/v1/scan?name=evil.bin", tokenA, []byte("pad "+clamdtest.Marker))
	r = decode(t, b)
	if resp.StatusCode != 200 || r.Outcome != "infected" || len(r.Findings) != 1 || !strings.Contains(string(r.Findings[0]), `"package":"evil.bin"`) {
		t.Fatalf("infected: %d %+v %s", resp.StatusCode, r, b)
	}
	// A password-protected archive is rejected, naming nothing but what it is.
	resp, b = a.do("POST", "/v1/scan?name=locked.zip", tokenA, encryptedZip())
	if r = decode(t, b); resp.StatusCode != 200 || r.Outcome != "rejected" || !strings.Contains(string(r.Findings[0]), "ChitonScan.EncryptedArchive") {
		t.Fatalf("rejected: %d %s", resp.StatusCode, b)
	}
	// The log has the service account's name, the key's id and the digest, never the key or the body.
	logs := a.logs.String()
	if !strings.Contains(logs, `"event":"api.scan"`) || !strings.Contains(logs, `"client":"ci-main"`) || !strings.Contains(logs, `"key":"keyaaaaa"`) || strings.Contains(logs, tokenA) || strings.Contains(logs, "hello") {
		t.Fatalf("logs:\n%s", logs)
	}
	if v := testutil.ToFloat64(a.w.Metrics.APIRequests.WithLabelValues("ci-main", "ok")); v != 3 {
		t.Errorf("ok = %v", v)
	}
	// Nothing is left behind.
	if m, _ := filepath.Glob(filepath.Join(a.cfg.WorkDir, "*")); len(m) != 0 {
		t.Fatalf("files left: %v", m)
	}
}

// A large archive is scanned in inline mode, with nothing queued.
func TestAPILargeArchiveIsInline(t *testing.T) {
	a := newAPIRig(t, twoTokens(), func(c *config.Worker) { c.APISyncMax = 1 << 20 })
	data := tarOf(t, []string{"a/fill", "lib/payload.bin"}, [][]byte{filler(20<<10, 1), []byte("pad " + clamdtest.Marker)})
	resp, b := a.do("POST", "/v1/scan?name=big.tar", tokenA, data)
	r := decode(t, b)
	if resp.StatusCode != 200 || r.Outcome != "infected" || r.Mode != "archive" || !strings.Contains(string(r.Findings[0]), `"package":"big.tar!lib/payload.bin"`) {
		t.Fatalf("%d %s", resp.StatusCode, b)
	}
	if n, _ := a.admin.XLen(t.Context(), "chiton:b:default").Result(); n != 0 {
		t.Fatalf("%d bundle jobs were queued by a direct scan", n)
	}
}

func TestAPIRefusals(t *testing.T) {
	a := newAPIRig(t, twoTokens())
	for name, q := range map[string]string{"unknown parameter": "?foo=1", "bad archives": "?archives=maybe", "bad onlimit": "?onlimit=x", "bad async": "?async=2", "long name": "?name=" + strings.Repeat("n", 256)} {
		if resp, _ := a.do("POST", "/v1/scan"+q, tokenA, []byte("x")); resp.StatusCode != 400 {
			t.Errorf("%s: %d", name, resp.StatusCode)
		}
	}
	// No Content-Length: the body is chunked.
	req, _ := http.NewRequest("POST", a.srv.URL+"/v1/scan", io.NopCloser(strings.NewReader("hello")))
	req.Header.Set("Authorization", "Bearer "+tokenA)
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != 411 {
		t.Errorf("chunked: %v %v", resp, err)
	}
	// A synchronous scan over the limit is told to use async, and any scan over the total size limit is refused, before a byte is read.
	if resp, b := a.do("POST", "/v1/scan", tokenA, make([]byte, 65<<10)); resp.StatusCode != 413 || !strings.Contains(string(b), "use async=1") {
		t.Errorf("sync over the limit: %d %s", resp.StatusCode, b)
	}
	conn, err := net.Dial("tcp", strings.TrimPrefix(a.srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "POST /v1/scan?async=1 HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer %s\r\nContent-Length: %d\r\n\r\n", tokenA, a.cfg.MaxTotalBytes+1)
	st, _ := bufio.NewReader(conn).ReadString('\n')
	if !strings.Contains(st, "413") {
		t.Errorf("over the total size: %q", st)
	}
	if resp, _ := a.do("GET", "/v1/results/"+strings.Repeat("a", 32), tokenA, nil); resp.StatusCode != 404 {
		t.Errorf("an unknown result: %d", resp.StatusCode)
	}
	if resp, _ := a.do("GET", "/v1/results/not-an-id", tokenA, nil); resp.StatusCode != 404 {
		t.Errorf("a malformed id: %d", resp.StatusCode)
	}
}

func TestAPIAsync(t *testing.T) {
	a := newAPIRig(t, twoTokens())
	pl := a.w.Runner.(*pipeline.Pipeline)
	slow := slowEngine{Engine: pl.Engine, delay: 400 * time.Millisecond}
	pl.Engine = slow
	resp, _ := a.do("POST", "/v1/scan?async=1&name=big.bin", tokenA, []byte("pad "+clamdtest.Marker))
	loc := resp.Header.Get("Location")
	if resp.StatusCode != 202 || !strings.HasPrefix(loc, "/v1/results/") {
		t.Fatalf("%d %v", resp.StatusCode, resp.Header)
	}
	resp, b := a.do("GET", loc, tokenA, nil)
	if resp.StatusCode != 202 || strings.TrimSpace(string(b)) != `{"state":"running"}` {
		t.Fatalf("running: %d %s", resp.StatusCode, b)
	}
	// Another service account cannot read it.
	if resp, _ := a.do("GET", loc, tokenB, nil); resp.StatusCode != 404 {
		t.Fatalf("another service account's result: %d", resp.StatusCode)
	}
	eventually(t, "the result", 10*time.Second, func() bool {
		resp, b = a.do("GET", loc, tokenA, nil)
		return resp.StatusCode == 200
	})
	if r := decode(t, b); r.Outcome != "infected" || !strings.Contains(string(r.Findings[0]), `"package":"big.bin"`) {
		t.Fatalf("%s", b)
	}
	if ttl, _ := a.admin.PTTL(t.Context(), "chiton:r:"+strings.TrimPrefix(loc, "/v1/results/")).Result(); ttl < 59*time.Minute {
		t.Fatalf("the result's lifetime is %s", ttl)
	}
}

// A service account has a number of scans it may run at once, and a worker a number of slots for direct scans.
func TestAPILimits(t *testing.T) {
	a := newAPIRig(t, []mirrored{{key: tokenA, id: "keyaaaaa", name: "one", concurrency: 1}, {key: tokenB, id: "keybbbbb", name: "two", concurrency: 5}})
	pl := a.w.Runner.(*pipeline.Pipeline)
	pl.Engine = slowEngine{Engine: pl.Engine, delay: time.Second}
	var wg sync.WaitGroup
	codes := make(chan int, 8)
	wg.Add(1)
	go func() {
		defer wg.Done()
		resp, _ := a.do("POST", "/v1/scan", tokenA, []byte("one"))
		codes <- resp.StatusCode
	}()
	time.Sleep(300 * time.Millisecond)
	resp, _ := a.do("POST", "/v1/scan", tokenA, []byte("two"))
	if resp.StatusCode != 429 || resp.Header.Get("Retry-After") != "5" {
		t.Fatalf("over the token's concurrency: %d %v", resp.StatusCode, resp.Header)
	}
	// The other token has room for more, but the worker has two slots for direct scans: one is taken, one is free, then none.
	wg.Add(1)
	go func() {
		defer wg.Done()
		resp, _ := a.do("POST", "/v1/scan", tokenB, []byte("three"))
		codes <- resp.StatusCode
	}()
	time.Sleep(300 * time.Millisecond)
	resp, _ = a.do("POST", "/v1/scan", tokenB, []byte("four"))
	if resp.StatusCode != 503 || resp.Header.Get("Retry-After") != "5" {
		t.Fatalf("no free slot: %d %v", resp.StatusCode, resp.Header)
	}
	time.Sleep(1500 * time.Millisecond)
	wg.Wait()
	if a, b := <-codes, <-codes; a != 200 || b != 200 {
		t.Fatalf("the scans that were let in ended %d and %d", a, b)
	}
	if v := testutil.ToFloat64(a.w.Metrics.APIRequests.WithLabelValues("one", "over_concurrency")); v != 1 {
		t.Errorf("over_concurrency = %v", v)
	}
	if v := testutil.ToFloat64(a.w.Metrics.APIRequests.WithLabelValues("two", "busy")); v != 1 {
		t.Errorf("busy = %v", v)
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
