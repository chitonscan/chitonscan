package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/clamd/clamdtest"
	"github.com/chitonscan/chitonscan/internal/server"
)

const secret = "s3cret"

type harness struct {
	srv         *server.Server
	ts          *httptest.Server
	artifacts   *httptest.Server
	gotMu       sync.Mutex
	got         chan cb
	content     string
	callbackURL string
}

type cb struct {
	auth string
	body map[string]any
}

func newHarness(t *testing.T, mut func(*server.Config)) *harness {
	t.Helper()
	h := &harness{got: make(chan cb, 4)}
	h.artifacts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, h.content)
	}))
	t.Cleanup(h.artifacts.Close)
	cbSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]any
		json.NewDecoder(r.Body).Decode(&m)
		h.got <- cb{r.Header.Get("Authorization"), m}
	}))
	t.Cleanup(cbSrv.Close)

	cfg := server.Config{
		ClamdAddr: clamdtest.Start(t), Secret: secret, WorkDir: t.TempDir(),
		ScanMode: server.ModePath, OnLimit: server.OnLimitWarn, MaxConcurrent: 2,
		MaxFileBytes: 1 << 20, ChunkSize: 1 << 19, ChunkOverlap: 1 << 10, MaxTotalBytes: 1 << 24,
		JobTimeout: 10 * time.Second,
	}
	if mut != nil {
		mut(&cfg)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv, err := server.New(ctx, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	h.srv = srv
	h.ts = httptest.NewServer(srv.Handler())
	t.Cleanup(h.ts.Close)
	h.callbackURL = cbSrv.URL
	return h
}

func (h *harness) post(t *testing.T, body string, sig string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest("POST", h.ts.URL+"/v1/webhook", strings.NewReader(body))
	if sig == "" {
		sig = server.Sign(secret, []byte(body))
	}
	req.Header.Set(server.SignatureHeader, sig)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func (h *harness) job() string {
	b, _ := json.Marshal(map[string]any{
		"type": "scan", "jobId": "j1",
		"component":   map[string]string{"name": "lodash", "version": "4.17.20"},
		"artifactUrl": h.artifacts.URL, "callbackUrl": h.callbackURL, "token": "esj_tok",
	})
	return string(b)
}

func (h *harness) result(t *testing.T) cb {
	t.Helper()
	select {
	case c := <-h.got:
		return c
	case <-time.After(5 * time.Second):
		t.Fatal("no callback")
		return cb{}
	}
}

func TestCleanAndInfected(t *testing.T) {
	for _, mode := range []string{server.ModePath, server.ModeStream} {
		t.Run(mode, func(t *testing.T) {
			h := newHarness(t, func(c *server.Config) { c.ScanMode = mode })

			h.content = "hello world"
			if r := h.post(t, h.job(), ""); r.StatusCode != 202 {
				t.Fatalf("status %d", r.StatusCode)
			}
			c := h.result(t)
			if c.auth != "Bearer esj_tok" {
				t.Errorf("auth %q", c.auth)
			}
			if f := c.body["findings"].([]any); len(f) != 0 || c.body["format"] != "entrepot" {
				t.Errorf("clean body %v", c.body)
			}

			h.content = "payload " + clamdtest.Marker
			h.post(t, h.job(), "")
			c = h.result(t)
			f := c.body["findings"].([]any)
			if len(f) != 1 {
				t.Fatalf("infected body %v", c.body)
			}
			fm := f[0].(map[string]any)
			if fm["vulnId"] != clamdtest.Signature || fm["severity"] != "critical" || fm["package"] != "lodash" {
				t.Errorf("finding %v", fm)
			}
		})
	}
}

func TestBadSignatureRejected(t *testing.T) {
	h := newHarness(t, nil)
	if r := h.post(t, h.job(), "sha256=deadbeef"); r.StatusCode != 401 {
		t.Fatalf("status %d", r.StatusCode)
	}
	select {
	case <-h.got:
		t.Fatal("unsigned job was processed")
	case <-time.After(200 * time.Millisecond):
	}
}

func TestPing(t *testing.T) {
	h := newHarness(t, nil)
	r := h.post(t, `{"type":"ping"}`, "")
	b, _ := io.ReadAll(r.Body)
	if r.StatusCode != 200 || !bytes.Contains(b, []byte("ok")) {
		t.Fatalf("%d %s", r.StatusCode, b)
	}
}

func TestOversizeIsUnsupported(t *testing.T) {
	h := newHarness(t, func(c *server.Config) { c.MaxTotalBytes = 8 })
	h.content = strings.Repeat("x", 100)
	h.post(t, h.job(), "")
	if c := h.result(t); c.body["unsupported"] != true {
		t.Fatalf("body %v", c.body)
	}
}

func TestDownloadFailureReportsError(t *testing.T) {
	h := newHarness(t, nil)
	h.artifacts.Close()
	h.post(t, h.job(), "")
	if c := h.result(t); c.body["error"] == nil {
		t.Fatalf("body %v", c.body)
	}
}

func TestBusyReturns503(t *testing.T) {
	release := make(chan struct{})
	h := newHarness(t, func(c *server.Config) { c.MaxConcurrent = 1 })
	h.artifacts.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
		io.WriteString(w, "x")
	})
	if r := h.post(t, h.job(), ""); r.StatusCode != 202 {
		t.Fatalf("first: %d", r.StatusCode)
	}
	if r := h.post(t, h.job(), ""); r.StatusCode != 503 || r.Header.Get("Retry-After") == "" {
		t.Fatalf("second: %d", r.StatusCode)
	}
	close(release)
	h.result(t)
}

func TestIncompleteJobRejected(t *testing.T) {
	h := newHarness(t, nil)
	if r := h.post(t, `{"type":"scan","jobId":"x"}`, ""); r.StatusCode != 400 {
		t.Fatalf("status %d", r.StatusCode)
	}
}

func TestReadyAndMetrics(t *testing.T) {
	h := newHarness(t, nil)
	if r, _ := http.Get(h.ts.URL + "/readyz"); r.StatusCode != 200 {
		t.Fatalf("readyz %d", r.StatusCode)
	}
	h.content = "ok"
	h.post(t, h.job(), "")
	h.result(t)
	// The counters are updated after the callback is delivered, so the metrics
	// can lag the result a little: poll rather than read once.
	wants := []string{
		`chitond_scans_total{format="unknown",mode="whole",repository="unknown",result="clean"} 1`,
		`chitond_bytes_scanned_total 2`,
		`chitond_callbacks_total{outcome="ok"} 1`,
		`chitond_scan_duration_seconds_count 1`,
		`chitond_max_concurrent_scans 2`,
		`chitond_work_dir_free_bytes`,
		`go_goroutines`,
	}
	var missing []string
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		r, _ := http.Get(h.ts.URL + "/metrics")
		b, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		missing = missing[:0]
		for _, want := range wants {
			if !strings.Contains(string(b), want) {
				missing = append(missing, want)
			}
		}
		if len(missing) == 0 {
			return
		}
		if time.Now().After(deadline) {
			for _, m := range missing {
				t.Errorf("metrics missing %q", m)
			}
			return
		}
	}
}

// chunky runs a job over a file larger than MaxFileBytes (64) so it is
// scanned in 32-byte strides with the given overlap.
func chunky(t *testing.T, overlap int64, content string) cb {
	t.Helper()
	h := newHarness(t, func(c *server.Config) {
		c.MaxFileBytes, c.ChunkSize, c.ChunkOverlap = 64, 32, overlap
	})
	h.content = content
	h.post(t, h.job(), "")
	return h.result(t)
}

// pad puts the marker so it straddles the first chunk boundary (offset 32).
func straddling() string {
	return strings.Repeat("a", 10) + clamdtest.Marker + strings.Repeat("b", 161) // 200 bytes; the marker is 29 bytes, offsets 10 to 38
}

func TestChunkedFindsSignatureAcrossBoundary(t *testing.T) {
	// The marker (29 bytes, offsets 10 to 38) crosses offset 32. An overlap of 16 keeps it whole in the first chunk.
	c := chunky(t, 16, straddling())
	f := c.body["findings"].([]any)
	if len(f) != 1 || f[0].(map[string]any)["vulnId"] != clamdtest.Signature {
		t.Fatalf("expected infection across the boundary, got %v", c.body)
	}
}

func TestChunkedOverlapTooSmallMissesIt(t *testing.T) {
	// With a 2-byte overlap the marker is split between chunks and not seen.
	// This is why the overlap must be at least the longest signature span.
	c := chunky(t, 2, straddling())
	f := c.body["findings"].([]any)
	for _, x := range f {
		if x.(map[string]any)["vulnId"] == clamdtest.Signature {
			t.Fatalf("did not expect a detection with a tiny overlap: %v", c.body)
		}
	}
}

func TestChunkedCleanIsPlain(t *testing.T) {
	c := chunky(t, 16, strings.Repeat("x", 200))
	if f := c.body["findings"].([]any); len(f) != 0 {
		t.Fatalf("a clean chunked scan carries no finding, got %v", c.body)
	}
}

func TestConfigValidation(t *testing.T) {
	ok := server.Config{Secret: "s", ScanMode: server.ModePath, OnLimit: server.OnLimitWarn, MaxConcurrent: 1,
		MaxFileBytes: 64, ChunkSize: 32, ChunkOverlap: 16, MaxTotalBytes: 1 << 20}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*server.Config){
		"above libclamav ceiling": func(c *server.Config) { c.MaxFileBytes = 1 << 31 },
		"chunk+overlap too big":   func(c *server.Config) { c.ChunkSize, c.ChunkOverlap = 60, 16 },
		"overlap >= chunk":        func(c *server.Config) { c.ChunkOverlap = 32 },
		"zero chunk":              func(c *server.Config) { c.ChunkSize = 0 },
	} {
		c := ok
		mut(&c)
		if c.Validate() == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestParseSizeAndClamdLimits(t *testing.T) {
	for in, want := range map[string]int64{"64": 64, "2K": 2048, "3M": 3 << 20, "2047MiB": 2047 << 20, "1G": 1 << 30} {
		if got, err := server.ParseSize(in); err != nil || got != want {
			t.Errorf("ParseSize(%q) = %d, %v", in, got, err)
		}
	}
	if _, err := server.ParseSize("lots"); err == nil {
		t.Error("expected error")
	}
	p := t.TempDir() + "/clamd.conf"
	os.WriteFile(p, []byte("# c\nMaxFileSize 100M\nStreamMaxLength 50M\nOther yes\n"), 0o644)
	mf, sm, err := server.ClamdLimits(p)
	if err != nil || mf != 100<<20 || sm != 50<<20 {
		t.Fatalf("limits %d %d %v", mf, sm, err)
	}
	c := server.Config{ClamdConf: p, MaxFileBytes: 200 << 20, ChunkSize: 1, ChunkOverlap: 0}
	if c.CheckAgainstClamd() == nil {
		t.Error("expected mismatch error for MaxFileBytes above clamd MaxFileSize")
	}
	c = server.Config{ClamdConf: p, MaxFileBytes: 90 << 20, ChunkSize: 60 << 20, ChunkOverlap: 0}
	if c.CheckAgainstClamd() == nil {
		t.Error("expected mismatch error for chunk above clamd StreamMaxLength")
	}
}

func TestStatusAndClamdPolling(t *testing.T) {
	h := newHarness(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.srv.PollClamd(ctx, time.Hour)
	var st map[string]any
	for i := 0; i < 50; i++ {
		r, _ := http.Get(h.ts.URL + "/status")
		json.NewDecoder(r.Body).Decode(&st)
		// up is set as soon as clamd answers; the database info follows in the same poll.
		if c := st["clamd"].(map[string]any); c["up"] == true && c["signatureVersion"].(float64) != 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	c := st["clamd"].(map[string]any)
	if c["up"] != true || c["signatureVersion"].(float64) != 28192 || st["maxConcurrent"].(float64) != 2 {
		t.Fatalf("status %v", st)
	}
	r, _ := http.Get(h.ts.URL + "/metrics")
	b, _ := io.ReadAll(r.Body)
	for _, want := range []string{"chitond_clamd_up 1", "chitond_clamd_signature_version 28192", "chitond_clamd_database_build_timestamp_seconds"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("metrics missing %q", want)
		}
	}
}

func TestRejectionsAreCounted(t *testing.T) {
	h := newHarness(t, nil)
	h.post(t, h.job(), "sha256=bad")
	h.post(t, `{"type":"scan","jobId":"x"}`, "")
	r, _ := http.Get(h.ts.URL + "/metrics")
	b, _ := io.ReadAll(r.Body)
	for _, want := range []string{`chitond_jobs_rejected_total{reason="bad_signature"} 1`, `chitond_jobs_rejected_total{reason="bad_request"} 1`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("metrics missing %q\n%s", want, b)
		}
	}
}

func TestErrorStageIsCounted(t *testing.T) {
	h := newHarness(t, nil)
	h.artifacts.Close()
	h.post(t, h.job(), "")
	h.result(t)
	time.Sleep(100 * time.Millisecond)
	r, _ := http.Get(h.ts.URL + "/metrics")
	b, _ := io.ReadAll(r.Body)
	if !strings.Contains(string(b), `chitond_errors_total{stage="download"} 1`) {
		t.Errorf("expected a download error\n%s", b)
	}
}

func TestParseClamdVersion(t *testing.T) {
	e, sig, built, err := server.ParseClamdVersion("ClamAV 1.5.5/28192/Mon Nov 23 06:24:27 2026")
	if err != nil || e != "ClamAV 1.5.5" || sig != 28192 || built.Year() != 2026 || built.Day() != 23 {
		t.Fatalf("%q %d %v %v", e, sig, built, err)
	}
	if _, _, _, err := server.ParseClamdVersion("nonsense"); err == nil {
		t.Error("expected error")
	}
}

func TestLimitExceededIsNotMalware(t *testing.T) {
	for policy, want := range map[string]string{server.OnLimitWarn: "medium", server.OnLimitFail: "critical", server.OnLimitIgnore: ""} {
		t.Run(policy, func(t *testing.T) {
			h := newHarness(t, func(c *server.Config) { c.OnLimit = policy })
			h.content = "x " + clamdtest.LimitMarker
			h.post(t, h.job(), "")
			c := h.result(t)
			f := c.body["findings"].([]any)
			if want == "" {
				if len(f) != 0 {
					t.Fatalf("expected no findings, got %v", f)
				}
			} else {
				fm := f[0].(map[string]any)
				if fm["vulnId"] != "ChitonScan.ScanLimitExceeded" || fm["severity"] != want {
					t.Fatalf("finding %v", fm)
				}
			}
			time.Sleep(100 * time.Millisecond)
			r, _ := http.Get(h.ts.URL + "/metrics")
			b, _ := io.ReadAll(r.Body)
			if !strings.Contains(string(b), `result="limit_exceeded"`) || strings.Contains(string(b), `result="infected"} 1`) {
				t.Errorf("limit hit must be counted as limit_exceeded, not infected:\n%s", b)
			}
		})
	}
}

func TestFixedLabelCountersStartAtZero(t *testing.T) {
	h := newHarness(t, nil)
	r, _ := http.Get(h.ts.URL + "/metrics")
	b, _ := io.ReadAll(r.Body)
	for _, want := range []string{`chitond_jobs_rejected_total{reason="busy"} 0`, `chitond_errors_total{stage="scan"} 0`, `chitond_callbacks_total{outcome="failed"} 0`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("metrics missing %q", want)
		}
	}
}
