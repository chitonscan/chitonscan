package obs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

func logLines(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("not JSON: %q", l)
		}
		out = append(out, m)
	}
	return out
}

func TestLogLineShape(t *testing.T) {
	var buf bytes.Buffer
	log := NewLogger(&buf, slog.LevelInfo, "worker")
	Event(context.Background(), log, slog.LevelWarn, EventJobFinished, "job", "j1", "outcome", "infected")
	log.Debug("hidden")
	lines := logLines(t, &buf)
	if len(lines) != 1 {
		t.Fatalf("%d lines", len(lines))
	}
	for _, k := range []string{"time", "level", "msg", "event", "role"} {
		if _, ok := lines[0][k]; !ok {
			t.Errorf("missing %q: %v", k, lines[0])
		}
	}
	if lines[0]["event"] != "job.finished" || lines[0]["role"] != "worker" || lines[0]["level"] != "WARN" {
		t.Errorf("%v", lines[0])
	}
}

// NFR-12: the job log line carries no address, token or secret.
func TestLogNeverContainsCredentials(t *testing.T) {
	var buf bytes.Buffer
	log := NewLogger(&buf, slog.LevelDebug, "worker")
	Event(context.Background(), log, slog.LevelInfo, EventJobFinished,
		"job", "j1", "artifactUrl", "https://a.example/secret-path", "callbackUrl", "https://c.example/cb",
		"token", "tok-123", "Secret", "s3", "url", "https://x.example")
	out := buf.String()
	for _, leak := range []string{"secret-path", "c.example", "tok-123", "s3", "x.example", "a.example"} {
		if strings.Contains(out, leak) {
			t.Errorf("log line contains %q: %s", leak, out)
		}
	}
	if !strings.Contains(out, Redacted) || !strings.Contains(out, `"job":"j1"`) {
		t.Errorf("%s", out)
	}
}

func TestParseLevel(t *testing.T) {
	for in, want := range map[string]slog.Level{"debug": slog.LevelDebug, "INFO": slog.LevelInfo, "warn": slog.LevelWarn, "error": slog.LevelError} {
		if got, ok := ParseLevel(in); !ok || got != want {
			t.Errorf("%s", in)
		}
	}
	if _, ok := ParseLevel("loud"); ok {
		t.Error("loud")
	}
}

func get(h http.Handler, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
	return rec
}

func TestHealthEndpoints(t *testing.T) {
	m := New(Options{Role: "worker", Version: "v1"})
	h := NewHealth("worker", "v1", m.Registry)
	ok := true
	h.Ready(Check{"valkey", func() error { return nil }})
	h.Ready(Check{"engine", func() error {
		if ok {
			return nil
		}
		return errors.New("no answer\nsecond line")
	}})
	h.Status(func(o map[string]any) { o["stopping"] = false })
	mux := http.NewServeMux()
	h.Register(mux)

	if r := get(mux, "/healthz"); r.Code != 200 || r.Body.String() != "ok" {
		t.Errorf("healthz %d %q", r.Code, r.Body)
	}
	if r := get(mux, "/readyz"); r.Code != 200 || r.Body.String() != "ok" {
		t.Errorf("readyz %d %q", r.Code, r.Body)
	}
	ok = false
	if r := get(mux, "/readyz"); r.Code != 503 || r.Body.String() != "engine: no answer" {
		t.Errorf("readyz not ready: %d %q", r.Code, r.Body)
	}
	var st map[string]any
	if err := json.Unmarshal(get(mux, "/status").Body.Bytes(), &st); err != nil || st["role"] != "worker" || st["version"] != "v1" || st["startedAt"] == "" || st["stopping"] != false {
		t.Errorf("status %v %v", st, err)
	}
	if body := get(mux, "/metrics").Body.String(); !strings.Contains(body, `chitond_build_info{role="worker",version="v1"} 1`) {
		t.Errorf("metrics lacks build_info")
	}
	if r := get(mux, "/nope"); r.Code != 404 {
		t.Errorf("%d", r.Code)
	}
}

// NFR-4: fixed-label counters exist at zero, so increase() sees the first event.
func TestMetricsAtZero(t *testing.T) {
	ing := New(Options{Role: "ingress", Consumers: []string{"entrepot"}, Lanes: []string{"default"}})
	if n := testutil.CollectAndCount(ing.Admissions); n != len(AdmissionResults) {
		t.Errorf("admissions series = %d", n)
	}
	if n := testutil.CollectAndCount(ing.JobsRejected); n != len(RejectReasons) {
		t.Errorf("rejected series = %d", n)
	}
	if n := testutil.CollectAndCount(ing.ConsumerRefused); n != 1 {
		t.Errorf("consumer series = %d", n)
	}
	ing.Admissions.WithLabelValues("admitted").Inc()
	if v := testutil.ToFloat64(ing.Admissions.WithLabelValues("admitted")); v != 1 {
		t.Errorf("%v", v)
	}
	wk := New(Options{Role: "worker"})
	if n := testutil.CollectAndCount(wk.Callbacks); n != 3 {
		t.Errorf("callbacks series = %d", n)
	}
	if n := testutil.CollectAndCount(wk.Errors); n != len(ErrorStages) {
		t.Errorf("errors series = %d", n)
	}
	if ing.JobsFinished != nil || wk.Admissions != nil {
		t.Error("a role has the other role's metrics")
	}
}

func names(t *testing.T, m *Metrics) map[string]bool {
	t.Helper()
	fams, err := m.Registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, f := range fams {
		out[f.GetName()] = true
	}
	return out
}

func TestOptionalMetricsAreAbsent(t *testing.T) {
	m := New(Options{Role: "worker"})
	if n := names(t, m); n["chitond_cache_up"] {
		t.Error("cache_up without a cache")
	}
	m = New(Options{Role: "worker", Cache: true})
	if n := names(t, m); !n["chitond_cache_up"] {
		t.Error("cache_up missing with a cache")
	}
	ing := New(Options{Role: "ingress"})
	if n := names(t, ing); n["chitond_valkey_memory_ratio"] {
		t.Error("memory ratio before maxmemory is known")
	}
	ing.SetValkeyMemoryRatio(0.5)
	ing.SetValkeyMemoryRatio(0.6)
	if n := names(t, ing); !n["chitond_valkey_memory_ratio"] {
		t.Error("memory ratio missing")
	}
}

func TestEveryDocumentedMetricExists(t *testing.T) {
	want := map[string][]string{
		"ingress": {"admissions_total", "jobs_rejected_total", "admit_duration_seconds", "replica_wait_misses_total", "queue_waiting",
			"queue_oldest_wait_seconds", "queue_limit", "consumer_refused_total", "consumer_unfinished", "valkey_up", "valkey_errors_total", "build_info"},
		"worker": {"jobs_finished_total", "jobs_running", "slots", "heavy_jobs_running", "heavy_slots", "jobs_yielded_total", "heavy_overcommit_total",
			"api_requests_total", "bytes_fetched_total", "chunks_scanned_total", "content_not_opened_total", "archive_entries_scanned_total", "errors_total",
			"callbacks_total", "callback_retries_total", "queue_wait_seconds", "fetch_duration_seconds", "scan_duration_seconds", "job_duration_seconds",
			"artefact_size_bytes", "cache_lookups_total", "cache_errors_total", "cache_up", "requeued_total", "dead_total", "lease_lost_total", "unknown_seal_key_total", "valkey_up",
			"valkey_errors_total", "clamd_up", "clamd_signature_version", "clamd_database_build_timestamp_seconds", "work_dir_free_bytes",
			"work_dir_size_bytes", "engine_tmp_free_bytes", "build_info"},
	}
	for role, list := range want {
		m := New(Options{Role: role, Cache: true, Consumers: []string{"a"}, Lanes: []string{"default"}})
		// Vectors with no children yet are not gathered; touch the ones the spec says carry free labels.
		m.ValkeyErrors.WithLabelValues("admit")
		if m.JobsFinished != nil {
			m.JobsFinished.WithLabelValues("clean", "whole", "r", "f")
		}
		if m.APIRequests != nil {
			m.APIRequests.WithLabelValues("t", "ok")
		}
		got := names(t, m)
		for _, n := range list {
			if !got["chitond_"+n] {
				t.Errorf("%s: chitond_%s is missing", role, n)
			}
		}
	}
}

func TestBuckets(t *testing.T) {
	if len(SizeBuckets) != 8 || SizeBuckets[0] != 1024 || SizeBuckets[7] != 1024*8*8*8*8*8*8*8 {
		t.Errorf("%v", SizeBuckets)
	}
	if len(DurationBuckets) != 17 || DurationBuckets[16] != 3600 || len(AdmitBuckets) != 10 {
		t.Error("buckets")
	}
}

func TestLimiter(t *testing.T) {
	l := NewLimiter(2)
	long := strings.Repeat("A", 40)
	if l.Value("Npm") != "npm" || l.Value(long) != strings.Repeat("a", 32) || l.Value("pypi") != "other" || l.Value("NPM") != "npm" {
		t.Error("limiter")
	}
}
