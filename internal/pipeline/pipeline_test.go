package pipeline

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/clamd/clamdtest"
	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/engine"
	"github.com/chitonscan/chitonscan/internal/fetch"
	"github.com/chitonscan/chitonscan/internal/obs"
	"github.com/chitonscan/chitonscan/internal/schemas"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

const mib = 1 << 20

// sig is the name the engine reports for the test marker; a real engine adds
// ".UNOFFICIAL" to a signature that is not from a signed database. sigVersion is the
// engine's signature version. newFixture sets both.
var (
	sig        = clamdtest.Signature
	sigVersion = int64(28192)
)

// clock is a fake clock whose sleeps advance it and are recorded.
type clock struct {
	t      time.Time
	sleeps []time.Duration
}

func (c *clock) now() time.Time { return c.t }
func (c *clock) sleep(_ context.Context, d time.Duration) error {
	c.sleeps = append(c.sleeps, d)
	c.t = c.t.Add(d)
	return nil
}

// The tests run against a fake clamd by default. With CHITOND_TEST_CLAMD set to a real
// engine's address (tcp://host:port), they run against it instead; it must load the
// signature in internal/engine/testdata/db. Scans by path need a directory that the
// engine sees at the same path: CHITOND_TEST_CLAMD_DIR.
func realEngine() (addr, dir string, ok bool) {
	addr = os.Getenv("CHITOND_TEST_CLAMD")
	return addr, os.Getenv("CHITOND_TEST_CLAMD_DIR"), addr != ""
}

// fakeOnly skips a test that provokes engine behaviour only the fake can produce.
func fakeOnly(t *testing.T) {
	t.Helper()
	if _, _, ok := realEngine(); ok {
		t.Skip("needs the fake engine")
	}
}

func workDir(t *testing.T) string {
	if _, dir, ok := realEngine(); ok && dir != "" {
		d, err := os.MkdirTemp(dir, "work")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(d) })
		return d
	}
	return t.TempDir()
}

func baseCfg(t *testing.T) config.Worker {
	return config.Worker{
		WorkDir:      workDir(t),
		ScanMode:     config.ModePath,
		MaxFileBytes: 2 * mib, ChunkSize: mib, ChunkOverlap: 64 << 10, MaxTotalBytes: 16 * mib,
		OnLimit: config.OnLimitWarn, OnNotOpened: config.OnNotOpenedNote,
		FetchAttempts: 3,
		DecoderMemory: 256 * mib, RarEncryptedExit: 11, RarTimeout: 30 * time.Minute,
	}
}

type fixture struct {
	t   *testing.T
	p   *Pipeline
	up  *Pipeline // an unpacker's: no engine, the spool and a queue that scans bundles with p
	clk *clock
	srv *httptest.Server
	mux *http.ServeMux
}

func newFixture(t *testing.T, mod func(*config.Worker)) *fixture {
	t.Helper()
	cfg := baseCfg(t)
	if mod != nil {
		mod(&cfg)
	}
	addr, _, real := realEngine()
	if !real {
		addr = clamdtest.Start(t)
	}
	eng, err := engine.NewClamd(addr)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := eng.Version(context.Background()); err != nil {
		t.Fatal(err)
	} else {
		scanner, sigVersion = v.Scanner(), v.Signature
		if real {
			sig = clamdtest.Signature + ".UNOFFICIAL"
		}
	}
	clk := &clock{t: time.Unix(1_700_000_000, 0)}
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	f := &fixture{t: t, clk: clk, srv: srv, mux: mux}
	f.p = &Pipeline{
		Cfg: cfg, Engine: eng, Fetcher: fetch.NewHTTP(nil, 5*time.Second),
		Metrics: obs.New(obs.Options{Role: "worker"}),
		Now:     clk.now, Sleep: clk.sleep,
	}
	return f
}

func (f *fixture) serve(path string, body []byte) {
	f.mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(body) })
}

// serveSized serves body with its Content-Length, as a repository does: the size is then known at the response headers.
func (f *fixture) serveSized(path string, body []byte) {
	f.mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		_, _ = w.Write(body)
	})
}

func (f *fixture) run(path string) Result {
	f.t.Helper()
	return f.runJob(Job{Key: "k1", ArtefactURL: f.srv.URL + path + "?token=secret-token", Name: "lodash", Version: "4.17.20"})
}

func (f *fixture) runJob(j Job) Result {
	f.t.Helper()
	res, err := f.p.Run(context.Background(), j)
	if err != nil {
		f.t.Fatalf("Run: %v", err)
	}
	// The staging file never outlives the job.
	if m, _ := filepath.Glob(filepath.Join(f.p.Cfg.WorkDir, "*")); len(m) != 0 {
		f.t.Fatalf("staging files left behind: %v", m)
	}
	// NFR-9: the callback body of every result matches the design's schema.
	if res.Body != "" {
		set, serr := schemas.Load()
		if serr != nil {
			f.t.Fatal(serr)
		}
		if verr := set.Validate(schemas.Callback, []byte(res.Body)); verr != nil {
			f.t.Fatalf("the callback body does not match the schema: %v\n%s", verr, res.Body)
		}
	}
	// NFR-12: nothing in the result shows the address or the token.
	if strings.Contains(res.Body, "secret-token") || strings.Contains(res.Err, "secret-token") || strings.Contains(res.Err, f.srv.URL) {
		f.t.Fatalf("result leaks the address: %+v", res)
	}
	return res
}

func (f *fixture) want(res Result, o Outcome, body string) {
	f.t.Helper()
	if res.Outcome != o || res.Body != body {
		f.t.Fatalf("outcome %s, body %s\nwant %s, body %s", res.Outcome, res.Body, o, body)
	}
}

// scanner is what the engine reports; newFixture sets it from the engine.
var scanner = "ClamAV 1.5.5 / 28192"

// FR-3, wire formats: the clean example, byte for byte.
func TestCleanWhole(t *testing.T) {
	f := newFixture(t, nil)
	data := []byte("hello world")
	f.serve("/a", data)
	res := f.run("/a")
	f.want(res, Clean, `{"format":"entrepot","findings":[],"scannerVersion":"`+scanner+`"}`)
	sum := sha256.Sum256(data)
	if res.Mode != ModeWhole || res.Size != int64(len(data)) || res.SHA256 != hex.EncodeToString(sum[:]) || res.Chunks != 0 {
		t.Fatalf("%+v", res)
	}
	if res.Verdict == nil || res.Verdict.Outcome != Clean || res.Verdict.SigVersion != sigVersion || res.Verdict.SHA256 != res.SHA256 {
		t.Fatalf("verdict %+v", res.Verdict)
	}
}

// FR-4: stream mode sends the file over the socket, as one chunk.
func TestCleanAndInfectedInStreamMode(t *testing.T) {
	f := newFixture(t, func(c *config.Worker) { c.ScanMode = config.ModeStream })
	f.serve("/ok", []byte("fine"))
	f.serve("/bad", []byte("xx"+clamdtest.Marker+"yy"))
	f.want(f.run("/ok"), Clean, `{"format":"entrepot","findings":[],"scannerVersion":"`+scanner+`"}`)
	res := f.run("/bad")
	if res.Outcome != Infected || res.Chunks != 0 {
		t.Fatalf("%+v", res)
	}
}

// Wire formats: the infected example.
func TestInfected(t *testing.T) {
	f := newFixture(t, nil)
	f.serve("/bad", []byte(clamdtest.Marker))
	res := f.run("/bad")
	f.want(res, Infected, `{"format":"entrepot","findings":[{"vulnId":"`+sig+`","severity":"critical","package":"lodash","installedVersion":"4.17.20","title":"Malware detected: `+sig+`"}],"scannerVersion":"`+scanner+`"}`)
	if res.Signature != sig || res.Verdict == nil || res.Verdict.Outcome != Infected || res.Verdict.Signature != sig {
		t.Fatalf("%+v", res)
	}
}

// FR-8: a limit hit is never malware and never a failure.
func TestLimitPolicies(t *testing.T) {
	fakeOnly(t) // the fake raises a limit on demand
	for _, tc := range []struct {
		name, opCfg, jobOpt, want string
	}{
		{"warn", "warn", "", `[{"vulnId":"ChitonScan.ScanLimitExceeded","severity":"medium","package":"lodash","installedVersion":"4.17.20","title":"Scan incomplete: MaxScanTime exceeded"}]`},
		{"fail", "fail", "", `[{"vulnId":"ChitonScan.ScanLimitExceeded","severity":"critical","package":"lodash","installedVersion":"4.17.20","title":"Scan incomplete: MaxScanTime exceeded"}]`},
		{"ignore", "ignore", "", `[]`},
		{"job overrides operator", "ignore", "onlimit=fail", `[{"vulnId":"ChitonScan.ScanLimitExceeded","severity":"critical","package":"lodash","installedVersion":"4.17.20","title":"Scan incomplete: MaxScanTime exceeded"}]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, func(c *config.Worker) { c.OnLimit = tc.opCfg })
			f.serve("/l", []byte(clamdtest.LimitMarker))
			res := f.runJob(Job{Key: "k", ArtefactURL: f.srv.URL + "/l", Name: "lodash", Version: "4.17.20", Options: ParseOptions(tc.jobOpt)})
			f.want(res, Limit, `{"format":"entrepot","findings":`+tc.want+`,"scannerVersion":"`+scanner+`"}`)
			if res.Verdict != nil {
				t.Fatal("a limit hit must never be cached")
			}
		})
	}
}

// FR-4, FR-5: chunk arithmetic at, just below and just above each boundary.
func TestChunkArithmetic(t *testing.T) {
	const c, o = mib, 64 << 10
	for _, tc := range []struct{ size, n int64 }{
		{1, 1}, {c + o, 1}, {c + o + 1, 2}, {2*c + o, 2}, {2*c + o + 1, 3}, {3 * c, 3}, {3*c + o, 3}, {3*c + o + 1, 4},
	} {
		ws := Chunks(tc.size, c, o)
		if int64(len(ws)) != tc.n {
			t.Errorf("size %d: %d chunks, want %d", tc.size, len(ws), tc.n)
			continue
		}
		if ws[0].Start != 0 || ws[len(ws)-1].End != tc.size {
			t.Errorf("size %d: chunks %v do not span the file", tc.size, ws)
		}
		for i, w := range ws {
			if w.Start != int64(i)*c || w.End != min(int64(i)*c+c+o, tc.size) {
				t.Errorf("size %d: chunk %d = %v", tc.size, i, w)
			}
			if i > 0 && ws[i-1].End-w.Start != o && ws[i-1].End != tc.size {
				t.Errorf("size %d: chunks %d and %d overlap by %d", tc.size, i-1, i, ws[i-1].End-w.Start)
			}
		}
	}
}

func big(size int, marker string, at int) []byte {
	b := bytes.Repeat([]byte{'a'}, size)
	copy(b[at:], marker)
	return b
}

// FR-5: a clean chunked scan is a plain clean, whatever the not-opened policy: every byte was scanned.
func TestChunkedCleanIsPlain(t *testing.T) {
	for _, policy := range []string{"note", "warn", "fail"} {
		f := newFixture(t, func(c *config.Worker) { c.OnNotOpened = policy })
		f.serve("/big", big(3*mib, "", 0))
		res := f.run("/big")
		f.want(res, Clean, `{"format":"entrepot","findings":[],"scannerVersion":"`+scanner+`"}`)
		if res.Mode != ModeChunked || res.Chunks != 3 || res.Verdict == nil {
			t.Fatalf("%+v", res)
		}
	}
}

// FR-7: a RAR above the engine's largest file is not opened: one finding naming it, with the severity of the operator's policy.
// With archives skipped it is an ordinary large file, scanned in chunks and plainly clean.
func TestRarNotOpened(t *testing.T) {
	for policy, sev := range map[string]string{"note": "info", "warn": "medium", "fail": "critical"} {
		f := newFixture(t, func(c *config.Worker) { c.OnNotOpened = policy })
		b := big(3*mib, "", 0)
		copy(b, "Rar!\x1a\x07")
		f.serve("/f", b)
		f.want(f.run("/f"), Clean, `{"format":"entrepot","findings":[{"vulnId":"ChitonScan.ContentNotOpened","severity":"`+sev+`","package":"lodash","installedVersion":"4.17.20","title":"The rar contents were not opened"}],"scannerVersion":"`+scanner+`"}`)
	}
}

// FR-4: a marker straddling a chunk boundary is found with the overlap and missed without it.
func TestMarkerAcrossABoundary(t *testing.T) {
	data := big(3*mib, clamdtest.Marker, mib-5) // across the first stride
	f := newFixture(t, nil)
	f.serve("/x", data)
	if res := f.run("/x"); res.Outcome != Infected {
		t.Fatalf("with overlap: %+v", res)
	}
	f = newFixture(t, func(c *config.Worker) { c.ChunkOverlap = 0 })
	f.serve("/x", data)
	if res := f.run("/x"); res.Outcome != Clean {
		t.Fatalf("without overlap the marker must be missed: %+v", res)
	}
	// A hit in a later chunk stops the scan there.
	f = newFixture(t, nil)
	f.serve("/y", big(3*mib, clamdtest.Marker, 2*mib+(64<<10)+100)) // past the overlap, so only the last chunk has it
	if res := f.run("/y"); res.Outcome != Infected || res.Chunks != 3 {
		t.Fatalf("%+v", res)
	}
	f = newFixture(t, nil)
	f.serve("/z", big(3*mib, clamdtest.Marker, 10))
	if res := f.run("/z"); res.Outcome != Infected || res.Chunks != 1 {
		t.Fatalf("a first-chunk hit must stop the scan: %+v", res)
	}
}

// FR-6: over the total size limit, by header or while streaming.
func TestUnsupported(t *testing.T) {
	f := newFixture(t, func(c *config.Worker) { c.MaxTotalBytes = 1 * mib })
	var read atomic.Int64
	f.mux.HandleFunc("/h", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", fmt.Sprint(2*mib))
		read.Add(1)
		_, _ = w.Write(make([]byte, 2*mib))
	})
	res := f.run("/h")
	f.want(res, Unsupported, `{"unsupported":true}`)
	f.mux.HandleFunc("/s", func(w http.ResponseWriter, r *http.Request) { // chunked: no Content-Length
		w.(http.Flusher).Flush()
		_, _ = w.Write(make([]byte, 2*mib))
	})
	f.want(f.run("/s"), Unsupported, `{"unsupported":true}`)
	if res.Verdict != nil {
		t.Fatal("unsupported cached")
	}
}

func TestChecksum(t *testing.T) {
	data := []byte("payload")
	sum := sha256.Sum256(data)
	f := newFixture(t, nil)
	f.mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Checksum-Sha256", strings.ToUpper(hex.EncodeToString(sum[:])))
		_, _ = w.Write(data)
	})
	f.mux.HandleFunc("/bad", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Checksum-Sha256", strings.Repeat("0", 64))
		_, _ = w.Write(data)
	})
	if res := f.run("/ok"); res.Outcome != Clean {
		t.Fatalf("%+v", res)
	}
	res := f.run("/bad")
	f.want(res, Failed, `{"error":"checksum mismatch"}`)
	if len(f.clk.sleeps) != 0 {
		t.Fatal("a checksum mismatch must not be retried")
	}
}

// FR-3: fetch retries.
func TestFetchRetries(t *testing.T) {
	f := newFixture(t, nil)
	var n atomic.Int32
	f.mux.HandleFunc("/flaky", func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) < 3 {
			http.Error(w, "x", 503)
			return
		}
		_, _ = w.Write([]byte("fine"))
	})
	res := f.run("/flaky")
	if res.Outcome != Clean || n.Load() != 3 {
		t.Fatalf("%+v after %d requests", res, n.Load())
	}
	if want := []time.Duration{2 * time.Second, 5 * time.Second}; fmt.Sprint(f.clk.sleeps) != fmt.Sprint(want) {
		t.Fatalf("waits = %v, want %v", f.clk.sleeps, want)
	}

	f = newFixture(t, nil)
	var calls atomic.Int32
	f.mux.HandleFunc("/down", func(w http.ResponseWriter, r *http.Request) { calls.Add(1); http.Error(w, "x", 502) })
	f.want(f.run("/down"), Failed, `{"error":"artefact fetch: HTTP 502"}`)
	if calls.Load() != 3 {
		t.Fatalf("%d attempts, want 3", calls.Load())
	}

	// A 4xx is not retried: the token is the likely cause.
	f = newFixture(t, nil)
	calls.Store(0)
	f.mux.HandleFunc("/gone", func(w http.ResponseWriter, r *http.Request) { calls.Add(1); http.Error(w, "x", 404) })
	res = f.run("/gone")
	f.want(res, Failed, `{"error":"artefact fetch: HTTP 404"}`)
	if calls.Load() != 1 || res.Stage != StageFetch {
		t.Fatalf("%d attempts, stage %s", calls.Load(), res.Stage)
	}
}

func TestFetchConnectionFailures(t *testing.T) {
	// A connection that drops before the body ends is retried, from the start.
	f := newFixture(t, nil)
	var n atomic.Int32
	f.mux.HandleFunc("/drop", func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) == 1 {
			w.Header().Set("Content-Length", "100")
			_, _ = w.Write([]byte("short"))
			return // fewer bytes than promised
		}
		_, _ = w.Write([]byte("whole body"))
	})
	res := f.run("/drop")
	if res.Outcome != Clean || res.Size != int64(len("whole body")) || n.Load() != 2 {
		t.Fatalf("%+v after %d requests", res, n.Load())
	}
	// A refused connection fails the job with the fixed text, after 3 attempts.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	f = newFixture(t, nil)
	res = f.runJob(Job{Key: "k", ArtefactURL: "http://" + addr + "/x?token=secret-token", Name: "n"})
	f.want(res, Failed, `{"error":"artefact fetch failed"}`)
}

// FR-18: redirects.
func TestRedirects(t *testing.T) {
	f := newFixture(t, nil)
	f.serve("/final", []byte("fine"))
	f.mux.Handle("/r1", http.RedirectHandler("/final", 302))
	if res := f.run("/r1"); res.Outcome != Clean {
		t.Fatalf("%+v", res)
	}
	// More than 3 redirects.
	for i := 0; i < 5; i++ {
		f.mux.Handle(fmt.Sprintf("/c%d", i), http.RedirectHandler(fmt.Sprintf("/c%d", i+1), 302))
	}
	f.mux.HandleFunc("/c5", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("x")) })
	f.want(f.run("/c0"), Failed, `{"error":"artefact fetch failed"}`)
	// A redirect to another scheme is refused.
	f.mux.Handle("/s", http.RedirectHandler("https://127.0.0.1:1/x", 302))
	f.want(f.run("/s"), Failed, `{"error":"artefact fetch failed"}`)
}

// FR-18: a denied address, checked on the address dialled.
func TestDeniedAddress(t *testing.T) {
	f := newFixture(t, nil)
	f.serve("/a", []byte("x"))
	_, loop, _ := net.ParseCIDR("127.0.0.0/8")
	f.p.Fetcher = fetch.NewHTTP([]*net.IPNet{loop}, time.Second)
	res := f.run("/a")
	f.want(res, Failed, `{"error":"address not allowed"}`)
	if len(f.clk.sleeps) != 0 {
		t.Fatal("a denied address must not be retried")
	}
}

// stubEngine scripts the engine's behaviour.
type stubEngine struct {
	engine.Engine
	scanPath func() (engine.Reply, error)
	calls    atomic.Int32
}

func (s *stubEngine) ScanPath(context.Context, string) (engine.Reply, error) {
	s.calls.Add(1)
	return s.scanPath()
}
func (s *stubEngine) Version(context.Context) (engine.Version, error) {
	return engine.ParseVersion("ClamAV 1.5.5/28192/Mon Nov 23 08:30:18 2026")
}

func TestEngineErrors(t *testing.T) {
	// An error reported by the engine is not retried.
	f := newFixture(t, nil)
	f.serve("/a", []byte("x"))
	se := &stubEngine{scanPath: func() (engine.Reply, error) { return engine.Reply{Kind: engine.Error, Message: "boom"}, nil }}
	f.p.Engine = se
	res := f.run("/a")
	f.want(res, Failed, `{"error":"scan failed"}`)
	if se.calls.Load() != 1 || res.Stage != StageScan {
		t.Fatalf("%d calls, stage %s", se.calls.Load(), res.Stage)
	}

	// An engine that cannot be reached is retried every 2 seconds for 60, then the job is given up without a result.
	f = newFixture(t, nil)
	f.serve("/a", []byte("x"))
	se = &stubEngine{scanPath: func() (engine.Reply, error) { return engine.Reply{}, errors.New("connection refused") }}
	f.p.Engine = se
	// That is not the job's fault, so it is no result: the worker hands the job back.
	if _, err := f.p.Run(context.Background(), Job{Key: "k1", ArtefactURL: f.srv.URL + "/a?token=secret-token", Name: "lodash"}); !errors.Is(err, ErrEngineDown) || se.calls.Load() != 31 {
		t.Fatalf("err %v, %d calls", err, se.calls.Load())
	}

	// An engine that comes back in time is used.
	f = newFixture(t, nil)
	f.serve("/a", []byte("x"))
	se = &stubEngine{}
	se.scanPath = func() (engine.Reply, error) {
		if se.calls.Load() < 4 {
			return engine.Reply{}, errors.New("connection refused")
		}
		return engine.Reply{Kind: engine.Clean}, nil
	}
	f.p.Engine = se
	if res = f.run("/a"); res.Outcome != Clean {
		t.Fatalf("%+v", res)
	}
}

// Cancellation: the deadline is a failed result, anything else is an error and nothing is reported.
func TestCancellation(t *testing.T) {
	f := newFixture(t, nil)
	f.mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	f.p.Sleep = nil // real sleeps; none are reached

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	res, err := f.p.Run(ctx, Job{Key: "k", ArtefactURL: f.srv.URL + "/slow", Name: "n"})
	if err != nil || res.Outcome != Failed || res.Err != ErrTimedOut {
		t.Fatalf("deadline: %+v, %v", res, err)
	}

	ctx2, cancel2 := context.WithCancelCause(context.Background())
	lost := errors.New("lease lost")
	go func() { time.Sleep(100 * time.Millisecond); cancel2(lost) }()
	if _, err := f.p.Run(ctx2, Job{Key: "k2", ArtefactURL: f.srv.URL + "/slow", Name: "n"}); !errors.Is(err, lost) {
		t.Fatalf("lease lost: %v", err)
	}
	if m, _ := filepath.Glob(filepath.Join(f.p.Cfg.WorkDir, "*")); len(m) != 0 {
		t.Fatalf("left behind: %v", m)
	}
}

// FR-27: the heavy hook sees the size from the headers and can end the job.
func TestOnHeaders(t *testing.T) {
	f := newFixture(t, nil)
	f.serve("/a", []byte("hello"))
	var seen int64
	res, err := f.p.Run(context.Background(), Job{Key: "k", ArtefactURL: f.srv.URL + "/a", Name: "n", OnHeaders: func(n int64) error { seen = n; return nil }})
	if err != nil || res.Outcome != Clean || seen != 5 {
		t.Fatalf("%+v %v %d", res, err, seen)
	}
	deferred := errors.New("deferred")
	res, err = f.p.Run(context.Background(), Job{Key: "k", ArtefactURL: f.srv.URL + "/a", Name: "n", OnHeaders: func(int64) error { return deferred }})
	if !errors.Is(err, deferred) || res.Body != "" {
		t.Fatalf("%+v %v", res, err)
	}
	if m, _ := filepath.Glob(filepath.Join(f.p.Cfg.WorkDir, "*")); len(m) != 0 {
		t.Fatalf("left behind: %v", m)
	}
}

// Disk use: the engine's temporary volume is checked before a chunk is sent.
func TestEngineTmpRoom(t *testing.T) {
	f := newFixture(t, func(c *config.Worker) { c.EngineTmpDir = "/etmp" })
	f.serve("/big", big(3*mib, "", 0))
	var checks int
	f.p.FreeBytes = func(string) (int64, error) { checks++; return 0, nil }
	res := f.run("/big")
	f.want(res, Failed, `{"error":"no scratch space"}`)
	if res.Stage != StageDisk || len(f.clk.sleeps) < 59 {
		t.Fatalf("stage %s, waited %d times", res.Stage, len(f.clk.sleeps))
	}
	// Room appears while waiting.
	f = newFixture(t, func(c *config.Worker) { c.EngineTmpDir = "/etmp" })
	f.serve("/big", big(3*mib, "", 0))
	f.p.FreeBytes = func(string) (int64, error) {
		if len(f.clk.sleeps) < 3 {
			return 0, nil
		}
		return 1 << 30, nil
	}
	if res = f.run("/big"); res.Outcome != Clean {
		t.Fatalf("%+v", res)
	}
}

func TestMetrics(t *testing.T) {
	f := newFixture(t, nil)
	f.serve("/big", big(3*mib, "", 0))
	f.run("/big")
	m := f.p.Metrics
	if v := counterValue(m.ChunksScanned); v != 3 {
		t.Errorf("chunks = %v", v)
	}
	if v := counterValue(m.BytesFetched); v != 3*mib {
		t.Errorf("bytes = %v", v)
	}
	f.mux.HandleFunc("/404", func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	f.run("/404")
	if v := counterValue(m.Errors.WithLabelValues("fetch")); v != 1 {
		t.Errorf("fetch errors = %v", v)
	}
}

func TestBodies(t *testing.T) {
	if got := FailedBody(strings.Repeat("é", 600)); len([]rune(got)) != 500+len(`{"error":""}`) {
		t.Errorf("a long error is cut to 500 characters, got %d", len([]rune(got)))
	}
	if got := GaveUpBody(3); got != `{"error":"gave up after 3 attempts"}` {
		t.Error(got)
	}
	if o := ParseOptions("archives=skip&onlimit=fail&heavy=auto&unknown=1"); o != (Options{Archives: "skip", OnLimit: "fail", Heavy: "auto"}) {
		t.Errorf("%+v", o)
	}
}

func counterValue(c prometheus.Collector) float64 { return testutil.ToFloat64(c) }

// FR-27: for an artefact whose size is not stated, the job is told when the download passes the
// heavy threshold, once; with the size stated, that is for OnHeaders and OnThreshold stays quiet.
func TestOnThreshold(t *testing.T) {
	f := newFixture(t, func(c *config.Worker) { c.HeavyThreshold = 1000 })
	f.mux.HandleFunc("/chunked", func(w http.ResponseWriter, r *http.Request) { // no Content-Length
		for i := 0; i < 5; i++ {
			_, _ = w.Write(bytes.Repeat([]byte("a"), 400))
			w.(http.Flusher).Flush()
		}
	})
	f.serve("/stated", bytes.Repeat([]byte("a"), 2000))
	f.serve("/small", []byte("tiny"))
	for path, want := range map[string]int{"/chunked": 1, "/stated": 0, "/small": 0} {
		var calls int
		res := f.runJob(Job{Key: "k1", ArtefactURL: f.srv.URL + path, Name: "lodash", Version: "1",
			OnThreshold: func() { calls++ }})
		if res.Outcome != Clean || calls != want {
			t.Errorf("%s: %d calls, want %d (%+v)", path, calls, want, res)
		}
	}
}

// FR-5: the engine opens archives itself: the test signature inside a deflated zip, which no scan of the zip's own bytes
// could match, is found. It needs the real engine (the fake engine looks at bytes and opens nothing).
func TestEngineOpensAZip(t *testing.T) {
	if _, _, real := realEngine(); !real {
		t.Skip("needs the real engine (CHITOND_TEST_CLAMD)")
	}
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	w, _ := zw.CreateHeader(&zip.FileHeader{Name: "inner/payload.bin", Method: zip.Deflate})
	_, _ = w.Write([]byte("pad " + clamdtest.Marker + " pad"))
	_ = zw.Close()
	if bytes.Contains(b.Bytes(), []byte(clamdtest.Marker)) {
		t.Fatal("the marker is visible in the zip's own bytes")
	}
	f := newFixture(t, nil)
	f.serve("/z", b.Bytes())
	res := f.run("/z")
	if res.Outcome != Infected || res.Mode != ModeWhole {
		t.Fatalf("outcome %s, mode %s, body %s", res.Outcome, res.Mode, res.Body)
	}
}

// With archives skipped, a RAR above the largest file is an ordinary large file: scanned in chunks, and plainly clean.
func TestRarWithArchivesSkipIsPlain(t *testing.T) {
	f := newFixture(t, func(c *config.Worker) { c.Archives = config.ArchivesSkip })
	b := big(3*mib, "", 0)
	copy(b, "Rar!\x1a\x07")
	f.serve("/f", b)
	f.want(f.run("/f"), Clean, `{"format":"entrepot","findings":[],"scannerVersion":"`+scanner+`"}`)
}
