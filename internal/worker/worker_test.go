package worker

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/clamd/clamdtest"
	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/engine"
	"github.com/chitonscan/chitonscan/internal/fetch"
	"github.com/chitonscan/chitonscan/internal/notify"
	"github.com/chitonscan/chitonscan/internal/obs"
	"github.com/chitonscan/chitonscan/internal/pipeline"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/seal"
	"github.com/chitonscan/chitonscan/internal/spool"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/redis/go-redis/v9"
)

// These tests need a real Valkey (7.2 or later): set CHITOND_TEST_VALKEY to
// its host:port. Every test empties database 1.

const lease = 600 * time.Millisecond

type safeBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *safeBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

type callback struct{ url, token, body string }

// stubNotifier records callbacks and answers as scripted.
type stubNotifier struct {
	mu     sync.Mutex
	got    []callback
	result func(n int) notify.Delivery
}

func (s *stubNotifier) Deliver(ctx context.Context, url, token string, body []byte) (notify.Delivery, error) {
	if err := ctx.Err(); err != nil {
		return notify.Delivery{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.got = append(s.got, callback{url, token, string(body)})
	if s.result != nil {
		return s.result(len(s.got)), nil
	}
	return notify.Delivery{Result: notify.Delivered, Status: 200, Attempts: 1}, nil
}

func (s *stubNotifier) calls() []callback {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]callback(nil), s.got...)
}

type stubRunner struct {
	calls    atomic.Int32
	fetching bool // the job never gets past fetching: a stopping worker hands it back at once
	fn       func(ctx context.Context, j pipeline.Job) (pipeline.Result, error)
}

func (s *stubRunner) Run(ctx context.Context, j pipeline.Job) (pipeline.Result, error) {
	s.calls.Add(1)
	if j.OnStaged != nil && !s.fetching {
		j.OnStaged() // by default the artefact is on disk at once and the job is being scanned
	}
	return s.fn(ctx, j)
}

func clean(string) pipeline.Result {
	return pipeline.Result{Outcome: pipeline.Clean, Body: `{"format":"entrepot","findings":[]}`, Mode: pipeline.ModeWhole, Size: 5}
}

type fakeEngine struct {
	engine.Engine
	mu      sync.Mutex
	pings   int
	failFor int // pings that fail before it answers
	sig     int64
}

func (f *fakeEngine) Ping(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pings++
	if f.pings <= f.failFor {
		return errors.New("not yet")
	}
	return nil
}

func (f *fakeEngine) Version(context.Context) (engine.Version, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return engine.Version{Engine: "ClamAV 1.5.5", Signature: 28192 + f.sig, BuiltAt: time.Unix(1_700_000_000, 0)}, nil
}

type rig struct {
	t      *testing.T
	admin  *redis.Client
	q      *queue.Valkey
	sealer seal.Sealer
	notif  *stubNotifier
	run    *stubRunner
	w      *Worker
	logs   *safeBuf
	cfg    config.Worker
	cancel context.CancelFunc
	done   chan struct{}

	archiveURL string // the artefact server of archiveRig
	spool      *spool.Memory
	archiveMux *http.ServeMux
}

func newRig(t *testing.T, mod func(*config.Worker), runner func(context.Context, pipeline.Job) (pipeline.Result, error)) *rig {
	t.Helper()
	addr := os.Getenv("CHITOND_TEST_VALKEY")
	if addr == "" {
		t.Skip("CHITOND_TEST_VALKEY is not set")
	}
	admin := redis.NewClient(&redis.Options{Addr: addr, DB: 1, Protocol: 2, DisableIdentity: true}) // its own database: the queue package's tests run in parallel against database 0
	t.Cleanup(func() { _ = admin.Close() })
	ctx := context.Background()
	if err := admin.FlushDB(ctx).Err(); err != nil {
		t.Fatalf("cannot reach the test Valkey: %v", err)
	}
	_ = admin.ConfigSet(ctx, "maxmemory-policy", "noeviction").Err()

	cfg := config.Worker{
		WorkDir: t.TempDir(), Slots: 2, Lease: lease, ReapInterval: 100 * time.Millisecond, MaxAttempts: 3, MaxYields: 10,
		JobTimeout: 5 * time.Second, ShutdownGrace: 300 * time.Millisecond, Block: 100 * time.Millisecond,
		MaxFileBytes: 2 << 20, ChunkSize: 1 << 20, MaxTotalBytes: 16 << 20, OnLimit: "warn", OnNotOpened: "note", FetchAttempts: 3,
		ArchiveDepth: 6, ArchiveEntries: 100000, ArchiveSize: 32 << 30, ArchiveRatio: 1000, ArchiveRatioAfter: 1 << 30, BombProbe: 64 << 20,
	}
	if mod != nil {
		mod(&cfg)
	}
	q, _, err := queue.New(ctx, admin, queue.Options{Lease: cfg.Lease, ReapInterval: cfg.ReapInterval, MaxAttempts: cfg.MaxAttempts, MaxYields: cfg.MaxYields})
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	keys, _ := seal.ParseKeys([]byte("1:" + base64.StdEncoding.EncodeToString(key)))
	sealer, _ := seal.New(keys)
	r := &rig{t: t, admin: admin, q: q, sealer: sealer, notif: &stubNotifier{}, logs: &safeBuf{}, cfg: cfg}
	if runner == nil {
		runner = func(context.Context, pipeline.Job) (pipeline.Result, error) { return clean(""), nil }
	}
	r.run = &stubRunner{fn: runner}
	r.w = New(Deps{
		Cfg: cfg, ID: "pod-abc123", Version: "test", Queue: q, Runner: r.run, Engine: &fakeEngine{}, Sealer: sealer, Notifier: r.notif,
		Log: obs.NewLogger(r.logs, slog.LevelDebug, "worker"), EngineEvery: 100 * time.Millisecond, StatusEvery: 100 * time.Millisecond,
		ScratchEvery: time.Hour, DrainEvery: 50 * time.Millisecond, PingEvery: 50 * time.Millisecond,
		PodAnnotations: filepath.Join(t.TempDir(), "annotations"),
	})
	return r
}

// start starts the worker and stops it when the test ends.
func (r *rig) start() {
	r.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	if err := r.w.Start(ctx, 5*time.Second); err != nil {
		r.t.Fatal(err)
	}
	r.done = make(chan struct{})
	go func() { r.w.Run(ctx); close(r.done) }()
	r.t.Cleanup(r.stop)
}

func (r *rig) stop() {
	if r.cancel != nil {
		r.cancel()
		<-r.done
		r.cancel = nil
	}
}

func (r *rig) newJob(id string, mod func(*queue.NewJob)) queue.NewJob {
	creds := seal.Credentials{ArtifactURL: "https://a.example/" + id + "?token=SECRET-" + id, CallbackURL: "https://c.example/cb/" + id, Token: "TOKEN-" + id}
	key := queue.KeyOf("c", id)
	sealed, err := r.sealer.Seal(key, creds)
	if err != nil {
		r.t.Fatal(err)
	}
	j := queue.NewJob{Key: key, Consumer: "c", JobID: id, Repo: "repo", Format: "npm", Name: "pkg", Version: "1.0", Opts: "archives=open",
		Sealed: sealed, QueueLimit: 100, ConsumerLimit: 100}
	if mod != nil {
		mod(&j)
	}
	return j
}

func (r *rig) admit(id string, mod func(*queue.NewJob)) queue.NewJob {
	r.t.Helper()
	j := r.newJob(id, mod)
	if res, err := r.q.Admit(context.Background(), j); err != nil || res != queue.Admitted {
		r.t.Fatalf("Admit = %v, %v", res, err)
	}
	return j
}

func eventually(t *testing.T, what string, within time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(within)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (r *rig) record(j queue.NewJob) (queue.Job, bool) {
	rec, ok, err := r.q.Get(context.Background(), j.Key)
	if err != nil {
		r.t.Fatal(err)
	}
	return rec, ok
}

func (r *rig) done_(j queue.NewJob) string {
	v, _ := r.admin.Get(context.Background(), "chiton:done:"+string(j.Key)).Result()
	return v
}

// No log line ever carries an address, a token or a secret (NFR-12).
func (r *rig) noLeaks() {
	r.t.Helper()
	for _, bad := range []string{"SECRET-", "TOKEN-", "a.example", "c.example"} {
		if strings.Contains(r.logs.String(), bad) {
			r.t.Fatalf("a log line contains %q:\n%s", bad, r.logs.String())
		}
	}
}

// FR-19: the whole life of a job.
func TestJobFlow(t *testing.T) {
	r := newRig(t, nil, nil)
	r.start()
	j := r.admit("j1", nil)
	eventually(t, "the job to finish", 5*time.Second, func() bool { return r.done_(j) != "" })
	cb := r.notif.calls()
	if len(cb) != 1 || cb[0].url != "https://c.example/cb/j1" || cb[0].token != "TOKEN-j1" || cb[0].body != clean("").Body {
		t.Fatalf("callbacks = %+v", cb)
	}
	if got := r.done_(j); got != "clean" {
		t.Fatalf("done marker = %q", got)
	}
	if _, ok := r.record(j); ok {
		t.Fatal("the record outlived the job")
	}
	if v := testutil.ToFloat64(r.w.Metrics.JobsFinished.WithLabelValues("clean", "whole", "repo", "npm")); v != 1 {
		t.Fatalf("jobs_finished = %v", v)
	}
	if v := testutil.ToFloat64(r.w.Metrics.Callbacks.WithLabelValues("ok")); v != 1 {
		t.Fatalf("callbacks ok = %v", v)
	}
	eventually(t, "the log line", time.Second, func() bool { return strings.Contains(r.logs.String(), `"event":"job.finished"`) })
	for _, want := range []string{`"outcome":"clean"`, `"consumer":"c"`, `"pkg":"pkg"`, `"repository":"repo"`, `"role":"worker"`} {
		if !strings.Contains(r.logs.String(), want) {
			t.Errorf("job.finished lacks %s:\n%s", want, r.logs.String())
		}
	}
	r.noLeaks()
	// The runner got the opened credentials and the options.
	if r.run.calls.Load() != 1 {
		t.Fatalf("runner calls = %d", r.run.calls.Load())
	}
}

func TestRunnerSeesTheJob(t *testing.T) {
	var got pipeline.Job
	r := newRig(t, nil, func(_ context.Context, j pipeline.Job) (pipeline.Result, error) { got = j; return clean(""), nil })
	r.start()
	j := r.admit("j1", func(j *queue.NewJob) { j.Opts = "archives=skip&onlimit=fail" })
	eventually(t, "the job", 5*time.Second, func() bool { return r.done_(j) != "" })
	if got.ArtefactURL != "https://a.example/j1?token=SECRET-j1" || got.Name != "pkg" || got.Version != "1.0" || got.Key != string(j.Key) ||
		got.Options != (pipeline.Options{Archives: "skip", OnLimit: "fail"}) {
		t.Fatalf("%+v", got)
	}
}

// FR-19: a 4xx is not retried and the outcome is kept; undelivered keeps the verdict.
func TestCallbackOutcomes(t *testing.T) {
	r := newRig(t, nil, nil)
	r.notif.result = func(n int) notify.Delivery {
		if n == 1 {
			return notify.Delivery{Result: notify.Rejected, Status: 403, Attempts: 1}
		}
		return notify.Delivery{Result: notify.Failed, Status: 503, Attempts: 4}
	}
	r.start()
	rej := r.admit("rejected", nil)
	eventually(t, "the rejected job", 5*time.Second, func() bool { return r.done_(rej) != "" })
	if got := r.done_(rej); got != "clean" {
		t.Fatalf("a rejected callback keeps the outcome: %q", got)
	}
	if v := testutil.ToFloat64(r.w.Metrics.Callbacks.WithLabelValues("rejected")); v != 1 {
		t.Fatalf("rejected = %v", v)
	}
	und := r.admit("undelivered", nil)
	eventually(t, "the undelivered job", 5*time.Second, func() bool { return r.done_(und) != "" })
	if got := r.done_(und); got != "undelivered" {
		t.Fatalf("marker = %q", got)
	}
	if v := testutil.ToFloat64(r.w.Metrics.CallbackRetries); v != 3 {
		t.Fatalf("retries = %v", v)
	}
	if !strings.Contains(r.logs.String(), `"event":"callback.undelivered"`) {
		t.Fatalf("no callback.undelivered:\n%s", r.logs.String())
	}
	r.noLeaks()

	// Sent again, the stored verdict is delivered without a scan.
	runs := r.run.calls.Load()
	r.notif.result = nil
	again := r.newJob("undelivered", nil)
	if res, err := r.q.Admit(context.Background(), again); err != nil || res != queue.Redelivered {
		t.Fatalf("resend = %v, %v", res, err)
	}
	eventually(t, "redelivery", 5*time.Second, func() bool { return r.done_(again) == "clean" })
	if r.run.calls.Load() != runs {
		t.Fatal("a redelivered job was scanned again")
	}
	cb := r.notif.calls()
	if last := cb[len(cb)-1]; last.body != clean("").Body || last.url != "https://c.example/cb/undelivered" {
		t.Fatalf("last callback = %+v", last)
	}
}

// Invariant 3: a worker that loses the job stops and sends nothing.
func TestLeaseLost(t *testing.T) {
	cause := make(chan error, 1)
	started := make(chan struct{})
	r := newRig(t, nil, func(ctx context.Context, j pipeline.Job) (pipeline.Result, error) {
		close(started)
		<-ctx.Done()
		cause <- context.Cause(ctx)
		return pipeline.Result{}, context.Cause(ctx)
	})
	r.start()
	j := r.admit("j1", nil)
	<-started
	// Someone else took the job: its epoch moves on.
	if err := r.admin.HSet(context.Background(), "chiton:job:"+string(j.Key), "epoch", 99).Err(); err != nil {
		t.Fatal(err)
	}
	select {
	case c := <-cause:
		if !errors.Is(c, errLeaseLost) {
			t.Fatalf("cause = %v", c)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the job was not cancelled")
	}
	time.Sleep(200 * time.Millisecond)
	if n := len(r.notif.calls()); n != 0 {
		t.Fatalf("%d callbacks after a lost lease", n)
	}
	eventually(t, "lease_lost", time.Second, func() bool { return testutil.ToFloat64(r.w.Metrics.LeaseLost) >= 1 })
	if rec, ok := r.record(j); !ok || rec.State != queue.StateRunning || rec.Result != "" {
		t.Fatalf("the abandoned job was touched: %+v", rec)
	}
}

// FR-29: a stopping worker hands back what it did not finish.
func TestShutdownYieldsRunningJobs(t *testing.T) {
	started := make(chan struct{}, 1)
	var cause atomic.Value
	r := newRig(t, nil, func(ctx context.Context, j pipeline.Job) (pipeline.Result, error) {
		started <- struct{}{}
		<-ctx.Done()
		cause.Store(context.Cause(ctx))
		return pipeline.Result{}, context.Cause(ctx)
	})
	r.start()
	j := r.admit("j1", nil)
	<-started
	r.stop()
	if c, _ := cause.Load().(error); !errors.Is(c, errShutdown) {
		t.Fatalf("cause = %v", c)
	}
	rec, ok := r.record(j)
	if !ok || rec.State != queue.StateQueued || rec.Attempts != 0 || rec.Yields != 1 || rec.Worker != "" {
		t.Fatalf("after shutdown: %+v", rec)
	}
	if n := len(r.notif.calls()); n != 0 {
		t.Fatalf("%d callbacks on shutdown", n)
	}
	if v := testutil.ToFloat64(r.w.Metrics.JobsYielded.WithLabelValues("requeued")); v != 1 {
		t.Fatalf("yielded = %v", v)
	}
	if !strings.Contains(r.logs.String(), `"event":"process.stopped"`) {
		t.Fatal("no process.stopped")
	}
}

// A job that finishes within the grace period is not interrupted.
func TestShutdownWaitsForJobsToFinish(t *testing.T) {
	started := make(chan struct{}, 1)
	r := newRig(t, func(c *config.Worker) { c.ShutdownGrace = 3 * time.Second }, func(ctx context.Context, j pipeline.Job) (pipeline.Result, error) {
		started <- struct{}{}
		time.Sleep(300 * time.Millisecond)
		return clean(""), nil
	})
	r.start()
	j := r.admit("j1", nil)
	<-started
	r.stop()
	if r.done_(j) != "clean" || len(r.notif.calls()) != 1 {
		t.Fatalf("the job did not finish: marker %q, %d callbacks", r.done_(j), len(r.notif.calls()))
	}
}

// Failure handling: credentials that cannot be opened bury the job, with no callback.
func TestUnopenableCredentials(t *testing.T) {
	r := newRig(t, nil, nil)
	r.start()
	j := r.admit("j1", func(j *queue.NewJob) { j.Sealed = "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==" })
	eventually(t, "burial", 5*time.Second, func() bool { rec, ok := r.record(j); return ok && rec.State == queue.StateDead })
	rec, _ := r.record(j)
	if rec.Error != "cannot open credentials" || len(r.notif.calls()) != 0 || r.run.calls.Load() != 0 {
		t.Fatalf("%+v, %d callbacks, %d runs", rec, len(r.notif.calls()), r.run.calls.Load())
	}
	if v := testutil.ToFloat64(r.w.Metrics.Dead); v != 1 {
		t.Fatalf("dead = %v", v)
	}
}

// A job whose credential expired while queued is dropped: no scan, no callback.
func TestExpiredJobIsDropped(t *testing.T) {
	r := newRig(t, nil, nil)
	j := r.admit("j1", func(j *queue.NewJob) { j.Expires = time.Now().Add(150 * time.Millisecond) })
	time.Sleep(300 * time.Millisecond)
	r.start()
	eventually(t, "the drop", 5*time.Second, func() bool { _, ok := r.record(j); return !ok })
	time.Sleep(100 * time.Millisecond)
	if r.run.calls.Load() != 0 || len(r.notif.calls()) != 0 || r.done_(j) != "" {
		t.Fatal("an expired job was scanned, answered or marked")
	}
	if v := testutil.ToFloat64(r.w.Metrics.JobsFinished.WithLabelValues("expired", "whole", "", "")); v != 1 {
		t.Fatalf("expired = %v", v)
	}
}

// NFR-1 shape: a worker never runs more jobs than it has slots.
func TestSlotsBoundConcurrency(t *testing.T) {
	var cur, peak atomic.Int32
	r := newRig(t, nil, func(context.Context, pipeline.Job) (pipeline.Result, error) {
		n := cur.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(120 * time.Millisecond)
		cur.Add(-1)
		return clean(""), nil
	})
	r.start()
	var jobs []queue.NewJob
	for i := 0; i < 6; i++ {
		jobs = append(jobs, r.admit(fmt.Sprint("j", i), nil))
	}
	eventually(t, "all six", 10*time.Second, func() bool {
		for _, j := range jobs {
			if r.done_(j) == "" {
				return false
			}
		}
		return true
	})
	if peak.Load() != 2 {
		t.Fatalf("peak concurrency = %d, want 2", peak.Load())
	}
	if v := testutil.ToFloat64(r.w.Metrics.JobsRunning); v != 0 {
		t.Fatalf("jobs_running = %v", v)
	}
}

// The deadline is a failed result that is reported and delivered.
func TestDeadlineResultIsDelivered(t *testing.T) {
	r := newRig(t, func(c *config.Worker) { c.JobTimeout = 200 * time.Millisecond }, func(ctx context.Context, j pipeline.Job) (pipeline.Result, error) {
		<-ctx.Done()
		if !errors.Is(context.Cause(ctx), context.DeadlineExceeded) {
			return pipeline.Result{}, context.Cause(ctx)
		}
		return pipeline.Result{Outcome: pipeline.Failed, Body: pipeline.FailedBody(pipeline.ErrTimedOut), Stage: pipeline.StageScan, Err: pipeline.ErrTimedOut}, nil
	})
	r.start()
	j := r.admit("j1", nil)
	eventually(t, "the job", 5*time.Second, func() bool { return r.done_(j) != "" })
	cb := r.notif.calls()
	if r.done_(j) != "failed" || len(cb) != 1 || cb[0].body != `{"error":"scan timed out"}` {
		t.Fatalf("marker %q, callbacks %+v", r.done_(j), cb)
	}
}

// The credential's expiry shortens the job's deadline.
func TestCredentialExpiryShortensTheDeadline(t *testing.T) {
	var gotDeadline time.Time
	r := newRig(t, nil, func(ctx context.Context, j pipeline.Job) (pipeline.Result, error) {
		gotDeadline, _ = ctx.Deadline()
		return clean(""), nil
	})
	r.start()
	exp := time.Now().Add(2 * time.Second)
	j := r.admit("j1", func(j *queue.NewJob) { j.Expires = exp })
	eventually(t, "the job", 5*time.Second, func() bool { return r.done_(j) != "" })
	if d := gotDeadline.Sub(exp); d < -50*time.Millisecond || d > 50*time.Millisecond {
		t.Fatalf("deadline %v is not the expiry %v", gotDeadline, exp)
	}
}

// NFR-5: a worker that died after report and before complete costs only the callback.
func TestStoredResultIsDeliveredWithoutRescan(t *testing.T) {
	r := newRig(t, nil, nil)
	j := r.admit("j1", nil)
	ctx := context.Background()
	es, _ := r.q.Read(ctx, "dead-worker", 1, time.Second)
	tr, err := r.q.Take(ctx, "dead-worker", es[0])
	if err != nil || tr.Status != queue.TakeOK {
		t.Fatal(err, tr)
	}
	stored := `{"format":"entrepot","findings":[{"vulnId":"X","severity":"critical","package":"pkg","title":"Malware detected: X"}]}`
	if ok, err := r.q.Report(ctx, tr.Hold, j.Key, queue.Result{Outcome: queue.OutcomeInfected, Body: stored}); err != nil || !ok {
		t.Fatal(err, ok)
	}
	r.start() // its reaper requeues the job once the lease has lapsed
	eventually(t, "redelivery", 10*time.Second, func() bool { return r.done_(j) == "infected" })
	if r.run.calls.Load() != 0 {
		t.Fatal("the job was scanned again")
	}
	if cb := r.notif.calls(); len(cb) != 1 || cb[0].body != stored {
		t.Fatalf("callbacks = %+v", cb)
	}
}

// Failure handling: a job that keeps killing workers is buried, with an error callback.
func TestPoisonJobIsBuriedWithACallback(t *testing.T) {
	r := newRig(t, func(c *config.Worker) { c.MaxAttempts = 2 }, func(context.Context, pipeline.Job) (pipeline.Result, error) {
		panic("boom")
	})
	r.start()
	j := r.admit("j1", nil)
	eventually(t, "burial", 15*time.Second, func() bool { rec, ok := r.record(j); return ok && rec.State == queue.StateDead })
	eventually(t, "the callback", 5*time.Second, func() bool { return len(r.notif.calls()) == 1 })
	if cb := r.notif.calls()[0]; cb.body != `{"error":"gave up after 2 attempts"}` || cb.token != "TOKEN-j1" {
		t.Fatalf("%+v", cb)
	}
	if r.run.calls.Load() != 2 {
		t.Fatalf("runs = %d", r.run.calls.Load())
	}
	// The panic left no slot held: another job still runs.
	if v := testutil.ToFloat64(r.w.Metrics.JobsRunning); v != 0 {
		t.Fatalf("jobs_running = %v", v)
	}
	if !strings.Contains(r.logs.String(), `"event":"job.buried"`) || !strings.Contains(r.logs.String(), `"event":"job.panic"`) {
		t.Fatalf("logs:\n%s", r.logs.String())
	}
	r.noLeaks()
}

// After an outage the holder renews every job without waiting for the next beat.
func TestRecoveryRenewsHeldJobs(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	r := newRig(t, func(c *config.Worker) { c.Lease = 5 * time.Second }, func(ctx context.Context, j pipeline.Job) (pipeline.Result, error) {
		started <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
		}
		return clean(""), nil
	})
	r.start()
	j := r.admit("j1", nil)
	<-started
	lease := "chiton:lease:" + string(j.Key)
	// The outage let the lease lapse.
	if err := r.admin.Del(context.Background(), lease).Err(); err != nil {
		t.Fatal(err)
	}
	r.w.noteValkey(errors.New("connection refused"))
	if err := r.w.Ready(); err == nil {
		t.Fatal("ready while valkey is down")
	}
	r.w.noteValkey(nil)
	eventually(t, "the lease to be set again", 2*time.Second, func() bool {
		n, _ := r.admin.Exists(context.Background(), lease).Result()
		return n == 1
	})
	if !strings.Contains(r.logs.String(), `"event":"valkey.down"`) || !strings.Contains(r.logs.String(), `"event":"valkey.up"`) {
		t.Fatalf("logs:\n%s", r.logs.String())
	}
	close(release)
	eventually(t, "the job", 5*time.Second, func() bool { return r.done_(j) == "clean" })
}

// Start: stale scratch files go, the engine is waited for.
func TestStart(t *testing.T) {
	r := newRig(t, nil, nil)
	stale := filepath.Join(r.cfg.WorkDir, "job-leftover")
	keep := filepath.Join(r.cfg.WorkDir, "other")
	_ = os.WriteFile(stale, []byte("x"), 0o644)
	_ = os.WriteFile(keep, []byte("x"), 0o644)
	r.w.Engine = &fakeEngine{failFor: 2}
	begin := time.Now()
	if err := r.w.Start(context.Background(), 10*time.Second); err != nil {
		t.Fatal(err)
	}
	if time.Since(begin) < 3500*time.Millisecond { // pinged every 2 seconds
		t.Fatalf("did not wait for the engine: %v", time.Since(begin))
	}
	if _, err := os.Stat(stale); err == nil {
		t.Fatal("a stale job file remains")
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatal("an unrelated file was removed")
	}
	r.w.Engine = &fakeEngine{failFor: 1000}
	if err := r.w.Start(context.Background(), 100*time.Millisecond); err == nil {
		t.Fatal("start succeeded without an engine")
	}
}

func TestReadinessAndDrain(t *testing.T) {
	r := newRig(t, nil, nil)
	if err := r.w.Ready(); err == nil {
		t.Fatal("ready before start")
	}
	r.start()
	eventually(t, "ready", 3*time.Second, func() bool { return r.w.Ready() == nil })

	// A drain annotation stops pulling; running jobs are not affected; removing it resumes.
	ann := r.w.PodAnnotations
	if err := os.WriteFile(ann, []byte(`chitonscan-drain="true"`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	eventually(t, "draining", 2*time.Second, func() bool { return r.w.draining.Load() })
	time.Sleep(300 * time.Millisecond) // a pull that began before the flag may still land
	j := r.admit("drained", nil)
	time.Sleep(600 * time.Millisecond)
	if rec, _ := r.record(j); rec.State != queue.StateQueued {
		t.Fatalf("a draining worker took a job: %+v", rec)
	}
	_ = os.Remove(ann)
	eventually(t, "the job after the drain", 5*time.Second, func() bool { return r.done_(j) != "" })

	// Stopping is not ready.
	r.w.stopping.Store(true)
	if err := r.w.Ready(); err == nil || !strings.Contains(err.Error(), "stopping") {
		t.Fatalf("ready while stopping: %v", err)
	}
	r.w.stopping.Store(false)
}

func TestStatusAndHealth(t *testing.T) {
	r := newRig(t, nil, nil)
	r.start()
	eventually(t, "the status hash", 3*time.Second, func() bool {
		n, _ := r.admin.Exists(context.Background(), "chiton:w:pod-abc123").Result()
		return n == 1
	})
	h, err := r.admin.HGetAll(context.Background(), "chiton:w:pod-abc123").Result()
	if err != nil || h["pod"] != "pod-abc123" || h["slots"] != "2" || h["version"] != "test" || h["sigver"] != "28192" {
		t.Fatalf("%v %v", h, err)
	}
	if ttl, _ := r.admin.PTTL(context.Background(), "chiton:w:pod-abc123").Result(); ttl <= 0 || ttl > queue.WorkerStatusTTL {
		t.Fatalf("ttl %v", ttl)
	}
	// The endpoints.
	hl := obs.NewHealth("worker", "test", r.w.Metrics.Registry)
	r.w.Register(hl)
	mux := http.NewServeMux()
	hl.Register(mux)
	eventually(t, "ready", 3*time.Second, func() bool {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest("GET", "/readyz", nil))
		return rec.Code == 200
	})
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/status", nil))
	for _, want := range []string{`"role":"worker"`, `"signatureVersion":28192`, `"total":2`, `"stopping":false`} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("status lacks %s: %s", want, rec.Body)
		}
	}
	if v := testutil.ToFloat64(r.w.Metrics.ClamdSigVersion); v != 28192 {
		t.Errorf("signature version = %v", v)
	}
}

// End to end: a worker, a real pipeline over a fake clamd, a real fetcher and a real callback.
func TestEndToEnd(t *testing.T) {
	var mu sync.Mutex
	var callbacks []callback
	mux := http.NewServeMux()
	mux.HandleFunc("/clean", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("hello")) })
	mux.HandleFunc("/bad", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(clamdtest.Marker)) })
	mux.HandleFunc("/cb/", func(w http.ResponseWriter, r *http.Request) {
		b := new(bytes.Buffer)
		_, _ = b.ReadFrom(r.Body)
		mu.Lock()
		callbacks = append(callbacks, callback{r.URL.Path, r.Header.Get("Authorization"), b.String()})
		mu.Unlock()
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	r := newRig(t, nil, nil)
	eng, _ := engine.NewClamd(clamdtest.Start(t))
	pl := &pipeline.Pipeline{Cfg: r.cfg, Engine: eng, Fetcher: fetch.NewHTTP(nil, 5*time.Second), Metrics: r.w.Metrics}
	r.w.Runner = pl
	r.w.Engine = eng
	r.w.Notifier = notify.NewHTTP(nil, 4, 5*time.Second)
	r.start()
	mk := func(id, art string) queue.NewJob {
		return r.admit(id, func(j *queue.NewJob) {
			sealed, _ := r.sealer.Seal(j.Key, seal.Credentials{ArtifactURL: srv.URL + art, CallbackURL: srv.URL + "/cb/" + id, Token: "tok-" + id})
			j.Sealed = sealed
		})
	}
	good, bad := mk("good", "/clean"), mk("bad", "/bad")
	eventually(t, "both jobs", 10*time.Second, func() bool { return r.done_(good) != "" && r.done_(bad) != "" })
	if r.done_(good) != "clean" || r.done_(bad) != "infected" {
		t.Fatalf("markers %q %q", r.done_(good), r.done_(bad))
	}
	mu.Lock()
	defer mu.Unlock()
	if len(callbacks) != 2 {
		t.Fatalf("callbacks = %+v", callbacks)
	}
	for _, c := range callbacks {
		switch c.url {
		case "/cb/good":
			if c.token != "Bearer tok-good" || c.body != `{"format":"entrepot","findings":[],"scannerVersion":"ClamAV 1.5.5 / 28192"}` {
				t.Errorf("good: %+v", c)
			}
		case "/cb/bad":
			if !strings.Contains(c.body, `"vulnId":"`+clamdtest.Signature+`"`) || !strings.Contains(c.body, `"severity":"critical"`) {
				t.Errorf("bad: %+v", c)
			}
		default:
			t.Errorf("unexpected callback %+v", c)
		}
	}
	if v := testutil.ToFloat64(r.w.Metrics.JobsFinished.WithLabelValues("infected", "whole", "repo", "npm")); v != 1 {
		t.Errorf("infected = %v", v)
	}
	r.noLeaks()
}

// FR-23: when a slot frees, the next job starts within the refill target (200 ms) while the queue is not empty.
func TestSlotIsRefilledQuickly(t *testing.T) {
	var mu sync.Mutex
	var starts, ends []time.Time
	r := newRig(t, func(c *config.Worker) { c.Slots = 1 }, func(context.Context, pipeline.Job) (pipeline.Result, error) {
		mu.Lock()
		starts = append(starts, time.Now())
		mu.Unlock()
		time.Sleep(50 * time.Millisecond)
		mu.Lock()
		ends = append(ends, time.Now())
		mu.Unlock()
		return clean(""), nil
	})
	r.start()
	var js []queue.NewJob
	for i := 0; i < 8; i++ {
		js = append(js, r.admit(fmt.Sprintf("refill%d", i), nil))
	}
	eventually(t, "all the jobs", 20*time.Second, func() bool {
		for _, j := range js {
			if r.done_(j) == "" {
				return false
			}
		}
		return true
	})
	mu.Lock()
	defer mu.Unlock()
	if len(starts) != 8 {
		t.Fatalf("%d runs", len(starts))
	}
	for i := 1; i < len(starts); i++ {
		if gap := starts[i].Sub(ends[i-1]); gap > 200*time.Millisecond {
			t.Errorf("job %d started %s after the slot was freed", i, gap)
		}
	}
}
