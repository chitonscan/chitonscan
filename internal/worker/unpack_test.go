package worker

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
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
	"github.com/chitonscan/chitonscan/internal/obs"
	"github.com/chitonscan/chitonscan/internal/pipeline"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/seal"
	"github.com/chitonscan/chitonscan/internal/spool"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func tarOf(t *testing.T, names []string, data [][]byte) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for i, n := range names {
		if err := tw.WriteHeader(&tar.Header{Name: n, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(data[i]))}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write(data[i])
	}
	_ = tw.Close()
	return b.Bytes()
}

func filler(n int, seed int64) []byte {
	b := make([]byte, n)
	rand.New(rand.NewSource(seed)).Read(b)
	return b
}

// archiveRig is a worker with the real pipeline over a fake engine, an archive server, and a spool in memory: an archive above the
// largest file is fanned out over the workers.
func archiveRig(t *testing.T, archives map[string][]byte, mods ...func(*config.Worker)) *rig {
	t.Helper()
	r := newRig(t, func(c *config.Worker) {
		c.Slots = 4
		c.MaxFileBytes, c.ChunkSize, c.ChunkOverlap, c.StreamWholeMax, c.StreamChunk = 8<<10, 4<<10, 256, 4<<10, 2<<10
		c.BundleBytes, c.BundleEntries, c.BundleTimeout = 4<<10, 3, time.Minute
		c.Archives, c.ArchiveDepth, c.ArchiveEntries, c.ArchiveSize, c.ArchiveRatio = config.ArchivesOpen, 6, 1000, 1<<20, 1000
		c.FanoutMax = 4
		c.JobTimeout = 20 * time.Second
		for _, m := range mods {
			m(c)
		}
	}, nil)
	mux := http.NewServeMux()
	for p, body := range archives {
		body := body
		mux.HandleFunc(p, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) })
	}
	r.archiveMux = mux
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	r.archiveURL = srv.URL
	r.spool = spool.NewMemory()
	r.w.Runner, r.w.Spool = r.pipeline(r.w.Metrics), r.spool
	return r
}

// pipeline is a real pipeline over a fake engine, with the rig's spool and queue.
func (r *rig) pipeline(m *obs.Metrics) *pipeline.Pipeline {
	r.t.Helper()
	eng, err := engine.NewClamd(clamdtest.Start(r.t))
	if err != nil {
		r.t.Fatal(err)
	}
	return &pipeline.Pipeline{Cfg: r.cfg, Engine: eng, Fetcher: fetch.NewHTTP(nil, 5*time.Second), Metrics: m, Spool: r.spool, FQ: r.q}
}

// another starts a second worker on the same queue and spool. It is stopped when the test ends.
func (r *rig) another(id string) (*Worker, context.CancelFunc, chan struct{}) {
	r.t.Helper()
	met := obs.New(obs.Options{Role: "worker"})
	w := New(Deps{
		Cfg: r.cfg, ID: id, Version: "test", Queue: r.q, Runner: r.pipeline(met), Engine: &fakeEngine{}, Sealer: r.sealer, Notifier: r.notif,
		Metrics: met, Log: r.w.Log, Spool: r.spool, StatusEvery: time.Hour, PingEvery: 50 * time.Millisecond, ScratchEvery: time.Hour,
		PodAnnotations: filepath.Join(r.t.TempDir(), "annotations"),
	})
	ctx, cancel := context.WithCancel(context.Background())
	if err := w.Start(ctx, 5*time.Second); err != nil {
		r.t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { w.Run(ctx); close(done) }()
	r.t.Cleanup(func() { cancel(); <-done })
	return w, cancel, done
}

// admitArchive admits a job whose artefact is the archive served at path.
func (r *rig) admitArchive(id, path string) queue.NewJob {
	r.t.Helper()
	return r.admit(id, func(j *queue.NewJob) {
		sealed, err := r.sealer.Seal(j.Key, seal.Credentials{ArtifactURL: r.archiveURL + path, CallbackURL: "https://c.example/cb/" + id, Token: "TOKEN-" + id})
		if err != nil {
			r.t.Fatal(err)
		}
		j.Sealed = sealed
	})
}

func archiveOf(t *testing.T, n int, extra ...string) []byte {
	var names []string
	var data [][]byte
	for i := 0; i < n; i++ {
		names = append(names, fmt.Sprintf("dir/f%d", i))
		data = append(data, filler(3<<10, int64(i+1)))
	}
	for _, e := range extra {
		names = append(names, e)
		data = append(data, []byte("pad "+clamdtest.Marker+" pad"))
	}
	return tarOf(t, names, data)
}

// cleared is true when nothing of the archives fanned out is left: no item or write in the spool, no aggregate, no place taken, and
// no entry in the bundle stream.
func (r *rig) cleared() bool {
	ctx := context.Background()
	subs, _ := r.admin.Keys(ctx, "chiton:sub:*").Result()
	fan, _ := r.admin.ZCard(ctx, "chiton:fan").Result()
	bs, _ := r.admin.XLen(ctx, "chiton:b").Result()
	return len(r.spool.Names()) == 0 && r.spool.Writes() == 0 && len(subs) == 0 && fan == 0 && bs == 0
}

// FR-9: the worker that takes an archive above the largest file walks it into the spool and lets it go; the workers scan its
// entries as bundle jobs, streaming from the spool; the last of them queues the archive to be finished, and the result is its one
// callback, naming the path that the walk wrote beside the bundle.
func TestFanoutEndToEnd(t *testing.T) {
	r := archiveRig(t, map[string][]byte{"/bad": archiveOf(t, 12, "lib/payload.bin"), "/good": archiveOf(t, 12)})
	r.start()
	bad := r.admitArchive("bad", "/bad")
	eventually(t, "the infected archive", 30*time.Second, func() bool { return r.done_(bad) != "" })
	if got := r.done_(bad); got != "infected" {
		t.Fatalf("done = %q\n%s", got, r.logs.String())
	}
	cb := r.notif.calls()
	if len(cb) != 1 || cb[0].url != "https://c.example/cb/bad" || !strings.Contains(cb[0].body, `"package":"pkg!lib/payload.bin"`) {
		t.Fatalf("callbacks = %+v", cb)
	}
	good := r.admitArchive("good", "/good")
	eventually(t, "the clean archive", 30*time.Second, func() bool { return r.done_(good) != "" })
	if got := r.done_(good); got != "clean" {
		t.Fatalf("done = %q\n%s", got, r.logs.String())
	}
	if n := testutil.ToFloat64(r.w.Metrics.BundlesTotal.WithLabelValues("clean")); n < 3 {
		t.Fatalf("bundles that ended clean = %v", n)
	}
	eventually(t, "nothing left of the archives", 10*time.Second, r.cleared)
	if !strings.Contains(r.logs.String(), `"event":"job.fanned"`) {
		t.Fatalf("the worker did not fan the archive out:\n%s", r.logs.String())
	}
	r.noLeaks()
	if strings.Contains(r.logs.String(), "lib/payload.bin") {
		t.Fatalf("an entry's path was logged:\n%s", r.logs.String())
	}
}

// With no spool, or a spool that does not answer, the worker scans an archive itself, inline.
func TestNoSpoolScansInline(t *testing.T) {
	for name, down := range map[string]bool{"no spool": false, "spool down": true} {
		t.Run(name, func(t *testing.T) {
			r := archiveRig(t, map[string][]byte{"/bad": archiveOf(t, 12, "lib/payload.bin")})
			if !down {
				r.w.Spool = nil
			}
			r.start()
			if down {
				r.spool.Down = true // after the start, whose check needs it
				r.w.checkSpool(context.Background())
			}
			j := r.admitArchive("bad", "/bad")
			eventually(t, "the archive", 30*time.Second, func() bool { return r.done_(j) != "" })
			if got := r.done_(j); got != "infected" {
				t.Fatalf("done = %q\n%s", got, r.logs.String())
			}
			if strings.Contains(r.logs.String(), `"event":"job.fanned"`) || len(r.spool.Names()) != 0 {
				t.Fatalf("an archive was fanned out:\n%s", r.logs.String())
			}
			if cb := r.notif.calls(); len(cb) != 1 || !strings.Contains(cb[0].body, `"package":"pkg!lib/payload.bin"`) {
				t.Fatalf("callbacks = %+v", cb)
			}
		})
	}
}

// A spool that stops answering is seen within one check, and seen again when it answers.
func TestSpoolHealth(t *testing.T) {
	r := archiveRig(t, nil)
	r.start()
	if !r.w.spoolOK.Load() || r.w.storeName() != "memory" {
		t.Fatalf("a spool that answers: %v %q", r.w.spoolOK.Load(), r.w.storeName())
	}
	r.spool.Down = true
	r.w.checkSpool(context.Background())
	if r.w.spoolOK.Load() || r.w.storeName() != "down" || r.w.Ready() != nil {
		t.Fatalf("a spool that does not answer: ok %v, store %q, ready %v", r.w.spoolOK.Load(), r.w.storeName(), r.w.Ready())
	}
	r.spool.Down = false
	r.w.checkSpool(context.Background())
	if !r.w.spoolOK.Load() {
		t.Fatal("the spool did not come back")
	}
}

// A bundle whose item is not the bytes the walk wrote fails, and nothing found in those bytes is reported: the archive ends
// failed, never clean and never infected.
func TestBundleWithABadChecksumFailsAndReportsNothing(t *testing.T) {
	r := archiveRig(t, map[string][]byte{"/bad": archiveOf(t, 12, "lib/payload.bin")})
	var tampered atomic.Int32
	r.spool.Tamper = func(name string, data []byte) []byte {
		if !strings.HasSuffix(name, ".p") && len(data) > 0 {
			tampered.Add(1)
			// The last byte is padding after the tar's end: the scan reads the detection first, and the hash is then wrong.
			data = bytes.Clone(data)
			data[len(data)-1] ^= 0xff
		}
		return data
	}
	r.start()
	j := r.admitArchive("bad", "/bad")
	eventually(t, "the archive to end", 60*time.Second, func() bool { return r.done_(j) != "" })
	if tampered.Load() == 0 {
		t.Fatal("no item was read")
	}
	cb := r.notif.calls()
	if r.done_(j) != "failed" || len(cb) != 1 || strings.Contains(cb[0].body, "payload.bin") {
		t.Fatalf("outcome %q, callbacks %+v: a bundle that fails its checksum reports nothing found in it", r.done_(j), cb)
	}
	if n := testutil.ToFloat64(r.w.Metrics.BundlesTotal.WithLabelValues("failed")); n < 1 {
		t.Fatalf("bundles that ended failed = %v", n)
	}
	eventually(t, "nothing left of the archive", 10*time.Second, r.cleared)
}

// The walking worker stops part way: it hands the archive back, the bundles it queued go on being scanned, and the next worker
// resumes the walk from the last bundle queued, writing none of those again. The archive ends with its one callback.
func TestAWalkIsResumed(t *testing.T) {
	data := archiveOf(t, 60, "lib/payload.bin")
	r := archiveRig(t, nil, func(c *config.Worker) { c.ShutdownGrace = 100 * time.Millisecond })
	var slow atomic.Bool
	slow.Store(true)
	r.archiveMux.HandleFunc("/a", func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Length", fmt.Sprint(len(data)))
		for off := 0; off < len(data); off += 4 << 10 {
			_, _ = w.Write(data[off:min(off+4<<10, len(data))])
			w.(http.Flusher).Flush()
			if slow.Load() {
				select {
				case <-time.After(50 * time.Millisecond):
				case <-req.Context().Done():
					return
				}
			}
		}
	})
	var puts, watch atomic.Int32
	var bundle0 atomic.Value
	bundle0.Store("")
	r.spool.Fail = func(op, name string) error {
		if watch.Load() == 1 && op == "put" && name == bundle0.Load().(string) {
			puts.Add(1) // bundle 0, written again
		}
		return nil
	}
	r.start()
	j := r.admitArchive("a", "/a")
	eventually(t, "some bundles to be queued", 20*time.Second, func() bool {
		n, _ := r.admin.HGet(context.Background(), "chiton:sub:"+string(j.Key), "queued").Int()
		return n >= 5
	})
	gen, _ := r.admin.HGet(context.Background(), "chiton:sub:"+string(j.Key), "gen").Result()
	bundle0.Store(string(j.Key) + "/" + gen + "/0")
	watch.Store(1)
	r.stop() // the walk is handed back at once
	if rec, ok := r.record(j); !ok || rec.State != queue.StateQueued || rec.Attempts != 0 {
		t.Fatalf("the archive was not handed back: %+v %v", rec, ok)
	}
	slow.Store(false)
	w2, _, _ := r.another("pod-b-000002")
	eventually(t, "the archive", 60*time.Second, func() bool { return r.done_(j) != "" })
	if got := r.done_(j); got != "infected" {
		t.Fatalf("the archive ended %q\n%s", got, r.logs.String())
	}
	if n := testutil.ToFloat64(w2.Metrics.WalksResumed.WithLabelValues("resumed")); n != 1 {
		t.Fatalf("walks resumed = %v\n%s", n, r.logs.String())
	}
	if puts.Load() != 0 {
		t.Fatal("a resumed walk wrote a bundle that was already queued")
	}
	if cb := r.notif.calls(); len(cb) != 1 || !strings.Contains(cb[0].body, `"package":"pkg!lib/payload.bin"`) {
		t.Fatalf("callbacks = %+v", cb)
	}
	eventually(t, "nothing left of the archive", 10*time.Second, r.cleared)
}

// slowEngine delays every scan, so that an archive takes a while.
type slowEngine struct {
	engine.Engine
	delay time.Duration
}

func (s slowEngine) ScanPath(ctx context.Context, p string) (engine.Reply, error) {
	select {
	case <-time.After(s.delay):
	case <-ctx.Done():
		return engine.Reply{}, ctx.Err()
	}
	return s.Engine.ScanPath(ctx, p)
}

func (s slowEngine) ScanStream(ctx context.Context, r io.Reader) (engine.Reply, error) {
	select {
	case <-time.After(s.delay):
	case <-ctx.Done():
		return engine.Reply{}, ctx.Err()
	}
	return s.Engine.ScanStream(ctx, r)
}

// flaky is an engine that can be made unreachable.
type flaky struct {
	engine.Engine
	down  atomic.Bool
	scans atomic.Int64
}

var errEngineGone = errors.New("connection refused")

func (f *flaky) Ping(ctx context.Context) error {
	if f.down.Load() {
		return errEngineGone
	}
	return f.Engine.Ping(ctx)
}

func (f *flaky) Version(ctx context.Context) (engine.Version, error) {
	if f.down.Load() {
		return engine.Version{}, errEngineGone
	}
	return f.Engine.Version(ctx)
}

func (f *flaky) ScanStream(ctx context.Context, r io.Reader) (engine.Reply, error) {
	f.scans.Add(1)
	if f.down.Load() {
		return engine.Reply{}, errEngineGone
	}
	return f.Engine.ScanStream(ctx, r)
}

func (f *flaky) ScanPath(ctx context.Context, p string) (engine.Reply, error) {
	f.scans.Add(1)
	if f.down.Load() {
		return engine.Reply{}, errEngineGone
	}
	return f.Engine.ScanPath(ctx, p)
}

// stepClock is a clock that a sleep moves on, so that a wait of a minute takes no time.
type stepClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *stepClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *stepClock) sleep(ctx context.Context, d time.Duration) error {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
	return ctx.Err()
}

// The engine cannot be reached for a minute: the job is handed back without an attempt counted, the
// worker takes no more work and reports not ready, and the job finishes when the engine is back.
func TestEngineUnreachableHandsTheJobBack(t *testing.T) {
	r := archiveRig(t, map[string][]byte{"/small": []byte("hello")})
	pl := r.w.Runner.(*pipeline.Pipeline)
	eng := &flaky{Engine: pl.Engine}
	clk := &stepClock{t: time.Unix(1_700_000_000, 0)}
	pl.Engine, pl.Now, pl.Sleep = eng, clk.now, clk.sleep
	r.w.Engine = eng // the worker's own check of the engine fails too
	r.start()
	eng.down.Store(true) // after the start, which waits for the engine
	j := r.admitArchive("j", "/small")
	eventually(t, "the job to be handed back", 20*time.Second, func() bool {
		return testutil.ToFloat64(r.w.Metrics.JobsYielded.WithLabelValues("requeued")) >= 1
	})
	eventually(t, "not ready", 5*time.Second, func() bool { return r.w.Ready() != nil })
	// Once the engine is known to be down the job waits in the queue, and no hand-back has counted an attempt (a read that was
	// already under way when the engine was found down may take it once more, and hand it back again).
	eventually(t, "the job to wait in the queue", 10*time.Second, func() bool {
		rec, ok := r.record(j)
		return ok && rec.State == queue.StateQueued && rec.Attempts == 0 && rec.Yields >= 1
	})
	// While the engine is out of reach nothing more is taken.
	before := eng.scans.Load()
	time.Sleep(700 * time.Millisecond)
	if after := eng.scans.Load(); after != before {
		t.Fatalf("a job was taken while the engine was down: %d scans became %d", before, after)
	}
	if got := r.done_(j); got != "" {
		t.Fatalf("the job ended %q while the engine was down", got)
	}
	eng.down.Store(false)
	eventually(t, "the job after the engine returned", 20*time.Second, func() bool { return r.done_(j) == "clean" })
	if cb := r.notif.calls(); len(cb) != 1 || strings.Contains(cb[0].body, "unavailable") {
		t.Fatalf("callbacks = %+v", cb)
	}
}

// A stop with a short warning: a job still fetching is handed back at once, without waiting for its grace.
func TestStopHandsBackAJobStillFetching(t *testing.T) {
	r := archiveRig(t, nil, func(c *config.Worker) { c.ShutdownGrace = time.Minute })
	hit := make(chan struct{}, 1)
	release := make(chan struct{})
	r.archiveMux.HandleFunc("/slow", func(w http.ResponseWriter, req *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		hit <- struct{}{}
		select {
		case <-release:
		case <-req.Context().Done():
		}
	})
	defer close(release)
	r.start()
	j := r.admitArchive("slow", "/slow")
	<-hit
	t0 := time.Now()
	r.cancel() // SIGTERM
	select {
	case <-r.done:
	case <-time.After(10 * time.Second):
		t.Fatal("the worker waited for a job that was still fetching")
	}
	if time.Since(t0) > 5*time.Second {
		t.Fatalf("the stop took %s", time.Since(t0))
	}
	rec, ok := r.record(j)
	if !ok || rec.State != queue.StateQueued || rec.Attempts != 0 || rec.Yields != 1 {
		t.Fatalf("the job was not handed back: %+v %v", rec, ok)
	}
}
