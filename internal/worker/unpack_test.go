package worker

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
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

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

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

// unpackRig is a worker with the real pipeline and a fake engine, an archive server, and unpack mode

// unpackRig is a worker with the real pipeline over a fake engine, an archive server, and a spool in memory that it can read: an
// archive above the largest file is handed to an unpacker, which a test starts with startUnpacker.
func unpackRig(t *testing.T, archives map[string][]byte, mods ...func(*config.Worker)) *rig {
	t.Helper()
	r := newRig(t, func(c *config.Worker) {
		c.Slots, c.HeavySlots = 4, 0
		c.MaxFileBytes, c.ChunkSize, c.ChunkOverlap, c.StreamWholeMax, c.StreamChunk = 8<<10, 4<<10, 256, 4<<10, 2<<10
		c.BundleBytes, c.BundleEntries, c.BundleTimeout = 4<<10, 3, time.Minute
		c.Archives, c.ArchiveDepth, c.ArchiveEntries, c.ArchiveSize, c.ArchiveRatio = config.ArchivesOpen, 6, 1000, 1<<20, 1000
		c.SpoolLimit = 64 << 30
		c.JobTimeout = 20 * time.Second
		c.UnpackGrace = 10 * time.Second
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
	eng, err := engine.NewClamd(clamdtest.Start(t))
	if err != nil {
		t.Fatal(err)
	}
	r.spool = spool.NewMemory()
	r.w.Spool = r.spool.ReadOnlyView() // a worker's credentials read and cannot write
	pl := &pipeline.Pipeline{Cfg: r.cfg, Engine: eng, Fetcher: fetch.NewHTTP(nil, 5*time.Second), Metrics: r.w.Metrics}
	r.w.Runner = pl
	r.archiveURL = srv.URL
	return r
}

// startUnpacker starts an unpacker on the same queue and spool as the rig's worker: no engine, and as many walks at once as the test's
// processors. It is stopped when the test ends.
func (r *rig) startUnpacker(id string, mod func(*config.Worker)) (*Worker, context.CancelFunc, chan struct{}) {
	r.t.Helper()
	cfg := r.cfg
	if mod != nil {
		mod(&cfg)
	}
	met := obs.New(obs.Options{Role: "unpacker"})
	pl := &pipeline.Pipeline{Cfg: cfg, Fetcher: fetch.NewHTTP(nil, 5*time.Second), Metrics: met, Spool: r.spool, UQ: r.q, Waivers: r.q}
	u := New(Deps{
		Cfg: cfg, ID: id, Version: "test", Queue: r.q, Runner: pipeline.UnpackRunner{Pipeline: pl}, Sealer: r.sealer, Notifier: r.notif, Metrics: met,
		Log: r.w.Log, Spool: r.spool, Unpacker: true, UnpackQueue: r.q, StatusEvery: time.Hour, PingEvery: 50 * time.Millisecond,
		PodAnnotations: filepath.Join(r.t.TempDir(), "annotations"),
	})
	ctx, cancel := context.WithCancel(context.Background())
	if err := u.Start(ctx, 5*time.Second); err != nil {
		r.t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { u.Run(ctx); close(done) }()
	r.t.Cleanup(func() { cancel(); <-done })
	return u, cancel, done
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

// unpacked is true when the spool holds nothing and nothing is reserved: every archive's items go, and its reservation is given back.
func (r *rig) unpacked() bool {
	_, reserved, err := r.q.SpoolState(context.Background())
	return err == nil && len(r.spool.Names()) == 0 && r.spool.Writes() == 0 && len(reserved) == 0
}

// FR-9: a worker hands an archive over the largest file to an unpacker, which writes its entries to the spool; the workers scan them
// as bundle jobs, streaming from the spool; the result is the archive's one callback, naming the path that only the unpacker knew.
func TestUnpackEndToEnd(t *testing.T) {
	r := unpackRig(t, map[string][]byte{"/bad": archiveOf(t, 12, "lib/payload.bin"), "/good": archiveOf(t, 12)})
	r.start()
	r.startUnpacker("unp-000001", nil)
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
	// Nothing is left: nothing in the spool, no reservation, no bundle stream entries, no aggregates, no unpack stream entry.
	eventually(t, "the spool to be empty", 10*time.Second, r.unpacked)
	for _, s := range []string{"chiton:b:default", "chiton:u:default"} {
		if n, _ := r.admin.XLen(context.Background(), s).Result(); n != 0 {
			t.Fatalf("%s holds %d entries", s, n)
		}
	}
	if keys, _ := r.admin.Keys(context.Background(), "chiton:sub:*").Result(); len(keys) != 0 {
		t.Fatalf("aggregates left: %v", keys)
	}
	if !strings.Contains(r.logs.String(), `"event":"job.handed_over"`) {
		t.Fatalf("the worker did not hand the archive over:\n%s", r.logs.String())
	}
	r.noLeaks()
	if strings.Contains(r.logs.String(), "lib/payload.bin") {
		t.Fatalf("an entry's path was logged:\n%s", r.logs.String())
	}
}

// With no unpacker alive the worker scans an archive itself, inline, and says nothing of a hand-over.
func TestNoUnpackerAliveScansInline(t *testing.T) {
	r := unpackRig(t, map[string][]byte{"/bad": archiveOf(t, 12, "lib/payload.bin")})
	r.start()
	j := r.admitArchive("bad", "/bad")
	eventually(t, "the archive", 30*time.Second, func() bool { return r.done_(j) != "" })
	if got := r.done_(j); got != "infected" {
		t.Fatalf("done = %q\n%s", got, r.logs.String())
	}
	if strings.Contains(r.logs.String(), `"event":"job.handed_over"`) || len(r.spool.Names()) != 0 {
		t.Fatalf("an archive was handed over with no unpacker alive:\n%s", r.logs.String())
	}
	if cb := r.notif.calls(); len(cb) != 1 || !strings.Contains(cb[0].body, `"package":"pkg!lib/payload.bin"`) {
		t.Fatalf("callbacks = %+v", cb)
	}
}

// An unpacker whose spool is out of reach leaves the set of unpackers and reports not ready, so a worker scans archives itself; it
// comes back when the spool answers.
func TestUnpackerLeavesWhenTheSpoolIsDown(t *testing.T) {
	r := unpackRig(t, nil)
	u, _, _ := r.startUnpacker("unp-000002", nil)
	live := func() int64 {
		n, _ := r.admin.ZCount(context.Background(), "chiton:unp", "-inf", "+inf").Result()
		return n
	}
	eventually(t, "the unpacker to be in the set", 5*time.Second, func() bool { return live() == 1 })
	r.spool.Down = true
	u.beat(context.Background())
	if live() != 0 || u.Ready() == nil {
		t.Fatalf("an unpacker with no spool: %d in the set, ready %v", live(), u.Ready())
	}
	r.spool.Down = false
	u.beat(context.Background())
	if live() != 1 {
		t.Fatalf("the unpacker did not come back: %d", live())
	}
}

// A bundle whose item is not the bytes the unpacker wrote fails, and nothing found in those bytes is reported: the archive ends
// failed, never clean and never infected.
func TestBundleWithABadChecksumFailsAndReportsNothing(t *testing.T) {
	r := unpackRig(t, map[string][]byte{"/bad": archiveOf(t, 12, "lib/payload.bin")})
	var tampered atomic.Int32
	r.spool.Tamper = func(name string, data []byte) []byte {
		if !strings.HasSuffix(name, "/a") && len(data) > 0 {
			tampered.Add(1)
			// The last byte is padding after the tar's end: the scan reads the detection first, and the hash is then wrong.
			data = bytes.Clone(data)
			data[len(data)-1] ^= 0xff
		}
		return data
	}
	r.start()
	r.startUnpacker("unp-000003", nil)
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
	eventually(t, "the spool to be empty", 10*time.Second, r.unpacked)
}

// The janitor removes what an unpacker that was lost left behind: items and writes of jobs whose record is gone or whose epoch is not
// the record's, and the reservation of a job that is gone; it leaves the items of an archive that is live.
func TestJanitor(t *testing.T) {
	r := unpackRig(t, nil)
	u, _, _ := r.startUnpacker("unp-000004", nil)
	ctx := context.Background()

	// A live archive, held by the unpacker at epoch 1 (the worker's take was epoch 1 and the unpacker's is 2).
	j := r.admit("live", nil)
	wt, err := r.q.Take(ctx, "pod-w-000001", queue.Entry{})
	_ = wt
	_ = err
	_ = j
	put := func(name string, data string) {
		w, _ := r.spool.Put(ctx, name)
		_, _ = w.Write([]byte(data))
		_, _ = w.Commit(ctx)
	}
	put("gone-job/1/0", "x")                // the job has no record
	put(string(j.Key)+"/9/0", "x")          // an epoch that is not the record's
	put(string(j.Key)+"/0/0", "live items") // the record's epoch (0, as the job has not been taken)
	if w, err := r.spool.Put(ctx, "gone-job/1/1"); err == nil {
		_, _ = w.Write([]byte("half")) // a write begun and never completed
	}
	_ = r.admin.HSet(ctx, "chiton:spool", "r:ghost-job", 1000).Err()
	u.janitor(ctx)
	names := r.spool.Names()
	if len(names) != 1 || names[0] != string(j.Key)+"/0/0" {
		t.Fatalf("items after the janitor: %v", names)
	}
	if r.spool.Writes() != 0 {
		t.Fatalf("writes in progress after the janitor: %d", r.spool.Writes())
	}
	if _, reserved, _ := r.q.SpoolState(ctx); len(reserved) != 0 {
		t.Fatalf("reservations after the janitor: %v", reserved)
	}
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

// A stopping worker takes no more lane jobs, but an unpacker is given time to finish its archive, and
// the worker keeps taking the archive's bundle jobs meanwhile.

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

// The engine cannot be reached for a minute: the job is handed back without an attempt counted, the
// worker takes no more work and reports not ready, and the job finishes when the engine is back.
func TestEngineUnreachableHandsTheJobBack(t *testing.T) {
	r := unpackRig(t, map[string][]byte{"/small": []byte("hello")})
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
	r := unpackRig(t, nil, func(c *config.Worker) { c.ShutdownGrace = time.Minute })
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

// An unpacker that is lost mid-walk does not make its successor scan again what was scanned: the results
// are kept across attempts, and only the unfinished bundles reach the engine.

// FR-30 through a worker and a real Valkey: a rejected password-protected archive leaves a note for the approval console;
// once an approver has accepted those bytes for the consumer, the same archive is passed on, logged and counted, and
// the verdict is not cached.
func TestWaiverEndToEnd(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.CreateRaw(&zip.FileHeader{Name: "secret.txt", Method: zip.Store, Flags: 1, CompressedSize64: 4, UncompressedSize64: 4})
	_, _ = w.Write([]byte("abcd"))
	_ = zw.Close()
	data := buf.Bytes()
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])

	r := unpackRig(t, map[string][]byte{"/enc": data}, func(c *config.Worker) {
		c.Waivers, c.WaiverMaxDays = true, 30
		c.MaxFileBytes = 1 << 20
		c.StreamWholeMax = 512 << 10
	})
	r.w.Runner.(*pipeline.Pipeline).Waivers = r.q
	r.start()
	ctx := context.Background()

	j := r.admitArchive("first", "/enc")
	eventually(t, "the rejection", 20*time.Second, func() bool { return r.done_(j) == "rejected" })
	note, err := r.admin.HGetAll(ctx, "chitonr:c:"+digest).Result()
	if err != nil || note["name"] != "pkg" || note["repository"] != "repo" || note["version"] != "1.0" || note["seen"] != "1" || note["at"] == "" {
		t.Fatalf("the rejection record: %v, %v", note, err)
	}
	if ttl, _ := r.admin.PTTL(ctx, "chitonr:c:"+digest).Result(); ttl < 13*24*time.Hour || ttl > 14*24*time.Hour {
		t.Fatalf("the record's lifetime is %s", ttl)
	}
	if cb := r.notif.calls(); len(cb) != 1 || !strings.Contains(cb[0].body, "ChitonScan.EncryptedArchive\"") {
		t.Fatalf("callbacks = %+v", cb)
	}

	// An approver accepts these bytes for this consumer, as the console would write it.
	now := time.Now()
	err = r.admin.HSet(ctx, "chitonw:c:"+digest, "ref", "SEC-9", "reason", "a vendor", "ack", "v1", "by", "approver@example.com",
		"at", now.Unix(), "expires", now.Add(48*time.Hour).Unix()).Err()
	if err != nil {
		t.Fatal(err)
	}
	k := r.admitArchive("second", "/enc")
	eventually(t, "the acceptance", 20*time.Second, func() bool { return r.done_(k) == "clean" })
	cb := r.notif.calls()
	if len(cb) != 2 || !strings.Contains(cb[1].body, `"vulnId":"ChitonScan.EncryptedArchiveAccepted"`) || !strings.Contains(cb[1].body, "exception SEC-9") {
		t.Fatalf("callbacks = %+v", cb)
	}
	if v := testutil.ToFloat64(r.w.Metrics.WaiversUsed.WithLabelValues("c")); v != 1 {
		t.Fatalf("waivers_used = %v", v)
	}
	logs := r.logs.String()
	if !strings.Contains(logs, `"event":"waiver.used"`) || !strings.Contains(logs, "SEC-9") || strings.Contains(logs, "a vendor") || strings.Contains(logs, "secret.txt") {
		t.Fatalf("logs:\n%s", logs)
	}
	// A rejection that is accepted afterwards leaves its note to expire: nothing refreshes it.
	if n, _ := r.admin.HGet(ctx, "chitonr:c:"+digest, "seen").Result(); n != "1" {
		t.Fatalf("seen = %q", n)
	}
}

// slowWorker makes the rig's scans take a while, so that an archive is still being scanned when a test stops the unpacker, and counts them.
func (r *rig) slowWorker(delay time.Duration) *flaky {
	pl := r.w.Runner.(*pipeline.Pipeline)
	eng := &flaky{Engine: slowEngine{Engine: pl.Engine, delay: delay}}
	pl.Engine = eng
	return eng
}

// An unpacker that is stopped leaves the set of unpackers at once, lets its archives finish within the unpack grace, and, while it
// does, the workers keep scanning their bundles: the archive ends with its one callback, and the spool and the ledger are empty.
func TestUnpackerFinishesDuringStop(t *testing.T) {
	r := unpackRig(t, map[string][]byte{"/a": archiveOf(t, 24)}, func(c *config.Worker) { c.UnpackGrace = 20 * time.Second })
	r.slowWorker(50 * time.Millisecond)
	r.start()
	_, stop, done := r.startUnpacker("unp-000005", nil)
	a := r.admitArchive("a", "/a")
	eventually(t, "bundles to be queued", 10*time.Second, func() bool {
		n, _ := r.admin.XLen(context.Background(), "chiton:b:default").Result()
		return n > 0
	})
	stop() // SIGTERM
	eventually(t, "the archive to finish while the unpacker stops", 40*time.Second, func() bool { return r.done_(a) != "" })
	if got := r.done_(a); got != "clean" {
		t.Fatalf("the archive ended %q\n%s", got, r.logs.String())
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the unpacker did not exit when it was done")
	}
	if n, _ := r.admin.ZCount(context.Background(), "chiton:unp", "-inf", "+inf").Result(); n != 0 {
		t.Fatalf("a stopped unpacker is still in the set: %d", n)
	}
	if !r.unpacked() {
		t.Fatalf("items %v left", r.spool.Names())
	}
}

// An archive that outlasts the unpack grace is handed back, with no attempt counted, and its items are deleted; the next unpacker
// takes it from the unpack stream, finds the bundles that were scanned already, and the archive ends clean.
func TestUnpackerOverrunsItsGraceAndASuccessorFinishes(t *testing.T) {
	const entries = 45 // each of the 3 KiB entries is a bundle of its own at the bundle size of this rig
	r := unpackRig(t, map[string][]byte{"/a": archiveOf(t, entries)}, func(c *config.Worker) {
		c.UnpackGrace = 300 * time.Millisecond
		c.ShutdownGrace = 200 * time.Millisecond
		c.Cache.CleanReuse = time.Hour
	})
	eng := r.slowWorker(60 * time.Millisecond)
	r.start()
	_, stop, done := r.startUnpacker("unp-000006", nil)
	a := r.admitArchive("a", "/a")
	eventually(t, "some bundles to be scanned", 30*time.Second, func() bool {
		return testutil.ToFloat64(r.w.Metrics.BundlesTotal.WithLabelValues("clean")) >= 4
	})
	stop()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("the unpacker did not exit")
	}
	if got := r.done_(a); got != "" {
		t.Fatalf("the archive finished at once (%q): the test needs it to be interrupted", got)
	}
	rec, ok := r.record(a)
	if !ok || rec.State != queue.StateQueued || rec.Stage != "unpack" || rec.Attempts != 0 || rec.Yields != 1 {
		t.Fatalf("the archive was not handed back to the unpack stream: %+v %v", rec, ok)
	}
	eventually(t, "the spool to be empty", 10*time.Second, r.unpacked)
	scansBefore := eng.scans.Load()
	doneBefore := int(testutil.ToFloat64(r.w.Metrics.BundlesTotal.WithLabelValues("clean")))

	if keys, _ := r.admin.Keys(context.Background(), "chiton:bd:*").Result(); len(keys) == 0 {
		t.Fatal("no results were kept across the attempts")
	} else if h, _ := r.admin.HGetAll(context.Background(), keys[0]).Result(); len(h) < 5 {
		t.Fatalf("kept results: %d", len(h))
	}
	u2, _, _ := r.startUnpacker("unp-000007", func(c *config.Worker) { c.UnpackGrace = 20 * time.Second })
	eventually(t, "the archive", 60*time.Second, func() bool { return r.done_(a) != "" })
	if n := testutil.ToFloat64(u2.Metrics.BundlesReused); n < float64(doneBefore)-4 {
		t.Fatalf("the second unpacker reused %v bundles, %d had been scanned", n, doneBefore)
	}
	if got := r.done_(a); got != "clean" {
		t.Fatalf("the archive ended %q\n%s", got, r.logs.String())
	}
	// What was scanned is not scanned again: the engine saw about one scan per bundle in all, not the bundles of two walks.
	total := eng.scans.Load()
	if total > int64(entries)+int64(doneBefore)/2 || total-scansBefore > int64(entries-doneBefore)+8 {
		t.Fatalf("scans: %d before the restart, %d in all; %d bundles were finished before it", scansBefore, total, doneBefore)
	}
	if cb := r.notif.calls(); len(cb) != 1 {
		t.Fatalf("callbacks = %+v", cb)
	}
	eventually(t, "the spool to be empty", 10*time.Second, r.unpacked)
}
