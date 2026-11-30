// Package worker is the pull loop and everything around one job: slots, the
// heartbeat, cancellation, reporting, the callback, the stop sequence and the
// background tasks. The behaviour is specified in the low-level page
// "Ingress and worker processes". The scan itself is the pipeline's.
package worker

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/chitonscan/chitonscan/internal/cache"
	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/engine"
	"github.com/chitonscan/chitonscan/internal/notify"
	"github.com/chitonscan/chitonscan/internal/obs"
	"github.com/chitonscan/chitonscan/internal/pipeline"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/scratch"
	"github.com/chitonscan/chitonscan/internal/seal"
	"github.com/chitonscan/chitonscan/internal/spool"
)

// Why a job was cancelled. The deadline is context.DeadlineExceeded.
var (
	errLeaseLost = errors.New("lease lost")
	errShutdown  = errors.New("shutdown")
)

// Queue is the queue as the worker uses it.
type Queue interface {
	queue.Queue
	Ping(ctx context.Context) error
}

// StatusWriter is implemented by a queue that can store a worker's status.
type StatusWriter interface {
	WriteStatus(ctx context.Context, worker string, fields map[string]any) error
}

// Runner is the scan pipeline.
type Runner interface {
	Run(ctx context.Context, job pipeline.Job) (pipeline.Result, error)
}

// UnpackQueue is the part of the queue that an unpacker alone uses, besides the job calls.
type UnpackQueue interface {
	UnpackBeat(ctx context.Context, unpacker string) error
	UnpackLeave(ctx context.Context, unpacker string) error
	SpoolSetLimit(ctx context.Context, limit int64) error
	SpoolState(ctx context.Context) (limit int64, reserved map[queue.JobKey]int64, err error)
	SpoolFree(ctx context.Context, h *queue.Hold, key queue.JobKey) (bool, error)
	Get(ctx context.Context, key queue.JobKey) (queue.Job, bool, error)
}

// Volume reports the size of a volume.
type Volume interface {
	VolumeBytes(dir string) (free, size int64, err error)
}

// Deps is everything a worker needs. Metrics, Log and the rest default to
// something usable.
type Deps struct {
	Cfg      config.Worker
	ID       string // the pod name, a hyphen and six random hexadecimal characters
	Version  string
	Queue    Queue
	Runner   Runner
	Engine   engine.Engine
	Sealer   seal.Sealer
	Notifier notify.Notifier
	Metrics  *obs.Metrics
	Log      *slog.Logger
	Volume   Volume
	Cache    cache.Cache // optional: the verdict cache, written after a report

	// Spool is where the items of an archive are kept, when there is one. A worker reads bundles from it; an unpacker writes.
	Spool spool.Store
	// Unpacker makes this an unpacker: it takes archives from the unpack streams and runs as many walks as it has processors, and
	// has no engine, no slots to set and no scratch volume. UnpackQueue is the queue's calls that only an unpacker makes.
	Unpacker    bool
	UnpackQueue UnpackQueue

	// PodAnnotations is the file the drain watch reads. Empty uses /etc/podinfo/annotations.
	PodAnnotations string
	// Intervals; zero means the design's: 30s, 10s, 10s and 10s.
	EngineEvery, StatusEvery, ScratchEvery, DrainEvery time.Duration
	// PingEvery is how often Valkey is pinged for readiness and outage detection; zero means 2s.
	PingEvery time.Duration
}

// Worker pulls jobs and runs them.
type Worker struct {
	Deps

	slots    chan struct{} // a token per free slot
	freed    chan struct{} // poked when a slot is released
	stopping atomic.Bool
	draining atomic.Bool
	wg       sync.WaitGroup

	mu         sync.Mutex
	running    map[queue.JobKey]*jobState
	heavyN     int                      // heavy jobs running
	apiN       int                      // direct scans this worker is running
	apiRunning map[string]*atomic.Int32 // direct scans running on this worker, by service account; guarded by mu
	ledger     *scratch.Ledger
	scratchLow atomic.Bool // the volume's real free space is below the floor
	spoolOK    atomic.Bool // an unpacker's last call to the spool succeeded
	engine     engineState
	vk         valkeyState
	workFree   int64
	workSize   int64
	readFail   int

	bg       context.Context // lives until the process exits
	bgCancel context.CancelFunc
	started  time.Time
}

type engineState struct {
	up      bool
	version engine.Version
	have    bool // a version has been read
}

type valkeyState struct {
	up     bool
	lastOK time.Time
	known  bool
}

// New prepares a worker.
func New(d Deps) *Worker {
	if d.Log == nil {
		d.Log = obs.NewLogger(os.Stderr, slog.LevelInfo, config.RoleWorker)
	}
	if d.Metrics == nil {
		d.Metrics = obs.New(obs.Options{Role: config.RoleWorker, Version: d.Version})
	}
	if d.PodAnnotations == "" {
		d.PodAnnotations = "/etc/podinfo/annotations"
	}
	def := func(p *time.Duration, v time.Duration) {
		if *p == 0 {
			*p = v
		}
	}
	def(&d.EngineEvery, 30*time.Second)
	def(&d.StatusEvery, 10*time.Second)
	def(&d.ScratchEvery, 10*time.Second)
	def(&d.DrainEvery, 10*time.Second)
	def(&d.PingEvery, 2*time.Second)
	if d.Unpacker {
		// How many archives an unpacker walks at once is not a setting: it is the processors the pod is allowed, which the runtime sees
		// (it follows the pod's CPU limit).
		d.Cfg.Slots = max(1, runtime.GOMAXPROCS(0))
		d.Cfg.HeavySlots = 0
	}
	w := &Worker{Deps: d, slots: make(chan struct{}, d.Cfg.Slots), freed: make(chan struct{}, 1), running: map[queue.JobKey]*jobState{}}
	for i := 0; i < d.Cfg.Slots; i++ {
		w.slots <- struct{}{}
	}
	w.bg, w.bgCancel = context.WithCancel(context.Background())
	w.Metrics.Slots.Set(float64(d.Cfg.Slots))
	w.Metrics.HeavySlots.Set(float64(d.Cfg.HeavySlots))
	w.ledger = newLedger(d)
	w.Metrics.ScratchTotal.Set(float64(w.ledger.Total()))
	return w
}

// newLedger makes the scratch ledger: the smaller of the configured limit and the volume's size, less 64 MiB. A worker
// with neither (a test) has a ledger no job can fill.
func newLedger(d Deps) *scratch.Ledger {
	total := int64(1) << 60
	if d.Volume != nil {
		if _, size, err := d.Volume.VolumeBytes(d.Cfg.WorkDir); err == nil && size > 0 {
			total = size - config.ScratchMargin
		}
	}
	if lim := d.Cfg.ScratchLimit; lim > 0 && lim-config.ScratchMargin < total {
		total = lim - config.ScratchMargin
	}
	return scratch.New(total)
}

// NewID returns a worker id: the pod name, a hyphen and six random hexadecimal characters.
func NewID(pod string) string { return fmt.Sprintf("%s-%06x", pod, rand.Intn(1<<24)) }

func (w *Worker) log(level slog.Level, event string, args ...any) {
	obs.Event(context.Background(), w.Log, level, event, args...)
}

// Start performs the start-up steps that need the outside: it removes the
// scratch files an earlier process left, and waits for the engine, pinging
// every 2 seconds for up to wait. It returns an error if the engine never
// answers, so the pod restarts.
func (w *Worker) Start(ctx context.Context, wait time.Duration) error {
	w.started = time.Now()
	// Say that this container is the newest in its pod, before waiting for the engine, so that a restart of the
	// pod's container is seen as one even while it is still starting: the reaper tells a pod that is gone from one
	// that restarted by this record.
	w.noteValkey(w.Queue.SetPod(ctx, w.ID))
	for _, pat := range []string{"job-*", "bundle-*", "unpack-*"} {
		stale, _ := filepath.Glob(filepath.Join(w.Cfg.WorkDir, pat))
		for _, f := range stale {
			_ = os.Remove(f)
		}
	}
	if w.Spool != nil {
		// A worker checks that it can read the spool and that its credentials refuse a write; an unpacker, that it can write, read
		// back, list and delete, and that the store expires what nothing removed. A failure is a start failure that names the call.
		if err := w.Spool.Check(ctx, w.Unpacker); err != nil {
			return err
		}
		if w.Unpacker {
			if err := w.UnpackQueue.SpoolSetLimit(ctx, w.Cfg.SpoolLimit); err != nil {
				return fmt.Errorf("the spool ledger: %w", err)
			}
		}
	}
	if w.Unpacker {
		return nil // no engine to wait for
	}
	deadline := time.Now().Add(wait)
	for {
		if err := w.Engine.Ping(ctx); err == nil {
			if err := w.checkEngine(ctx); err == nil {
				return nil
			}
		}
		if !time.Now().Before(deadline) {
			return errors.New("the scan engine did not answer")
		}
		if err := sleep(ctx, 2*time.Second); err != nil {
			return err
		}
	}
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Run starts the background tasks and the pull loop and returns after the stop
// sequence, which begins when ctx is done: report not ready and stop pulling;
// wait for running jobs up to the grace period; cancel the rest with the cause
// shutdown, handing each back with yield; stop the background tasks.
func (w *Worker) Run(ctx context.Context) {
	w.log(slog.LevelInfo, obs.EventProcessStarted, "version", w.Version)
	var tasks sync.WaitGroup
	task := func(every time.Duration, fn func(context.Context)) {
		tasks.Add(1)
		go func() {
			defer tasks.Done()
			t := time.NewTicker(every)
			defer t.Stop()
			for {
				select {
				case <-w.bg.Done():
					return
				case <-t.C:
					fn(w.bg)
				}
			}
		}()
	}
	task(w.PingEvery, w.pingValkey)
	task(w.Cfg.ReapInterval, w.reap)
	task(w.StatusEvery, w.writeStatus)
	if w.Unpacker {
		// An unpacker says it can do work every 10 seconds, while its last call to the spool succeeded and it is not stopping; it
		// removes itself when it starts to stop. Its janitor runs every minute.
		task(10*time.Second, w.beat)
		task(time.Minute, w.janitor)
		w.beat(w.bg)
	} else {
		task(w.EngineEvery, func(c context.Context) { _ = w.checkEngine(c) })
		task(w.ScratchEvery, w.checkScratch)
		task(w.DrainEvery, w.watchDrain)
		w.checkScratch(w.bg)
	}

	w.pull(ctx)

	// Stop. The worker takes no more lane jobs. A job has CHITOND_SHUTDOWN_GRACE to finish, an unpacker's archive
	// CHITOND_UNPACK_GRACE, and the worker exits when nothing is left.
	stopAt := time.Now()
	w.stopping.Store(true)
	grace := w.Cfg.ShutdownGrace
	if w.Unpacker {
		grace = w.Cfg.UnpackGrace
		w.leave()
	}
	// A job still fetching or staging is handed back at once: it has little to lose and a short warning may not
	// leave time for it. A job being scanned carries on.
	w.mu.Lock()
	for _, js := range w.running {
		if !js.scanning.Load() && !w.Unpacker {
			js.stop(errShutdown)
		}
	}
	w.mu.Unlock()
	w.log(slog.LevelInfo, obs.EventProcessStopping, "version", w.Version, "grace", grace.String())
	done := make(chan struct{})
	go func() { w.wg.Wait(); close(done) }()
	tick := time.NewTicker(50 * time.Millisecond)
wait:
	for {
		select {
		case <-done:
			break wait
		case <-tick.C:
		}
		now := time.Now()
		w.mu.Lock()
		for _, js := range w.running {
			// Every job has the grace from the stop, or from its own start if that is later, and is then handed back.
			due := stopAt.Add(grace)
			if t := js.started.Add(grace); t.After(due) {
				due = t
			}
			if !now.Before(due) {
				js.stop(errShutdown)
			}
		}
		w.mu.Unlock()
	}
	tick.Stop()
	w.bgCancel()
	tasks.Wait()
	w.log(slog.LevelInfo, obs.EventProcessStopped, "version", w.Version)
}

func (w *Worker) cancelAll(cause error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, j := range w.running {
		j.stop(cause)
	}
}

// releaseSlot gives a slot back that the caller took from the free ones, as a direct scan does.
func (w *Worker) releaseSlot() {
	w.slots <- struct{}{}
}

// takeFree takes every slot that is free now, after the one the caller already has.
func (w *Worker) takeFree(have int) int {
	free := have
	for {
		select {
		case <-w.slots:
			free++
			continue
		default:
		}
		return free
	}
}

// pull is the pull loop: for every free slot it reads one entry, bundle jobs before lane jobs (the queue's order), and not lane
// jobs at all while the worker is scratch-low. An unpacker reads the unpack streams.
func (w *Worker) pull(ctx context.Context) {
	backoff := time.Second
	for ctx.Err() == nil {
		// A draining worker takes no jobs; it is told by the pod's annotation.
		if w.draining.Load() {
			if sleep(ctx, time.Second) != nil {
				return
			}
			continue
		}
		// While the scan engine is out of reach no work is taken; it is looked for again every second.
		if !w.Unpacker && !w.engineUp() {
			_ = w.checkEngine(ctx)
			if !w.engineUp() {
				if sleep(ctx, time.Second) != nil {
					return
				}
				continue
			}
		}
		// Wait for a free slot, then take every free one.
		select {
		case <-w.slots:
		case <-ctx.Done():
			return
		}
		free := w.takeFree(1)
		var entries []queue.Entry
		var err error
		switch {
		case w.Unpacker:
			entries, err = w.Queue.ReadUnpack(ctx, w.ID, free, w.Cfg.Block)
		case w.scratchLow.Load():
			// No new lane jobs on a scratch-low worker: only bundle jobs, which use no scratch space, wait for work here.
			entries, err = w.Queue.ReadBundles(ctx, w.ID, free, w.Cfg.Block)
		default:
			entries, err = w.Queue.Read(ctx, w.ID, free, w.Cfg.Block)
		}
		for i := len(entries); i < free; i++ {
			w.slots <- struct{}{} // slots with no entry go back
		}
		for _, e := range entries {
			w.wg.Add(1) // entries come back with an error when giving the surplus back failed: run them anyway
			go w.runJob(e)
		}
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			w.noteValkey(err)
			w.mu.Lock()
			w.readFail++
			w.mu.Unlock()
			if sleep(ctx, jitter(backoff)) != nil {
				return
			}
			backoff = min(backoff*2, 30*time.Second)
			continue
		}
		backoff = time.Second
		w.mu.Lock()
		w.readFail = 0
		w.mu.Unlock()
		w.noteValkey(nil)
	}
}

// jitter adds up to a quarter at random.
func jitter(d time.Duration) time.Duration { return d + time.Duration(rand.Int63n(int64(d)/4+1)) }

// signatureVersion is the engine's signature version as last read, 0 when none has been.
func (w *Worker) signatureVersion() int64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.engine.version.Signature
}

// engineUp is whether the engine answered the last time it was asked.
func (w *Worker) engineUp() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.engine.up
}

// engineDown records that the engine could not be reached for a minute while a job was being scanned, so that the
// worker reports not ready and takes no more work until it answers.
func (w *Worker) engineDown() {
	w.mu.Lock()
	was := w.engine.up
	w.engine.up = false
	w.mu.Unlock()
	w.Metrics.ClamdUp.Set(0)
	if was {
		w.log(slog.LevelError, obs.EventEngineDown, "err", "unreachable while scanning")
	}
}

// Ready is the readiness of a worker: Valkey answered a recent ping, the engine
// answered its last version check, a signature set is loaded, reads are not
// failing, and it is not stopping or draining. A stale signature set does not
// fail readiness.
func (w *Worker) Ready() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	switch {
	case w.stopping.Load():
		return errors.New("stopping")
	case !w.vk.up || time.Since(w.vk.lastOK) > 5*time.Second+w.PingEvery:
		return errors.New("valkey is not answering")
	case w.readFail >= 3:
		return errors.New("reads from valkey are failing")
	case w.Unpacker && w.Spool != nil && !w.spoolOK.Load():
		return errors.New("the spool is not answering")
	case !w.Unpacker && (!w.engine.up || !w.engine.have):
		return errors.New("the scan engine is not answering")
	}
	return nil
}

// cacheState is the cache's state for /status: up, down (the breaker is open) or off.
func (w *Worker) cacheState() string {
	switch {
	case w.Cache == nil:
		return "off"
	case w.Cache.Up():
		return "up"
	}
	return "down"
}

// Register adds the worker's readiness and status to the health endpoints.
func (w *Worker) Register(h *obs.Health) {
	h.Ready(obs.Check{Name: "worker", Fn: w.Ready})
	h.Status(func(o map[string]any) {
		w.mu.Lock()
		defer w.mu.Unlock()
		o["valkey"] = map[string]any{"up": w.vk.up, "lastOk": w.vk.lastOK.UTC().Format(time.RFC3339)}
		o["cache"] = map[string]any{"state": w.cacheState()}
		o["engine"] = map[string]any{
			"up": w.engine.up, "version": w.engine.version.Engine, "signatureVersion": w.engine.version.Signature,
			"databaseBuiltAt": w.engine.version.BuiltAt.UTC().Format(time.RFC3339),
		}
		o["slots"] = map[string]any{"total": w.Cfg.Slots, "running": len(w.running), "heavyTotal": w.Cfg.HeavySlots, "heavyRunning": w.heavyN}
		o["spool"] = map[string]any{"configured": w.Spool != nil, "role": w.roleName(), "ok": w.spoolOK.Load()}
		o["limits"] = map[string]any{
			"maxFileBytes": w.Cfg.MaxFileBytes, "chunkSize": w.Cfg.ChunkSize, "chunkOverlap": w.Cfg.ChunkOverlap,
			"maxTotalBytes": w.Cfg.MaxTotalBytes, "onLimit": w.Cfg.OnLimit, "onNotOpened": w.Cfg.OnNotOpened,
		}
		o["workDir"] = map[string]any{"freeBytes": w.workFree, "sizeBytes": w.workSize}
		o["scratch"] = map[string]any{"low": w.scratchLow.Load(), "reservedBytes": w.ledger.Reserved(), "totalBytes": w.ledger.Total(), "floorBytes": w.Cfg.ScratchFloor}
		o["stopping"] = w.stopping.Load()
		o["draining"] = w.draining.Load()
	})
}

// noteValkey records the result of a call to Valkey: the up gauge, the first
// failure and the first success after one are logged, and recovery renews
// every job the worker holds without waiting for the next beat.
func (w *Worker) noteValkey(err error) {
	if err != nil && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) && w.bg.Err() != nil) {
		return
	}
	var recovered, wentDown bool
	w.mu.Lock()
	if err == nil {
		recovered = w.vk.known && !w.vk.up
		w.vk.up, w.vk.lastOK, w.vk.known = true, time.Now(), true
	} else {
		wentDown = !w.vk.known || w.vk.up
		w.vk.up, w.vk.known = false, true
	}
	w.mu.Unlock()
	if err == nil {
		w.Metrics.ValkeyUp.Set(1)
	} else {
		w.Metrics.ValkeyUp.Set(0)
		w.Metrics.ValkeyErrors.WithLabelValues("call").Inc()
	}
	switch {
	case wentDown:
		w.log(slog.LevelError, obs.EventValkeyDown, "err", errText(err))
	case recovered:
		w.log(slog.LevelInfo, obs.EventValkeyUp)
		go w.renewAll()
	}
}

// errText is the text of an error from a client, which never holds a credential.
func errText(err error) string {
	if err == nil {
		return ""
	}
	return strings.TrimSpace(err.Error())
}

// pingValkey is the 2-second probe: it feeds readiness, and detects the
// recovery after which every held job is renewed.
func (w *Worker) pingValkey(ctx context.Context) {
	w.noteValkey(w.Queue.Ping(ctx))
}

// renewAll renews every job the worker holds. An outage longer than the lease
// leaves the leases lapsed, and renew sets each again as long as nobody has
// requeued the job. A job it no longer holds is abandoned.
func (w *Worker) renewAll() {
	w.mu.Lock()
	jobs := make([]*jobState, 0, len(w.running))
	for _, j := range w.running {
		jobs = append(jobs, j)
	}
	w.mu.Unlock()
	for _, j := range jobs {
		j.renew()
	}
}

// checkEngine reads the engine's version, which sets reachability and the
// signature set's version and build time, and logs a change.
func (w *Worker) checkEngine(ctx context.Context) error {
	v, err := w.Engine.Version(ctx)
	w.mu.Lock()
	was, hadVersion, old := w.engine.up, w.engine.have, w.engine.version
	if err == nil {
		w.engine.up, w.engine.have, w.engine.version = true, true, v
	} else {
		w.engine.up = false
	}
	w.mu.Unlock()
	m := w.Metrics
	if err != nil {
		m.ClamdUp.Set(0)
		m.Errors.WithLabelValues(pipeline.StageEngine).Inc()
		if was || !hadVersion {
			w.log(slog.LevelError, obs.EventEngineDown, "err", errText(err))
		}
		return err
	}
	m.ClamdUp.Set(1)
	m.ClamdSigVersion.Set(float64(v.Signature))
	m.ClamdDBBuilt.Set(float64(v.BuiltAt.Unix()))
	if hadVersion && !was {
		w.log(slog.LevelInfo, obs.EventEngineUp)
	}
	if hadVersion && old.Signature != v.Signature {
		w.log(slog.LevelInfo, obs.EventSignaturesChanged, "from", old.Signature, "to", v.Signature, "built_at", v.BuiltAt.UTC().Format(time.RFC3339))
	}
	return nil
}

func (w *Worker) writeStatus(ctx context.Context) {
	sw, ok := w.Queue.(StatusWriter)
	if !ok {
		return
	}
	w.mu.Lock()
	f := map[string]any{
		"pod": w.ID, "started": w.started.UnixMilli(), "version": w.Version, "engine": w.engine.version.Engine,
		"sigver": w.engine.version.Signature, "slots": w.Cfg.Slots, "busy": len(w.running),
		"heavy": w.Cfg.HeavySlots, "heavy_busy": w.heavyN, "role": w.roleName(), "store": w.storeName(),
	}
	if !w.Unpacker {
		// Only a worker reports its scratch space: ingress refuses new jobs when every worker that does is out of it.
		f["scratch"], f["scratch_free"], f["scratch_reserved"] = scratchState(w.scratchLow.Load()), w.workFree, w.ledger.Reserved()
	}
	w.mu.Unlock()
	w.noteValkey(sw.WriteStatus(ctx, w.ID, f))
	w.noteValkey(w.Queue.SetPod(ctx, w.ID))
}

func scratchState(low bool) string {
	if low {
		return "low"
	}
	return "ok"
}

// noteScratch records what the ledger has reserved, for the metric, when a job ends or a reservation changes.
func (w *Worker) noteScratch() { w.Metrics.ScratchReserved.Set(float64(w.ledger.Reserved())) }

// checkScratch reads the scratch volume's real free space. Below CHITOND_SCRATCH_FLOOR the worker is scratch-low: the
// ledger is only accounting, and another process may be using the same disk. It takes no new lane jobs, answers a direct
// scan with 503 and says so in its status; bundle jobs, which use no scratch space, go on. It recovers as soon as the
// free space is back above the floor.
func (w *Worker) checkScratch(ctx context.Context) {
	w.noteScratch()
	if w.Volume == nil {
		return
	}
	free, size, err := w.Volume.VolumeBytes(w.Cfg.WorkDir)
	if err == nil {
		w.mu.Lock()
		w.workFree, w.workSize = free, size
		w.mu.Unlock()
		w.Metrics.WorkDirFree.Set(float64(free))
		w.Metrics.WorkDirSize.Set(float64(size))
		w.Metrics.ScratchFree.Set(float64(free))
		low := free < w.Cfg.ScratchFloor
		if was := w.scratchLow.Swap(low); was != low {
			event := "scratch.recovered"
			level := slog.LevelInfo
			if low {
				event, level = "scratch.low", slog.LevelWarn
			}
			w.log(level, event, "free_bytes", free, "floor_bytes", w.Cfg.ScratchFloor)
		}
		if low {
			w.Metrics.ScratchLow.Set(1)
		} else {
			w.Metrics.ScratchLow.Set(0)
		}
	}
	if w.Cfg.EngineTmpDir != "" {
		if free, _, err := w.Volume.VolumeBytes(w.Cfg.EngineTmpDir); err == nil {
			w.Metrics.EngineTmpFree.Set(float64(free))
		}
	}
}

// watchDrain reads the pod's annotations. While chitonscan-drain="true" is
// present the worker stops pulling and reports draining; running jobs finish.
func (w *Worker) watchDrain(context.Context) {
	b, err := os.ReadFile(w.PodAnnotations)
	if err != nil {
		w.draining.Store(false)
		return
	}
	w.draining.Store(strings.Contains(string(b), `chitonscan-drain="true"`))
}

// reap runs one reaper cycle. A job it buries gets a best-effort error callback.
func (w *Worker) reap(ctx context.Context) {
	st, err := w.Queue.Reap(ctx, w.ID, func(j queue.Job) error {
		w.Metrics.Dead.Inc()
		w.log(slog.LevelError, obs.EventJobBuried, "job", j.JobID, "consumer", j.Consumer, "attempts", j.Attempts, "err", j.Error)
		return w.errorCallback(ctx, j, pipeline.FailedBody(j.Error))
	})
	if err != nil {
		w.noteValkey(err)
	} else if !st.Skipped {
		w.noteValkey(nil)
	}
	w.Metrics.Requeued.Add(float64(st.Requeued))
	w.Metrics.JobsLost.Add(float64(st.Lost))
}

// errorCallback opens a buried job's credentials and sends one error body, once.
func (w *Worker) errorCallback(ctx context.Context, j queue.Job, body string) error {
	c, err := w.Sealer.Open(j.Key, j.Sealed)
	if err != nil {
		return nil // no callback is possible
	}
	_, err = w.Notifier.Deliver(ctx, c.CallbackURL, c.Token, []byte(body))
	return err
}
