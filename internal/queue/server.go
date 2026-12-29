package queue

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hibiken/asynq"
	"github.com/redis/go-redis/v9"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/obs"
)

// Handlers are the stage functions the worker gives the server. A stage never sees task ids, queue names, retry counts
// or asynq's types; it is cancelled once its scan is decided.
type Handlers struct {
	Prepare  func(ctx context.Context, job *Job) error
	Scan     func(ctx context.Context, job *Job, emit func(Part) error) error
	Part     func(ctx context.Context, job *Job, p Part) (PartResult, error)
	Finish   func(ctx context.Context, job *Job) error
	Place    func(ctx context.Context, scanID string, payload json.RawMessage) error
	Callback func(ctx context.Context, scanID string, payload json.RawMessage) error
	Periodic map[string]func(ctx context.Context) error // lost, retention, storage

	// Giving up, for the two stages whose consequence is the worker's (see the system design).
	FinishGaveUp func(ctx context.Context, job *Job) error
	PlaceGaveUp  func(ctx context.Context, scanID string, payload json.RawMessage) error
}

// ErrNotYet is returned by a handler that cannot go on yet: a dependency it needs is down, or the worker is stopping.
// The task goes back to be taken again after config.RetryDelay, without using a retry.
var ErrNotYet = errors.New("queue: not yet possible")

// RetryError is returned by the callback handler to have its task tried again. The wait backs off exponentially from
// 1 s to an hour, with full jitter; it is at least After, and never passes Until when that is set.
type RetryError struct {
	After time.Duration
	Until time.Time
	Err   error
}

func (e *RetryError) Error() string { return fmt.Sprintf("queue: to be retried: %v", e.Err) }

func (e *RetryError) Unwrap() error { return e.Err }

// The callback backoff: the first wait is up to retryFirst, doubling to retryMost.
const (
	retryFirst = time.Second
	retryMost  = time.Hour
)

// errGaveUp marks a task given up at config.MaxAttempts; the server archives it ("set aside").
var errGaveUp = errors.New("queue: given up")

// metricsEvery is how often Run refreshes queue_depth and queue_oldest_age_seconds.
const metricsEvery = 15 * time.Second

// The two task servers' queues and weights, later stages first (system design: Tasks).
var (
	scanningQueues = map[string]int{"finish": 5, "transfer": 4, "part": 3, "scan": 2, "prepare": 1}
	otherQueues    = map[string]int{"callback": 1, "maintenance": 1}
)

// Server runs the worker's two task servers, or the copy worker's one, on the same Valkey.
type Server struct {
	c                   *Client
	h                   Handlers
	slots, callbackConc int
	grace               time.Duration
	log                 *slog.Logger
	stopCheck           time.Duration // config.StopCheck; shorter in tests
	retryDelay          time.Duration // config.RetryDelay; shorter in tests
	busy                atomic.Int64  // scanning tasks running now
	copies              bool          // the copy worker's: `copy` alone
}

// Busy is how many scanning tasks run now, of the slots.
func (s *Server) Busy() int { return int(s.busy.Load()) }

// NewServer is the worker's task servers: slots scanning tasks and callbackConcurrency other tasks at once; grace is
// how long running tasks have to finish once Run is stopping.
func NewServer(
	rdb *redis.Client,
	h Handlers,
	slots, callbackConcurrency int,
	grace time.Duration,
	log *slog.Logger,
) *Server {
	return &Server{c: NewClient(rdb), h: h, slots: slots, callbackConc: callbackConcurrency, grace: grace, log: log,
		stopCheck: config.StopCheck, retryDelay: config.RetryDelay}
}

// NewCopyServer is the copy worker's one task server: `copy` alone, slots tasks at once.
func NewCopyServer(rdb *redis.Client, h Handlers, slots int, grace time.Duration, log *slog.Logger) *Server {
	s := NewServer(rdb, h, slots, 0, grace, log)
	s.copies = true
	return s
}

// Run takes tasks until ctx ends, then stops taking them and lets running ones finish for up to grace. Handlers still
// running then are cancelled, and their tasks go back to be taken again.
func (s *Server) Run(ctx context.Context) error {
	base, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()
	cfg := func(concurrency int, queues map[string]int) asynq.Config {
		return asynq.Config{
			Concurrency:       concurrency,
			Queues:            queues,
			BaseContext:       func() context.Context { return base },
			TaskCheckInterval: config.TaskCheck,
			ShutdownTimeout:   s.grace,
			IsFailure:         func(err error) bool { return !errors.Is(err, ErrNotYet) },
			RetryDelayFunc:    s.delay,
			Logger:            asynqLogger{s.log},
			LogLevel:          asynq.WarnLevel,
		}
	}
	servers := []*asynq.Server{}
	start := func(concurrency int, queues map[string]int) error {
		srv := asynq.NewServerFromRedisClient(s.c.rdb, cfg(concurrency, queues))
		if err := srv.Start(asynq.HandlerFunc(s.process)); err != nil {
			for _, started := range servers {
				started.Shutdown()
			}
			return fmt.Errorf("queue: start: %w", err)
		}
		servers = append(servers, srv)
		return nil
	}
	var wg sync.WaitGroup
	if s.copies {
		if err := start(s.slots, map[string]int{queueCopy: 1}); err != nil {
			return err
		}
	} else {
		if err := start(s.slots, scanningQueues); err != nil {
			return err
		}
		if err := start(s.callbackConc, otherQueues); err != nil {
			return err
		}
		obs.WorkerSlots.Set(float64(s.slots))
		wg.Go(func() { s.queueMetrics(ctx) })
	}
	<-ctx.Done()
	for _, srv := range servers {
		wg.Go(srv.Shutdown)
	}
	wg.Wait()
	return nil
}

// delay is how long a task that returned err waits, after retried retries, before it is taken again.
func (s *Server) delay(retried int, err error, t *asynq.Task) time.Duration {
	if errors.Is(err, ErrNotYet) {
		return s.retryDelay
	}
	var r *RetryError
	if !errors.As(err, &r) {
		return asynq.DefaultRetryDelayFunc(retried, err, t)
	}
	most := retryMost
	if retried < 12 { // 2^12 s is past retryMost, and a far larger count would overflow
		most = retryFirst << retried
	}
	d := max(rand.N(most), r.After) //nolint:gosec // jitter, not a secret
	if !r.Until.IsZero() {
		d = max(min(d, time.Until(r.Until)), 0)
	}
	return d
}

// process is every task's way in from asynq.
func (s *Server) process(ctx context.Context, at *asynq.Task) error {
	var env envelope
	if err := json.Unmarshal(at.Payload(), &env); err != nil {
		return fmt.Errorf("queue: task payload: %w: %w", err, asynq.SkipRetry)
	}
	retried, _ := asynq.GetRetryCount(ctx)
	err := s.handle(ctx, env, retried)
	if errors.Is(err, errGaveUp) {
		return fmt.Errorf("%w: %w", err, asynq.SkipRetry)
	}
	return err
}

// handle keeps the task metrics around run.
func (s *Server) handle(ctx context.Context, env envelope, retried int) error {
	q, _ := env.Task.queue()
	if retried == 0 {
		obs.QueueWait.WithLabelValues(q).Observe(time.Since(time.UnixMilli(env.Queued)).Seconds())
	}
	if _, ok := scanningQueues[q]; ok {
		obs.WorkerSlotsBusy.Inc()
		s.busy.Add(1)
		defer obs.WorkerSlotsBusy.Dec()
		defer s.busy.Add(-1)
	}
	err := s.run(ctx, env.Task, retried)
	if errors.Is(err, errGaveUp) {
		obs.TasksSetAside.WithLabelValues(q).Inc()
	}
	return err
}

// run is the wrapper every task goes through before its handler; retried is the task's retry count.
func (s *Server) run(ctx context.Context, t Task, retried int) error {
	switch t.Kind {
	case KindPlace:
		if retried >= config.MaxAttempts {
			return s.gaveUp(s.h.PlaceGaveUp(ctx, t.ScanID, t.Payload))
		}
		return s.h.Place(ctx, t.ScanID, t.Payload)
	case KindCallback:
		return s.h.Callback(ctx, t.ScanID, t.Payload) // it ends at callback_until, never by giving up
	case KindLost, KindRetention, KindStorage:
		if retried >= config.MaxAttempts {
			return errGaveUp
		}
		run, ok := s.h.Periodic[t.Kind]
		if !ok {
			return fmt.Errorf("queue: no handler for the periodic task %s", t.Kind) // counts, and is given up
		}
		return run(ctx)
	}

	// 1. No record.
	job, err := s.c.Job(ctx, t.ScanID)
	if err != nil {
		return err
	}
	if job == nil || job.Phase == PhaseDone {
		return nil
	}
	// 2. Giving up.
	if retried >= config.MaxAttempts {
		return s.giveUp(ctx, t, job)
	}
	if t.Kind == KindFinish {
		return s.h.Finish(ctx, job)
	}
	// 3. Already decided.
	if job.Outcome != "" {
		return s.c.Enqueue(ctx, Task{Kind: KindFinish, ScanID: t.ScanID})
	}
	// 4. Stage moved on.
	if t.Kind != KindPart {
		if moved, err := s.movedOn(ctx, t, job); moved || err != nil {
			return err
		}
	}
	// 5. Run.
	return s.stage(ctx, t, job)
}

func (s *Server) gaveUp(err error) error {
	if err != nil {
		return err
	}
	return errGaveUp
}

// giveUp applies the consequence of giving up a scan's task.
func (s *Server) giveUp(ctx context.Context, t Task, job *Job) error {
	switch t.Kind {
	case KindPrepare, KindScan, KindScanResume:
		reason := "part_failed"
		if job.SHA256 == "" {
			reason = "fetch_failed" // the artefact was never stored or read in place
		}
		if err := s.c.Decide(ctx, t.ScanID, OutcomeFailed, reason); err != nil && !errors.Is(err, ErrAlreadyDecided) {
			return err
		}
		return s.gaveUp(s.c.Enqueue(ctx, Task{Kind: KindFinish, ScanID: t.ScanID}))
	case KindPart:
		return s.gaveUp(s.c.PartDone(ctx, t.ScanID, strconv.Itoa(t.N), PartResult{Failed: true}, false))
	default: // finish
		return s.gaveUp(s.h.FinishGaveUp(ctx, job))
	}
}

// stageOrder ranks the stages; a prepare or scan task does nothing once the scan's stage is past it.
var stageOrder = map[string]int{StagePrepare: 0, StageScan: 1, StageParts: 2, StageFinish: 3}

// movedOn reports whether a prepare or scan task has nothing to do because the scan has moved on, making sure the
// task it moved on to is queued.
func (s *Server) movedOn(ctx context.Context, t Task, job *Job) (bool, error) {
	if job.Task != "" && job.Task != t.Kind {
		return true, s.c.Enqueue(ctx, Task{Kind: job.Task, ScanID: t.ScanID})
	}
	own := stageOrder[StagePrepare]
	if t.Kind != KindPrepare {
		own = stageOrder[StageScan]
	}
	if at, ok := stageOrder[job.Stage]; !ok || at <= own {
		return false, nil
	}
	if job.Stage == StageFinish {
		return true, s.c.Enqueue(ctx, Task{Kind: KindFinish, ScanID: t.ScanID})
	}
	return true, nil
}

// stage runs a prepare, scan or part handler with a context the stop check cancels once the scan is decided. A
// handler stopped that way, or one whose error comes after its scan was decided, ends with finish queued.
func (s *Server) stage(ctx context.Context, t Task, job *Job) error {
	hctx, cancel := context.WithCancel(ctx)
	var decided atomic.Bool
	var wg sync.WaitGroup
	wg.Go(func() {
		tick := time.NewTicker(s.stopCheck)
		defer tick.Stop()
		for {
			select {
			case <-hctx.Done():
				return
			case <-tick.C:
				outcome, err := s.c.rdb.HGet(hctx, jobKey(t.ScanID), "outcome").Result()
				if err == nil && outcome != "" {
					decided.Store(true)
					cancel()
					return
				}
			}
		}
	})
	var err error
	switch t.Kind {
	case KindPrepare:
		err = s.h.Prepare(hctx, job)
	case KindScan, KindScanResume:
		err = s.h.Scan(hctx, job, func(p Part) error { return s.c.emit(hctx, t.ScanID, p) })
	case KindPart:
		var p Part
		if err = json.Unmarshal(t.Payload, &p); err != nil {
			err = fmt.Errorf("queue: part payload: %w", err)
			break
		}
		var r PartResult
		if r, err = s.h.Part(hctx, job, p); err == nil {
			err = s.c.PartDone(ctx, t.ScanID, strconv.Itoa(p.N), r, false)
		}
	}
	cancel()
	wg.Wait()

	if !decided.Load() && err != nil && !errors.Is(err, ErrNotYet) {
		if j, jerr := s.c.Job(ctx, t.ScanID); jerr == nil && j != nil && j.Outcome != "" {
			decided.Store(true)
		}
	}
	if decided.Load() {
		return s.c.Enqueue(ctx, Task{Kind: KindFinish, ScanID: t.ScanID})
	}
	return err
}

// queueMetrics sets queue_depth and queue_oldest_age_seconds for every queue every metricsEvery, until ctx ends.
func (s *Server) queueMetrics(ctx context.Context) {
	in := asynq.NewInspectorFromRedisClient(s.c.rdb)
	tick := time.NewTicker(metricsEvery)
	defer tick.Stop()
	for {
		refreshQueueMetrics(in)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// refreshQueueMetrics sets the gauges of every queue. A queue that does not exist yet, or no longer does, is zero:
// the inspector's answer for it is an error that does not wrap asynq.ErrQueueNotFound, so the queues that exist are
// listed first, and a gauge is never left at the value of a queue that is gone.
func refreshQueueMetrics(in *asynq.Inspector) {
	existing, err := in.Queues()
	if err != nil {
		return // the gauges keep their last values; the next round tries again
	}
	have := make(map[string]bool, len(existing))
	for _, q := range existing {
		have[q] = true
	}
	for _, queues := range []map[string]int{scanningQueues, otherQueues, {queueCopy: 1}} {
		for q := range queues {
			depth, age := 0.0, 0.0
			if have[q] {
				info, err := in.GetQueueInfo(q)
				if err != nil {
					continue
				}
				depth, age = float64(info.Pending), info.Latency.Seconds()
			}
			obs.QueueDepth.WithLabelValues(q).Set(depth)
			obs.QueueOldestAge.WithLabelValues(q).Set(age)
		}
	}
}

// asynqLogger hands asynq's log lines to slog.
type asynqLogger struct{ log *slog.Logger }

func (l asynqLogger) Debug(args ...any) { l.log.Debug(fmt.Sprint(args...), "component", "asynq") }
func (l asynqLogger) Info(args ...any)  { l.log.Info(fmt.Sprint(args...), "component", "asynq") }
func (l asynqLogger) Warn(args ...any)  { l.log.Warn(fmt.Sprint(args...), "component", "asynq") }
func (l asynqLogger) Error(args ...any) { l.log.Error(fmt.Sprint(args...), "component", "asynq") }

// Fatal keeps asynq's contract: the process exits.
func (l asynqLogger) Fatal(args ...any) {
	l.log.Error(fmt.Sprint(args...), "component", "asynq")
	os.Exit(1)
}
