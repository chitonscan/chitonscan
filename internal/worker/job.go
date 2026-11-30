package worker

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/chitonscan/chitonscan/internal/notify"
	"github.com/chitonscan/chitonscan/internal/obs"
	"github.com/chitonscan/chitonscan/internal/pipeline"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/seal"
)

// jobState is one running job.
type jobState struct {
	w    *Worker
	key  queue.JobKey
	hold queue.Hold

	heavy   bool // counted against the worker's heavy slots; guarded by the worker's mutex
	started time.Time
	bundle  bool // a bundle job
	// scanning is set once the artefact is staged: from then on a stopping worker lets the job carry on.
	scanning atomic.Bool

	stopOnce sync.Once
	cancel   context.CancelCauseFunc // the scan's context
	dcancel  context.CancelCauseFunc // the delivery's context, which the deadline does not end
}

// stop cancels the job with a cause.
func (j *jobState) stop(cause error) {
	j.stopOnce.Do(func() {
		j.cancel(cause)
		j.dcancel(cause)
	})
}

// renew restarts the lease. A worker that no longer holds the job abandons it.
// An error from Valkey changes nothing: the lease only matters when someone
// else could have taken the job, and the next success says whether they did.
func (j *jobState) renew() {
	ok, err := j.w.Queue.Renew(j.w.bg, j.hold, j.key)
	j.w.noteValkey(err)
	if err == nil && !ok {
		j.w.Metrics.LeaseLost.Inc()
		j.stop(errLeaseLost)
	}
}

// heartbeat renews every third of the lease until ctx ends.
func (j *jobState) heartbeat(ctx context.Context) {
	every := j.w.Cfg.Lease / 3
	if j.w.Unpacker {
		every = min(every, 10*time.Second) // a stale unpacker finds out at its next ledger call, so it must renew often
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			j.renew()
		}
	}
}

// outcomeOf maps the pipeline's outcome to the queue's.
func outcomeOf(o pipeline.Outcome) queue.Outcome { return queue.Outcome(o) }

// summary is what the one log line and the metrics of a job are made from.
type summary struct {
	rec      queue.Job
	outcome  string
	mode     string
	res      pipeline.Result
	cb       notify.Delivery
	attempts int64
	stored   bool
	started  time.Time
	queueDur time.Duration
}

func (w *Worker) runJob(e queue.Entry) {
	defer w.wg.Done()
	defer w.releaseSlot()
	defer func() {
		// A panic must not take the process down or leave the slot held. The
		// lease lapses and the reaper requeues the job, counting the attempt.
		if r := recover(); r != nil {
			w.log(slog.LevelError, "job.panic", "job_key", string(e.Key), "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
		}
	}()

	// 1. Take. Gone, stale, expired and held have been dealt with by the script.
	tr, err := w.Queue.Take(w.bg, w.ID, e)
	w.noteValkey(err)
	if err != nil {
		return // the entry stays pending; the reaper finds it
	}
	switch tr.Status {
	case queue.TakeOK:
	case queue.TakeExpired:
		w.Metrics.JobsFinished.WithLabelValues("expired", "whole", "", "").Inc()
		return
	default:
		return
	}
	rec, hold := tr.Job, tr.Hold
	started := time.Now()
	s := &summary{rec: rec, attempts: rec.Attempts, started: started, queueDur: started.Sub(rec.Admitted)}
	w.Metrics.QueueWait.Observe(s.queueDur.Seconds())

	// 2. The deadline: the job's, or the credential's expiry if sooner.
	limit := w.Cfg.JobTimeout
	if rec.IsBundle() {
		limit = w.Cfg.BundleTimeout
	}
	deadline := started.Add(limit)
	if !rec.Expires.IsZero() && rec.Expires.Before(deadline) {
		deadline = rec.Expires
	}
	sctx, scancel := context.WithCancelCause(w.bg)
	sctx, dlcancel := context.WithDeadlineCause(sctx, deadline, context.DeadlineExceeded)
	dctx, dcancel := context.WithCancelCause(w.bg)
	js := &jobState{w: w, key: rec.Key, hold: hold, cancel: scancel, dcancel: dcancel, started: started, bundle: rec.IsBundle()}
	// The job's share of the scratch ledger: reserved at the response headers, before the download, and given back
	// whichever way the job ends.
	res := w.ledger.NewReservation()
	defer func() {
		js.stop(nil)
		dlcancel()
		w.endHeavy(js)
		res.Close()
		w.noteScratch()
	}()

	w.mu.Lock()
	w.running[rec.Key] = js
	w.mu.Unlock()
	w.Metrics.JobsRunning.Inc()
	if w.Unpacker {
		w.Metrics.UnpackersRunning.Inc()
	}
	defer func() {
		w.mu.Lock()
		delete(w.running, rec.Key)
		w.mu.Unlock()
		w.Metrics.JobsRunning.Dec()
		if w.Unpacker {
			w.Metrics.UnpackersRunning.Dec()
		}
		w.logFinished(s)
	}()

	// 3. The heartbeat.
	hbctx, hbstop := context.WithCancel(w.bg)
	defer hbstop()
	go js.heartbeat(hbctx)

	// A bundle job has no credentials: it names an item in the spool by its archive, epoch and number.
	if rec.IsBundle() {
		w.runBundle(js, sctx, rec, hold, s)
		return
	}

	// 4. Open the sealed credentials. A job that cannot be opened can never succeed.
	creds, err := w.Sealer.Open(rec.Key, rec.Sealed)
	if errors.Is(err, seal.ErrUnknownKey) {
		// Sealed under a key this worker does not have yet (a rotation under way): not the
		// job's fault. Put it aside with defer, which gives the attempt back, so that a worker
		// with the key takes it later. Letting the lease lapse instead would count an attempt
		// (the reaper sees this worker alive), and three of them would bury a good job.
		w.Metrics.UnknownKey.Inc()
		w.log(slog.LevelError, "job.unknown_key", "job", rec.JobID, "attempts", rec.Attempts, "defer_ms", w.Cfg.HeavyDefer.Milliseconds())
		ok, derr := w.holdCall(dctx, func(c context.Context) (bool, error) {
			return w.Queue.Defer(c, hold, rec.Key, w.Cfg.HeavyDefer)
		})
		if derr == nil && !ok {
			w.Metrics.LeaseLost.Inc()
		}
		s.outcome = "deferred"
		return
	}
	if err != nil {
		if ok, berr := w.Queue.Bury(w.bg, &hold, rec.Key, "cannot open credentials"); berr == nil && ok {
			w.Metrics.Dead.Inc()
			w.log(slog.LevelError, obs.EventJobBuried, "job", rec.JobID, "consumer", rec.Consumer, "attempts", rec.Attempts, "err", "cannot open credentials")
		}
		s.outcome = "buried"
		return
	}

	var body string
	var outcome queue.Outcome
	if rec.HasResult() {
		// 5. The scan was done by an earlier attempt: only the callback is left.
		body, outcome, s.stored, s.mode = rec.Result, rec.Outcome, true, pipeline.ModeCached
	} else {
		// 6. Run the pipeline.
		opts := pipeline.ParseOptions(rec.Opts)
		onHeaders, onThreshold := w.heavyHooks(js, opts.Heavy)
		res, err := w.Runner.Run(sctx, pipeline.Job{
			Key: string(rec.Key), ArtefactURL: creds.ArtifactURL, Name: rec.Name, Version: rec.Version,
			Options: opts, Scope: rec.Consumer, OnHeaders: onHeaders, OnThreshold: onThreshold,
			Handover: w.handoverHook(rec, hold), Hold: hold, OnStaged: func() { js.scanning.Store(true) }, Scratch: res,
		})
		if errors.Is(err, pipeline.ErrHandedOver) {
			// An unpacker has the archive now: this worker holds nothing and sends nothing.
			w.log(slog.LevelInfo, "job.handed_over", "job", rec.JobID, "lane", rec.Lane)
			s.outcome = "cancelled"
			return
		}
		if errors.Is(err, errHeavyBusy) || errors.Is(err, pipeline.ErrScratchBusy) || errors.Is(err, pipeline.ErrSpoolBusy) {
			if errors.Is(err, pipeline.ErrScratchBusy) || errors.Is(err, pipeline.ErrSpoolBusy) {
				w.Metrics.ScratchDeferrals.Inc() // not a failure: the job waits for room, and any worker or unpacker with some takes it
			}
			w.deferHeavy(dctx, rec, hold)
			s.outcome = "deferred"
			return
		}
		if errors.Is(err, pipeline.ErrSpoolDown) {
			// The spool is out of reach: the archive is handed back, and this unpacker leaves the set until it answers again.
			w.log(slog.LevelError, "job.spool_down", "job", rec.JobID)
			w.leave()
			w.spoolOK.Store(false)
			w.handBack(rec, hold, creds)
			s.outcome = "cancelled"
			return
		}
		if errors.Is(err, pipeline.ErrEngineDown) {
			// Not the job's fault: hand it back without counting an attempt, and take no more work until the engine answers.
			w.engineDown()
			w.handBack(rec, hold, creds)
			s.outcome = "cancelled"
			return
		}
		if errors.Is(err, pipeline.ErrStreamBroke) {
			// The artefact's stream failed part-way: hand the job back without counting an attempt. The next walk starts
			// again and finds the bundles that were scanned already.
			w.log(slog.LevelWarn, "job.stream_broke", "job", rec.JobID)
			w.handBack(rec, hold, creds)
			s.outcome = "cancelled"
			return
		}
		if err != nil {
			w.cancelled(js, context.Cause(sctx), e, rec, hold, creds, err)
			s.outcome = "cancelled"
			return
		}
		s.res, s.mode = res, res.Mode
		body, outcome = res.Body, outcomeOf(res.Outcome)

		// 7. Report, so the result survives a crash from here on.
		report := func(b string) (bool, error) {
			return w.holdCall(dctx, func(ctx context.Context) (bool, error) {
				return w.Queue.Report(ctx, hold, rec.Key, queue.Result{Outcome: outcome, Body: b})
			})
		}
		ok, err := report(body)
		if errors.Is(err, queue.ErrResultTooLarge) {
			w.log(slog.LevelError, "job.result_too_large", "job", rec.JobID, "bytes", len(body))
			outcome, body = queue.OutcomeFailed, pipeline.FailedBody("result too large")
			ok, err = report(body)
		}
		if err != nil || !ok {
			if err == nil {
				w.Metrics.LeaseLost.Inc()
			}
			s.outcome = "not-held"
			return // the job is no longer held, or Valkey is gone: send nothing
		}
		w.remember(res.Verdict) // after the report, so a verdict is only ever kept for a result that stands
		w.noteExceptions(rec, res)
	}
	s.outcome = string(outcome)

	// 8. Deliver the callback.
	d, derr := w.Notifier.Deliver(dctx, creds.CallbackURL, creds.Token, []byte(body))
	if derr != nil {
		w.cancelled(js, context.Cause(dctx), e, rec, hold, creds, derr)
		s.outcome = "cancelled"
		return
	}
	s.cb = d
	final := outcome
	switch d.Result {
	case notify.Delivered:
		w.Metrics.Callbacks.WithLabelValues("ok").Inc()
	case notify.Rejected:
		w.Metrics.Callbacks.WithLabelValues("rejected").Inc()
		w.log(slog.LevelWarn, "callback.rejected", "job", rec.JobID, "status", d.Status)
	default:
		final = queue.OutcomeUndelivered
		w.Metrics.Callbacks.WithLabelValues("failed").Inc()
		w.log(slog.LevelError, obs.EventCallbackUndelivered, "job", rec.JobID, "status", d.Status, "attempts", d.Attempts)
	}
	if d.Attempts > 1 {
		w.Metrics.CallbackRetries.Add(float64(d.Attempts - 1))
	}
	s.outcome = string(final)

	// 9. Complete. 0 means another worker has taken over: ignore it.
	_, _ = w.holdCall(dctx, func(ctx context.Context) (bool, error) {
		return w.Queue.Complete(ctx, hold, rec.Key, final)
	})
	hbstop()
}

// cancelled deals with a job that was cancelled for a cause other than its
// deadline. A lost lease sends nothing. A shutdown hands the job back.
func (w *Worker) cancelled(js *jobState, cause error, e queue.Entry, rec queue.Job, hold queue.Hold, creds seal.Credentials, err error) {
	switch {
	case errors.Is(cause, errShutdown) || errors.Is(err, errShutdown):
		w.handBack(rec, hold, creds)
	case errors.Is(cause, errLeaseLost) || errors.Is(err, errLeaseLost):
		// Nothing is sent.
	default:
		w.log(slog.LevelError, "job.cancelled", "job", rec.JobID, "err", errText(err))
	}
}

// handBack gives a job back to the queue with yield, which does not count an attempt up to the yield limit. A
// job that is always still running when a worker stops is set aside.
func (w *Worker) handBack(rec queue.Job, hold queue.Hold, creds seal.Credentials) {
	r, yerr := w.Queue.Yield(w.bg, hold, rec.Key)
	w.noteValkey(yerr)
	if yerr != nil {
		return // the lease lapses and the reaper requeues the job
	}
	w.Metrics.JobsYielded.WithLabelValues(string(r)).Inc()
	if r == queue.Exhausted {
		if ok, berr := w.Queue.Bury(w.bg, &hold, rec.Key, "gave up after repeated stops"); berr == nil && ok {
			w.Metrics.Dead.Inc()
			if creds.CallbackURL != "" { // a bundle has no callback
				_, _ = w.Notifier.Deliver(w.bg, creds.CallbackURL, creds.Token, []byte(pipeline.FailedBody("gave up after repeated stops")))
			}
		}
	}
}

// holdCall runs a call that changes a held job. On an error from Valkey (not
// a refusal) it retries after 1 second, doubling to at most 30, until it
// succeeds, returns false, or one lease length has passed since the first
// failure: a bound of its own, so the deadline having passed does not cut it short.
func (w *Worker) holdCall(ctx context.Context, fn func(context.Context) (bool, error)) (bool, error) {
	delay := time.Second
	var first time.Time
	for {
		ok, err := fn(w.bg)
		w.noteValkey(err)
		if err == nil {
			return ok, nil
		}
		if first.IsZero() {
			first = time.Now()
		}
		if time.Since(first) >= w.Cfg.Lease {
			return false, err
		}
		if serr := sleep(ctx, delay); serr != nil {
			return false, err // cancelled while waiting
		}
		delay = min(delay*2, 30*time.Second)
	}
}

func (w *Worker) logFinished(s *summary) {
	rec := s.rec
	outcome := s.outcome
	level := slog.LevelInfo
	switch outcome {
	case "infected", "rejected", "limit":
		level = slog.LevelWarn
	case "failed", "undelivered", "buried":
		level = slog.LevelError
	case "cancelled", "not-held", "deferred":
		return // nothing was finished: the lease lapsed or another worker has the job
	}
	mode := s.mode
	if mode == "" {
		mode = pipeline.ModeWhole
	}
	total := time.Since(s.started)
	repo, format := w.Metrics.Repositories.Value(rec.Repo), w.Metrics.Formats.Value(rec.Format)
	if outcome != "buried" {
		w.Metrics.JobsFinished.WithLabelValues(outcome, mode, repo, format).Inc()
		w.Metrics.JobDuration.Observe(total.Seconds())
	}
	args := []any{
		"job", rec.JobID, "consumer", rec.Consumer, "lane", rec.Lane, "repository", repo, "format", format,
		"pkg", rec.Name, "pkg_version", rec.Version, "outcome", outcome, "mode", mode,
		"chunks", s.res.Chunks, "bytes", s.res.Size, "attempts", s.attempts,
		"queue_wait_ms", s.queueDur.Milliseconds(), "fetch_ms", s.res.FetchTime.Milliseconds(),
		"scan_ms", s.res.ScanTime.Milliseconds(), "total_ms", total.Milliseconds(),
	}
	if s.stored {
		args = append(args, "cache", "stored")
	}
	if s.res.CacheHit {
		args = append(args, "cache", "hit")
	}
	if s.res.Signature != "" {
		args = append(args, "signature", s.res.Signature)
	}
	if s.res.Stage != "" {
		args = append(args, "stage", s.res.Stage, "err", s.res.Err)
	}
	w.log(level, obs.EventJobFinished, args...)
}

// RejectionNoter is implemented by a queue that can store the note of a rejected archive for the approval console.
type RejectionNoter interface {
	NoteRejection(ctx context.Context, scope, sha256 string, r queue.Rejection) error
}

// noteExceptions deals with the two things an exception changes in a result: an archive that was passed on under one is
// logged and counted, and, with exceptions on, a rejected one is noted so that an approver can find it.
func (w *Worker) noteExceptions(rec queue.Job, res pipeline.Result) {
	if res.Accepted != nil {
		w.Metrics.WaiversUsed.WithLabelValues(rec.Consumer).Inc()
		// Never an entry's path.
		w.log(slog.LevelWarn, "waiver.used", "job", rec.JobID, "consumer", rec.Consumer, "ref", res.Accepted.Ref, "sha256", res.SHA256, "by", res.Accepted.By)
	}
	if res.Outcome != pipeline.Rejected || !w.Cfg.Waivers {
		return
	}
	n, ok := w.Queue.(RejectionNoter)
	if !ok {
		return
	}
	entry := strings.TrimPrefix(res.RejectedEntry, rec.Name) // the path inside the archive, after the archive's own name
	entry = strings.TrimPrefix(entry, "!")
	err := n.NoteRejection(w.bg, rec.Consumer, res.SHA256, queue.Rejection{Name: rec.Name, Repository: rec.Repo, Format: rec.Format, Version: rec.Version, Entry: entry})
	w.noteValkey(err)
	if err != nil {
		w.log(slog.LevelWarn, "waiver.note_failed", "job", rec.JobID, "err", errText(err))
	}
}
