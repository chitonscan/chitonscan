package worker

import (
	"context"
	"errors"
	"log/slog"

	"github.com/chitonscan/chitonscan/internal/queue"
)

// errHeavyBusy ends a job whose size makes it heavy while every heavy slot is taken: it goes
// back to the queue for a while, and the worker takes another job.
var errHeavyBusy = errors.New("worker: every heavy slot is taken")

// heavyHooks are the two points at which a job's size is learned. After the response headers the
// job is counted as heavy when it is over the threshold (or the sender said "always") and, if
// every heavy slot is taken, refused so that it is deferred. When the size is not stated the job
// is light until the download passes the threshold; the cap is then soft, since abandoning a
// half-downloaded file would waste more than it saves, and the overshoot is counted.
func (w *Worker) heavyHooks(js *jobState, mode string) (onHeaders func(size int64) error, onThreshold func()) {
	slots := w.Cfg.HeavySlots
	if slots == 0 || mode == "never" {
		return nil, nil
	}
	onHeaders = func(size int64) error {
		if mode != "always" && (size < 0 || size <= w.Cfg.HeavyThreshold) {
			return nil
		}
		w.mu.Lock()
		defer w.mu.Unlock()
		if js.heavy {
			return nil // a second fetch attempt of a job that already holds a heavy slot
		}
		if w.heavyN >= slots {
			return errHeavyBusy
		}
		w.setHeavy(js)
		return nil
	}
	if mode == "always" {
		return onHeaders, nil // counted at the headers whatever its size
	}
	onThreshold = func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		if js.heavy {
			return
		}
		if w.heavyN >= slots {
			w.Metrics.HeavyOvercommit.Inc()
		}
		w.setHeavy(js)
	}
	return onHeaders, onThreshold
}

// setHeavy counts a job as heavy. The caller holds w.mu.
func (w *Worker) setHeavy(js *jobState) {
	js.heavy = true
	w.heavyN++
	w.Metrics.HeavyJobsRunning.Set(float64(w.heavyN))
}

// endHeavy gives a heavy job's slot back when it ends.
func (w *Worker) endHeavy(js *jobState) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if js.heavy {
		js.heavy = false
		w.heavyN--
		w.Metrics.HeavyJobsRunning.Set(float64(w.heavyN))
	}
}

// deferHeavy puts a heavy job back for CHITOND_HEAVY_DEFER without counting an attempt.
func (w *Worker) deferHeavy(ctx context.Context, rec queue.Job, hold queue.Hold) {
	ok, err := w.holdCall(ctx, func(c context.Context) (bool, error) {
		return w.Queue.Defer(c, hold, rec.Key, w.Cfg.HeavyDefer)
	})
	if err != nil {
		return // Valkey stayed out of reach: the lease lapses and the reaper requeues the job
	}
	if !ok {
		w.Metrics.LeaseLost.Inc()
		return
	}
	w.log(slog.LevelInfo, "job.deferred", "job", rec.JobID, "consumer", rec.Consumer, "lane", rec.Lane, "defer_ms", w.Cfg.HeavyDefer.Milliseconds())
}
