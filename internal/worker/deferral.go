package worker

import (
	"context"
	"log/slog"

	"github.com/chitonscan/chitonscan/internal/queue"
)

// deferJob puts a job back for CHITOND_DEFER without counting an attempt, when this worker cannot run it yet.
func (w *Worker) deferJob(ctx context.Context, rec queue.Job, hold queue.Hold) {
	ok, err := w.holdCall(ctx, func(c context.Context) (bool, error) {
		return w.Queue.Defer(c, hold, rec.Key, w.Cfg.Defer)
	})
	if err != nil {
		return // Valkey stayed out of reach: the lease lapses and the reaper requeues the job
	}
	if !ok {
		w.Metrics.LeaseLost.Inc()
		return
	}
	w.log(slog.LevelInfo, "job.deferred", "job", rec.JobID, "consumer", rec.Consumer, "defer_ms", w.Cfg.Defer.Milliseconds())
}
