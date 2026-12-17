package worker

import (
	"context"
	"time"

	"github.com/chitonscan/chitonscan/internal/queue"
)

// publishCompleted tells the scan's user and group that it has a result. The user is the scan row's, which the job
// record does not hold. An event is a hint: a row that cannot be read, or an event that is not sent, is not an error.
func (w *Worker) publishCompleted(ctx context.Context, job *queue.Job) {
	userID := ""
	if row, err := w.Records.Get(ctx, job.ID); err == nil && row.UserID != nil {
		userID = *row.UserID
	}
	w.Queue.Publish(ctx, userID, job, queue.Event{Type: queue.EventCompleted, ScanID: job.ID})
}

// Heartbeat writes the worker's w:{pod} entry every period until ctx ends: its slots, how many are busy, and the
// signature version and scan profile it has now. The entry expires when the pod stops writing it. busy is the task
// server's.
func (w *Worker) Heartbeat(ctx context.Context, pod string, slots int, busy func() int, every time.Duration) error {
	t := time.NewTicker(every)
	defer t.Stop()
	var seen string
	var loaded time.Time // when this pod first saw the version it has now
	for {
		v := w.Signatures.Version()
		if loaded.IsZero() || v.Signature != seen {
			seen, loaded = v.Signature, w.now()
		}
		h := queue.Heartbeat{Pod: pod, Slots: slots, Busy: busy(), SignatureVersion: v.Signature,
			Profile: w.profile(ctx), LoadedAt: loaded}
		if err := w.Queue.WriteHeartbeat(ctx, h); err != nil && ctx.Err() == nil {
			w.Log.Warn("worker: heartbeat not written", "err", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}
