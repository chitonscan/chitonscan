package worker

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/db"
	"github.com/chitonscan/chitonscan/internal/obs"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/records"
	"github.com/chitonscan/chitonscan/internal/storage"
	"github.com/chitonscan/chitonscan/internal/store"
)

const (
	// lostAfter is how old a row, or a pending callback, is before the check looks at it.
	lostAfter = 2 * time.Minute
	// reservedGrace is how long past upload_timeout a reserved scan is left before it is released.
	reservedGrace = 5 * time.Minute
)

// Lost is the lost-scan check (system design: Lost scans). It ends every scan Valkey has lost, puts right the gaps a
// crash leaves, and queues again callbacks whose task is gone. PostgreSQL or Valkey down while listing ends it as not
// yet possible, and nothing is decided from half the picture; a scan whose own step fails for another reason is logged,
// and the check goes on.
func (w *Worker) Lost(ctx context.Context) error {
	now := w.now()
	rows, err := w.Records.Unfinished(ctx, now.Add(-lostAfter))
	if err != nil {
		return w.fromDB(ctx, err)
	}
	for i := range rows {
		if err := w.unfinished(ctx, &rows[i], now); err != nil {
			if down := w.down(ctx, err); down != nil {
				return down
			}
			w.Log.Warn("worker: lost-scan check", "scan", rows[i].ID, "error", err)
		}
	}

	admitted, err := w.Queue.Admitted(ctx)
	if err != nil {
		return w.fromQueue(ctx, err)
	}
	for _, a := range admitted {
		if err := w.admitted(ctx, a, now); err != nil {
			if down := w.down(ctx, err); down != nil {
				return down
			}
			w.Log.Warn("worker: lost-scan check", "scan", a.ScanID, "error", err)
		}
	}

	placing, err := w.Records.PendingPlacements(ctx, now.Add(-lostAfter))
	if err != nil {
		return w.fromDB(ctx, err)
	}
	for i := range placing {
		if err := w.lostPlacement(ctx, &placing[i], now); err != nil {
			if down := w.down(ctx, err); down != nil {
				return down
			}
			w.Log.Warn("worker: lost-scan check", "scan", placing[i].ID, "error", err)
		}
	}

	pending, err := w.Records.PendingCallbacks(ctx, now.Add(-lostAfter))
	if err != nil {
		return w.fromDB(ctx, err)
	}
	for _, row := range pending {
		if row.Placement == placementPending {
			continue // a callback that follows a placement is queued once the placement ends
		}
		if err := w.lostCallback(ctx, row.ID); err != nil {
			if down := w.down(ctx, err); down != nil {
				return down
			}
			w.Log.Warn("worker: lost-scan check", "scan", row.ID, "error", err)
		}
	}
	return nil
}

// down is the check's error when err is a dependency down, or the worker stopping; nil when it is the scan's own.
func (w *Worker) down(ctx context.Context, err error) error {
	switch {
	case errors.Is(err, queue.ErrNotYet):
		return err
	case ctx.Err() != nil:
		return fmt.Errorf("%w: %w", queue.ErrNotYet, err)
	case queue.Unavailable(err), db.Unavailable(err), store.Unavailable(err):
		return w.notYet(ctx, err)
	}
	return nil
}

// unfinished takes steps 2 to 4 for a row that is not completed.
func (w *Worker) unfinished(ctx context.Context, row *records.Scan, now time.Time) error {
	job, err := w.Queue.Job(ctx, row.ID)
	if err != nil {
		return err
	}
	switch {
	case job == nil && row.Resume == nil: // 2. never accepted
		return w.Records.Delete(ctx, row.ID)
	case job == nil: // 3. lost with Valkey's data
		return w.lostScan(ctx, row)
	case job.Phase == queue.PhaseReserved || job.Phase == queue.PhaseDone:
		return nil // step 5's, or finished
	}

	// 4. Time first.
	reason := ""
	switch {
	case job.Outcome != "":
	case job.Deadline > 0 && now.Unix() >= job.Deadline:
		reason = queue.ReasonTimeout
	case job.Deadline == 0 && job.QueuedUntil > 0 && now.Unix() >= job.QueuedUntil:
		reason = queue.ReasonQueueTimeout
	case job.Phase == queue.PhaseAwaitingPassword && job.WaitUntil > 0 && now.Unix() >= job.WaitUntil:
		reason = queue.ReasonPasswordTimeout
	}
	if reason != "" {
		err := w.Queue.Decide(ctx, row.ID, queue.OutcomeFailed, reason)
		if err != nil && !errors.Is(err, queue.ErrAlreadyDecided) {
			return err
		}
		job.Outcome = queue.OutcomeFailed
	}
	// Then the gaps a crash leaves: a decided scan's finish, an active scan's task at prepare or scan.
	kind := ""
	switch {
	case job.Outcome != "":
		kind = queue.KindFinish
	case job.Phase == queue.PhaseActive && (job.Stage == queue.StagePrepare || job.Stage == queue.StageScan) &&
		job.Task != "":
		kind = job.Task
	}
	if kind != "" {
		queued, err := w.Queue.TaskQueued(ctx, kind, row.ID)
		if err != nil {
			return err
		}
		if !queued {
			if err := w.Queue.Requeue(ctx, queue.Task{Kind: kind, ScanID: row.ID}); err != nil {
				return err
			}
		}
	}
	// A row with no resume is given it, so that it is not taken for one never accepted.
	if row.Resume == nil {
		address := ""
		hook, err := job.Webhook()
		if err != nil {
			return err
		}
		if hook != nil {
			address = hook.CallbackURL
		}
		if err := w.Records.SetResume(ctx, row.ID, address); err != nil && !errors.Is(err, records.ErrNotFound) {
			return err
		}
	}
	return nil
}

// lostScan completes a scan lost with Valkey's data as Failed lost, and queues its callback if it has one.
func (w *Worker) lostScan(ctx context.Context, row *records.Scan) error {
	c := records.Completion{Outcome: queue.OutcomeFailed, Reason: queue.ReasonLost}
	if *row.Resume != "" {
		until := w.now().Add(time.Duration(w.Config().Settings.CallbackRetryFor))
		c.CallbackPending, c.CallbackUntil = true, &until
	}
	received, err := w.Records.Complete(ctx, row.ID, c)
	if err != nil {
		return err
	}
	if !received.IsZero() { // counted once, by the check that completed it
		obs.ScansLost.WithLabelValues(row.Via).Inc()
		obs.ScansCompleted.WithLabelValues(row.Via, queue.OutcomeFailed).Inc()
		w.Log.Warn("worker: a scan was lost with Valkey's data", "scan", row.ID, "via", row.Via)
	}
	if c.CallbackPending {
		if err := w.queueCallback(ctx, row.ID, "", false); err != nil {
			return err
		}
	}
	// An upload to a location that is still in S3 is held for its user.
	if held, err := w.holdLost(ctx, row); held || err != nil {
		return err
	}
	return w.Store.DeleteScan(ctx, row.ID, false)
}

// holdLost holds an upload that is still in S3, at its tag location or in the working bucket, with the reason lost.
// held is false for a scan with no storage location, or whose upload is gone.
func (w *Worker) holdLost(ctx context.Context, row *records.Scan) (held bool, err error) {
	if row.Storage == nil {
		return false, nil
	}
	gone, err := w.gone(ctx, row)
	if gone || err != nil {
		return false, err
	}
	return true, w.hold(ctx, row, queue.ReasonLost)
}

// lostPlacement ends a placement whose task is gone, or a copy to a volume that no one has taken in copy_wait, which is
// removed and its upload held. A lost upload still in S3 is held for its user, with the reason lost; one that is not is
// expired.
func (w *Worker) lostPlacement(ctx context.Context, row *records.Scan, now time.Time) error {
	queued, err := w.Queue.TaskQueued(ctx, queue.KindPlace, row.ID)
	if err != nil {
		return err
	}
	if queued {
		if row.PlacementAt == nil || now.Sub(*row.PlacementAt) <= config.CopyWait {
			return nil
		}
		dropped, err := w.Queue.DropWaitingCopy(ctx, row.ID)
		if err != nil || !dropped {
			return err
		}
		if row.PlacementChange != nil {
			return w.abandon(ctx, row, storage.ReasonStorageUnavailable)
		}
		return w.hold(ctx, row, storage.ReasonStorageUnavailable)
	}
	// A correction or delete that is lost leaves the file where it is: it is never held, nor taken for expired.
	if row.PlacementChange != nil {
		return w.abandon(ctx, row, queue.ReasonLost)
	}
	if held, err := w.holdLost(ctx, row); held || err != nil {
		return err
	}
	if err := w.expire(ctx, row, placementPending); err != nil {
		return err
	}
	return w.placed(ctx, row)
}

// admitted takes step 5 for one entry of adm:all.
func (w *Worker) admitted(ctx context.Context, a queue.Admission, now time.Time) error {
	id := a.ScanID
	job, err := w.Queue.Job(ctx, id)
	if err != nil {
		return err
	}
	if job == nil || job.Phase == queue.PhaseDone {
		owner := ""
		if job != nil {
			owner = job.Owner
		} else if row, err := w.Records.Get(ctx, id); err == nil {
			owner = ownerOf(row)
		} else if !errors.Is(err, records.ErrNotFound) {
			return err
		}
		return w.Queue.Unadmit(ctx, id, owner)
	}
	if job.Phase != queue.PhaseReserved || now.Sub(a.At) < config.UploadTimeout+reservedGrace {
		return nil
	}
	err = w.Queue.Release(ctx, id)
	switch {
	case errors.Is(err, queue.ErrAlreadyDecided):
		return w.Queue.Enqueue(ctx, queue.Task{Kind: queue.KindFinish, ScanID: id})
	case errors.Is(err, queue.ErrNotFound), errors.Is(err, queue.ErrPhase):
		return nil // moved on meanwhile
	case err != nil:
		return err
	}
	return w.Records.Delete(ctx, id) // only while it is still received
}

// lostCallback queues again a pending callback whose task is gone. Retrying still ends at the row's callback_until.
func (w *Worker) lostCallback(ctx context.Context, id string) error {
	queued, err := w.Queue.TaskQueued(ctx, queue.KindCallback, id)
	if err != nil || queued {
		return err
	}
	return w.queueCallback(ctx, id, "", true)
}

// expiryBatch is how many held uploads one run of Retention looks at.
const expiryBatch = 500

// Retention deletes the scan records past records.retention, which keep a scan that is held or pending, and marks
// expired the held uploads whose expiry has passed and whose original the bucket has removed.
func (w *Worker) Retention(ctx context.Context) error {
	now := w.now()
	deleted, err := w.Records.Retain(ctx, now.Add(-time.Duration(w.Config().Settings.RecordsRetention)))
	if err != nil {
		return w.fromDB(ctx, err)
	}
	held, err := w.Records.HeldBefore(ctx, now, expiryBatch)
	if err != nil {
		return w.fromDB(ctx, err)
	}
	expired := 0
	for i := range held {
		gone, err := w.originalGone(ctx, &held[i])
		if err != nil {
			return err
		}
		if !gone {
			continue
		}
		if err := w.expire(ctx, &held[i], placementHeld); err != nil {
			return err
		}
		expired++
	}
	w.Log.Info("worker: retention", "deleted", deleted, "expired", expired)
	return nil
}

// ownerOf is the admission owner of a scan from its row: its group, or its user.
func ownerOf(row *records.Scan) string {
	switch {
	case row.GroupID != nil:
		return *row.GroupID
	case row.UserID != nil:
		return *row.UserID
	}
	return ""
}
