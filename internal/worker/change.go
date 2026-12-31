package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/chitonscan/chitonscan/internal/obs"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/records"
	"github.com/chitonscan/chitonscan/internal/storage"
)

// The timeline entry and placement of an upload an administrator deleted.
const (
	eventDeleted     = "deleted"
	placementDeleted = "deleted"
)

// reasonShared is why a delete left a file: another scan names it too.
const reasonShared = "shared"

// change makes a correction's or a delete's placement. The task's At is the upload as it was when the change was
// asked for. Nothing here holds an upload or queues a callback: a change that cannot be made leaves the file as it is.
func (w *Worker) change(ctx context.Context, row *records.Scan, t placeTask) error {
	now, ok, err := stored(row)
	if err != nil {
		return err
	}
	if !ok {
		return w.abandon(ctx, row, storage.ReasonOriginChanged)
	}
	switch t.Kind {
	case storage.PlaceTag:
		if err := w.Locations.Tag(ctx, t.At, t.Tags); err != nil {
			return w.changeFailed(ctx, row, err)
		}
		return w.changed(ctx, row, t, &now, "")
	case storage.PlaceDelete:
		shared, err := w.shares(ctx, row, t.At)
		if err != nil {
			return err
		}
		if shared {
			return w.changed(ctx, row, t, &now, reasonShared)
		}
		if err := w.Locations.Delete(ctx, t.At); err != nil {
			return w.changeFailed(ctx, row, err)
		}
		return w.changed(ctx, row, t, nil, "")
	case storage.PlaceMove:
		return w.changeMove(ctx, row, t, now)
	}
	return fmt.Errorf("worker: place task kind %q for a change", t.Kind)
}

// changeMove copies the upload to its new destination, records the copy, and only then deletes the old file. Run again
// after the copy was recorded, it has only the old file to delete.
func (w *Worker) changeMove(ctx context.Context, row *records.Scan, t placeTask, now storage.At) error {
	if storage.SameFile(now, t.At) { // not yet recorded
		src := func(ctx context.Context) (io.ReadCloser, error) { return w.Locations.Open(ctx, t.At, t.Size) }
		to, err := w.Locations.Move(ctx, src, t.To, t.Name, row.ID, storage.Hashes{SHA256: t.SHA256, Size: t.Size})
		if err != nil {
			return w.changeFailed(ctx, row, err)
		}
		if storage.SameFile(to, t.At) { // it is where it is to be
			return w.changed(ctx, row, t, &now, "")
		}
		at, err := kept(to)
		if err != nil {
			return err
		}
		if err := w.Records.SetStored(ctx, row.ID, at); err != nil {
			return w.fromDB(ctx, err)
		}
		now = to
	}
	shared, err := w.shares(ctx, row, t.At)
	if err != nil {
		return err
	}
	if !shared {
		if err := w.Locations.Delete(ctx, t.At); err != nil {
			// The upload is at its new place, which the row names: only the old file is left behind.
			reason, ok := storage.ReasonOf(err)
			if !ok || storage.Retryable(err) {
				return w.changeFailed(ctx, row, err)
			}
			return w.changed(ctx, row, t, &now, reason)
		}
	}
	return w.changed(ctx, row, t, &now, "")
}

// shares is whether another scan of the content names the file at at.
func (w *Worker) shares(ctx context.Context, row *records.Scan, at storage.At) (bool, error) {
	if row.SHA256 == nil {
		return false, nil
	}
	b, err := kept(at)
	if err != nil {
		return false, err
	}
	shared, err := w.Records.SharesFile(ctx, row.ID, *row.SHA256, b)
	if err != nil {
		return false, w.fromDB(ctx, err)
	}
	return shared, nil
}

// changed records a change that was made. at is where the upload is now; nil is nowhere.
func (w *Worker) changed(ctx context.Context, row *records.Scan, t placeTask, at *storage.At, reason string) error {
	p := records.Placement{State: placementDone, Reason: reason, PlacedTo: t.Location}
	deleted := t.Change == records.ChangeDelete && at == nil
	switch {
	case deleted:
		p.State, p.PlacedTo = placementDeleted, ""
	case at == nil:
		p.PlacedTo = ""
	default:
		b, err := kept(*at)
		if err != nil {
			return err
		}
		p.StoredAt = b
	}
	if err := w.Records.SetPlacement(ctx, row.ID, p); err != nil {
		return w.fromDB(ctx, err)
	}
	obs.Placements.WithLabelValues(t.Kind, placementDone, "").Inc()
	if deleted {
		if err := w.Records.Event(ctx, row.ID, eventDeleted, nil); err != nil {
			w.Log.Warn("worker: timeline", "scan", row.ID, "event", eventDeleted, "err", err)
		}
	}
	return nil
}

// changeFailed sorts an error of a change: one that may pass is tried again, and any other ends it with its reason.
func (w *Worker) changeFailed(ctx context.Context, row *records.Scan, err error) error {
	switch {
	case ctx.Err() != nil:
		return fmt.Errorf("%w: %w", queue.ErrNotYet, err)
	case storage.Retryable(err):
		return err
	case errors.Is(err, storage.ErrGone):
		return w.abandon(ctx, row, storage.ReasonOriginChanged)
	}
	reason, ok := storage.ReasonOf(err)
	if !ok {
		return err
	}
	return w.abandon(ctx, row, reason)
}

// abandon leaves the upload where it is, with why.
func (w *Worker) abandon(ctx context.Context, row *records.Scan, reason string) error {
	if err := w.Records.AbandonChange(ctx, row.ID, reason); err != nil {
		return w.fromDB(ctx, err)
	}
	return nil
}

// correctionsOf is the job's corrections, from the field the job record keeps them in.
func correctionsOf(job *queue.Job) (records.Corrected, error) {
	var c records.Corrected
	if job.Corrected == "" {
		return c, nil
	}
	if err := json.Unmarshal([]byte(job.Corrected), &c); err != nil {
		return c, fmt.Errorf("worker: the job's corrections: %w", err)
	}
	return c, nil
}
