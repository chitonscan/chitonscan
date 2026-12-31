package worker

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/obs"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/records"
	"github.com/chitonscan/chitonscan/internal/storage"
	"github.com/chitonscan/chitonscan/internal/store"
)

// Locations is storage: placing uploads at a location, reading one kept there, and probing them.
type Locations interface {
	Move(ctx context.Context, src storage.Source, to config.Storage, name, scanID string, h storage.Hashes) (
		storage.At, error)
	Tag(ctx context.Context, at storage.At, t storage.Tags) error
	Delete(ctx context.Context, at storage.At) error
	Unchanged(ctx context.Context, at storage.At, h storage.Hashes) error
	Reader(at storage.At, size int64) storage.Reader
	Open(ctx context.Context, at storage.At, size int64) (io.ReadCloser, error)
	Probe(ctx context.Context, volumes bool) map[string]bool
}

type placeTask = storage.PlaceTask

// The timeline entries and metric results of a held upload's end.
const (
	eventMovedByUser = "moved_by_user"
	eventDiscarded   = "discarded"
	eventExpired     = "expired"
)

// The values of a scan's placement.
const (
	placementPending = "pending"
	placementDone    = "done"
	placementHeld    = "held"
	placementDiscard = "discarded"
	placementExpired = "expired"
)

// stored is where a scan's upload is kept in a tag location; false for an upload in the working bucket.
func stored(row *records.Scan) (storage.At, bool, error) {
	var at storage.At
	if len(row.StoredAt) == 0 {
		return at, false, nil
	}
	if err := json.Unmarshal(row.StoredAt, &at); err != nil {
		return at, false, fmt.Errorf("worker: scan %s: stored_at: %w", row.ID, err)
	}
	return at, true, nil
}

// flowOf is the flow a scan's upload is in: tag while it is kept at its location, and otherwise move.
func flowOf(row *records.Scan) string {
	if len(row.StoredAt) > 0 {
		return config.FlowTag
	}
	return config.FlowMove
}

// signatures is the value of the signatures tag for what a scan found.
func signatures(findings []records.Finding) string {
	names := make([]string, len(findings))
	for i, f := range findings {
		names[i] = f.Signature
	}
	return storage.JoinSignatures(names)
}

// plan says what becomes of the upload of a scan that is completing: the place task it is to have, or none, and the
// placement the row is completed with. A scan with no storage location has neither. at is where the upload is kept, for
// one that was written to a tag location, and nil for one in the working bucket.
func (w *Worker) plan(job *queue.Job, c records.Completion, at *storage.At) (*placeTask, string) {
	switch {
	case job.Storage == "":
		return nil, ""
	case c.Outcome == queue.OutcomeFailed && c.Reason == queue.ReasonCancelled:
		return &placeTask{Kind: storage.PlaceHold, Reason: queue.ReasonCancelled}, placementPending
	}
	// A location that is gone, or whose flow has changed so that the upload cannot be placed from where it is, leaves
	// the upload held, as a placement that cannot be made.
	cannot := &placeTask{Kind: storage.PlaceHold, Reason: storage.ReasonStorageUnavailable}
	loc, ok := w.Config().Locations[job.Storage]
	if !ok {
		return cannot, placementPending
	}
	result := storage.Result(c.Outcome, c.Caution)
	t := storage.Plan(loc, result)
	switch {
	case t.Kind == storage.PlaceDelete && at == nil:
		return nil, placementDone // the working copy is deleted as for any finished scan
	case t.Kind == storage.PlaceDelete:
		t.At = *at
	case t.Kind == storage.PlaceTag && at != nil:
		t.At = *at
		t.Tags = storage.Tags{Outcome: result, ScanID: job.ID, SHA256: job.SHA256, Signatures: signatures(c.Findings)}
	case t.Kind == storage.PlaceMove && at == nil:
		t.Name = job.Target
		if t.Name == "" {
			t.Name = job.ID
		}
		t.SHA256, t.Size = job.SHA256, job.Size
	default:
		return cannot, placementPending
	}
	return &t, placementPending
}

// queuePlace queues the place task.
func (w *Worker) queuePlace(ctx context.Context, scanID string, t *placeTask) error {
	payload, err := json.Marshal(t)
	if err != nil {
		return fmt.Errorf("worker: the place task: %w", err)
	}
	return w.enqueue(ctx, queue.Task{Kind: queue.KindPlace, ScanID: scanID, Payload: payload, Volume: t.Volume()})
}

// Place makes the placement of a completed scan. A fault that may pass is returned, to be tried again; any other
// ends it, with the upload held for its user.
func (w *Worker) Place(ctx context.Context, scanID string, payload json.RawMessage) error {
	var t placeTask
	if err := json.Unmarshal(payload, &t); err != nil {
		return fmt.Errorf("worker: the place task of scan %s: %w", scanID, err)
	}
	row, err := w.Records.Get(ctx, scanID)
	switch {
	case errors.Is(err, records.ErrNotFound):
		return nil
	case err != nil:
		return w.fromDB(ctx, err)
	case t.Change != "":
		if row.Placement != placementPending || row.PlacementChange == nil {
			return nil // made, or given up, by an earlier attempt
		}
		return w.change(ctx, row, t)
	case row.Placement != placementPending:
		return w.placed(ctx, row) // done by an earlier attempt: only what follows is made sure of
	}
	if t.Kind == storage.PlaceDiscard || t.ByUser {
		if gone, err := w.gone(ctx, row); err != nil {
			return err
		} else if gone {
			return w.expire(ctx, row, placementPending)
		}
	}
	if t.ByUser && t.Kind == storage.PlaceMove && t.SHA256 == "" {
		if err := w.hashOriginal(ctx, row, &t); err != nil {
			return err
		}
	}
	at, err := w.placeNow(ctx, row, t)
	switch {
	case err == nil && t.Kind == storage.PlaceDiscard:
		return w.discarded(ctx, row)
	case err == nil && t.ByUser:
		return w.movedByUser(ctx, row, t, at)
	case err == nil:
		placedTo := t.Location
		if t.Kind == storage.PlaceDelete {
			placedTo = ""
		}
		return w.end(ctx, row, t.Kind, placedTo, at)
	case ctx.Err() != nil:
		return fmt.Errorf("%w: %w", queue.ErrNotYet, err)
	case storage.Retryable(err):
		return err // tried again, up to max_attempts, and then PlaceGaveUp
	}
	reason, ok := storage.ReasonOf(err)
	if !ok {
		return err
	}
	return w.hold(ctx, row, reason)
}

// placeNow does the work of a placement, and returns where the upload then is: the zero At when it is nowhere.
func (w *Worker) placeNow(ctx context.Context, row *records.Scan, t placeTask) (storage.At, error) {
	var none storage.At
	switch t.Kind {
	case storage.PlaceHold:
		return none, &storage.Error{Reason: t.Reason, Err: errors.New("held for its user")}
	case storage.PlaceMove:
		src := func(ctx context.Context) (io.ReadCloser, error) { return w.Store.Get(ctx, originalKey(row.ID)) }
		return w.Locations.Move(ctx, src, t.To, t.Name, row.ID, storage.Hashes{SHA256: t.SHA256, Size: t.Size})
	case storage.PlaceTag:
		return t.At, w.Locations.Tag(ctx, t.At, t.Tags)
	case storage.PlaceDelete:
		return none, w.Locations.Delete(ctx, t.At)
	case storage.PlaceDiscard:
		if t.At == none {
			return none, nil // the working copy goes with the scan's other objects
		}
		return none, w.Locations.Delete(ctx, t.At)
	}
	return none, fmt.Errorf("worker: place task kind %q", t.Kind)
}

// PlaceGaveUp treats a place task that was given up as a placement that failed with storage_unavailable.
func (w *Worker) PlaceGaveUp(ctx context.Context, scanID string, payload json.RawMessage) error {
	var t placeTask
	if err := json.Unmarshal(payload, &t); err != nil {
		return fmt.Errorf("worker: the place task of scan %s: %w", scanID, err)
	}
	row, err := w.Records.Get(ctx, scanID)
	switch {
	case errors.Is(err, records.ErrNotFound):
		return nil
	case err != nil:
		return w.fromDB(ctx, err)
	case t.Change != "":
		return w.abandon(ctx, row, storage.ReasonStorageUnavailable)
	case row.Placement != placementPending:
		return w.placed(ctx, row)
	}
	reason := storage.ReasonStorageUnavailable
	if t.Kind == storage.PlaceHold {
		reason = t.Reason
	}
	return w.hold(ctx, row, reason)
}

// gone is whether a held upload is no longer where it was kept: at its location, or in the working bucket.
func (w *Worker) gone(ctx context.Context, row *records.Scan) (bool, error) {
	at, ok, err := stored(row)
	if err != nil {
		return false, err
	}
	if !ok {
		return w.originalGone(ctx, row)
	}
	size := int64(0)
	if row.Size != nil {
		size = *row.Size
	}
	body, err := w.Locations.Reader(at, size).Open(ctx)
	switch {
	case errors.Is(err, storage.ErrGone):
		return true, nil
	case err != nil:
		return false, w.fromLocations(ctx, err)
	}
	_ = body.Close()
	return false, nil
}

// originalGone is whether an upload's original is no longer in the working bucket.
func (w *Worker) originalGone(ctx context.Context, row *records.Scan) (bool, error) {
	_, _, err := w.Store.Head(ctx, originalKey(row.ID))
	switch {
	case errors.Is(err, store.ErrNotFound):
		return true, nil
	case err != nil:
		return false, w.fromStore(ctx, err)
	}
	return false, nil
}

// expire ends a held upload that is no longer there: its placement is expired, but only from the placement the caller
// saw (held for retention, pending for a move or discard), so that a move that has completed meanwhile is not
// overwritten.
func (w *Worker) expire(ctx context.Context, row *records.Scan, from string) error {
	changed, err := w.Records.ExpirePlacement(ctx, row.ID, from)
	if err != nil {
		return w.fromDB(ctx, err)
	}
	if changed {
		w.endEvent(ctx, row, eventExpired, nil)
	}
	return nil
}

// discarded ends a held upload its user discarded, which has been deleted from its location or is deleted now from the
// working bucket.
func (w *Worker) discarded(ctx context.Context, row *records.Scan) error {
	if err := w.Store.DeleteScan(ctx, row.ID, false); err != nil {
		return w.fromStore(ctx, err)
	}
	if err := w.Records.SetPlacement(ctx, row.ID, records.Placement{State: placementDiscard}); err != nil {
		return w.fromDB(ctx, err)
	}
	w.endEvent(ctx, row, eventDiscarded, nil)
	return nil
}

// kept is at as the column stored_at: nil for an upload that is nowhere.
func kept(at storage.At) (json.RawMessage, error) {
	if at == (storage.At{}) {
		return nil, nil
	}
	b, err := json.Marshal(at)
	if err != nil {
		return nil, fmt.Errorf("worker: stored_at: %w", err)
	}
	return b, nil
}

// movedByUser ends a held upload's placing: placed, so the original goes, and the timeline says who placed it.
func (w *Worker) movedByUser(ctx context.Context, row *records.Scan, t placeTask, at storage.At) error {
	to, err := kept(at)
	if err != nil {
		return err
	}
	err = w.Records.SetPlacement(ctx, row.ID,
		records.Placement{State: placementDone, PlacedTo: t.Location, StoredAt: to})
	if err != nil {
		return w.fromDB(ctx, err)
	}
	w.endEvent(ctx, row, eventMovedByUser, map[string]string{"to": t.Location})
	if err := w.Store.DeleteScan(ctx, row.ID, false); err != nil {
		return w.fromStore(ctx, err)
	}
	return nil
}

// endEvent writes a held upload's end into the timeline and counts it. A timeline that cannot be written does not
// undo the end.
func (w *Worker) endEvent(ctx context.Context, row *records.Scan, event string, detail any) {
	obs.Placements.WithLabelValues(flowOf(row), event, "").Inc()
	if err := w.Records.Event(ctx, row.ID, event, detail); err != nil {
		w.Log.Warn("worker: timeline", "scan", row.ID, "event", event, "err", err)
	}
}

// hashOriginal gives a move the SHA-256 and size of an original whose row has none, because the service stopped
// between storing the object and recording them.
func (w *Worker) hashOriginal(ctx context.Context, row *records.Scan, t *placeTask) error {
	body, err := w.Store.Get(ctx, originalKey(row.ID))
	if err != nil {
		return w.fromStore(ctx, err)
	}
	defer func() { _ = body.Close() }()
	h, err := store.Hash(body, math.MaxInt64-1)
	if err != nil {
		return w.fromStore(ctx, err)
	}
	t.SHA256, t.Size = hex.EncodeToString(h.SHA256), h.Size
	return nil
}

// publishHeld tells the upload's user, and its group while the job record still names one, that it is held.
func (w *Worker) publishHeld(ctx context.Context, row *records.Scan) {
	userID := ""
	if row.UserID != nil {
		userID = *row.UserID
	}
	job, err := w.Queue.Job(ctx, row.ID)
	if err != nil {
		job = nil
	}
	w.Queue.Publish(ctx, userID, job, queue.Event{Type: queue.EventHeld, ScanID: row.ID})
}

// hold holds an upload. One in a tag location stays where it is, with no tag, so readers stay refused; an original in
// the working bucket is tagged so that the bucket keeps it longer. The scan's other objects are deleted, and the row
// says so. An original that is gone cannot be held, and the upload is expired.
func (w *Worker) hold(ctx context.Context, row *records.Scan, reason string) error {
	p := records.Placement{State: placementHeld, Reason: reason}
	if len(row.StoredAt) == 0 {
		expires, err := w.Store.Hold(ctx, originalKey(row.ID))
		switch {
		case errors.Is(err, store.ErrNotFound):
			return w.expire(ctx, row, row.Placement)
		case err != nil:
			return w.fromStore(ctx, err)
		}
		if !expires.IsZero() {
			p.HeldUntil = &expires
		}
	}
	if err := w.Store.DeleteScan(ctx, row.ID, true); err != nil {
		return w.fromStore(ctx, err)
	}
	if err := w.Records.SetPlacement(ctx, row.ID, p); err != nil {
		return w.fromDB(ctx, err)
	}
	obs.Placements.WithLabelValues(flowOf(row), placementHeld, reason).Inc()
	w.publishHeld(ctx, row)
	return w.after(ctx, row)
}

// end records a placement that was made, by a task of kind, deletes what the scan left in the working bucket and makes
// sure of the callback.
func (w *Worker) end(ctx context.Context, row *records.Scan, kind, placedTo string, at storage.At) error {
	to, err := kept(at)
	if err != nil {
		return err
	}
	err = w.Records.SetPlacement(ctx, row.ID,
		records.Placement{State: placementDone, PlacedTo: placedTo, StoredAt: to})
	if err != nil {
		return w.fromDB(ctx, err)
	}
	obs.Placements.WithLabelValues(kind, placementDone, "").Inc()
	if err := w.Store.DeleteScan(ctx, row.ID, false); err != nil {
		return w.fromStore(ctx, err)
	}
	return w.after(ctx, row)
}

// placed is what a task that finds the placement already made does: the working copy is gone, and the callback is
// queued, as the earlier attempt may have stopped before either.
func (w *Worker) placed(ctx context.Context, row *records.Scan) error {
	if row.Placement == placementDone {
		if err := w.Store.DeleteScan(ctx, row.ID, false); err != nil {
			return w.fromStore(ctx, err)
		}
	}
	return w.after(ctx, row)
}

// after queues the callback, which follows a placement: of a webhook scan, or of one of the MetaDefender dialect that
// asked for one.
func (w *Worker) after(ctx context.Context, row *records.Scan) error {
	if row.Via != viaWebhook && row.Via != viaMetadefender {
		return nil
	}
	return w.queueCallback(ctx, row.ID, "", false)
}

// Storage is the periodic probe of the locations' S3 storages: storage_location_up for each location that has one.
func (w *Worker) Storage(ctx context.Context) error {
	ReportLocations(w.Locations.Probe(ctx, false))
	if n, err := w.Records.CountHeld(ctx); err == nil {
		obs.HeldUploads.Set(float64(n))
	}
	return nil
}

// ReportLocations sets storage_location_up to what a probe found.
func ReportLocations(up map[string]bool) {
	obs.StorageLocationUp.Reset() // a location that is gone is not left reading as it was
	for name, ok := range up {
		v := 0.0
		if ok {
			v = 1
		}
		obs.StorageLocationUp.WithLabelValues(name).Set(v)
	}
}

// fromLocations sorts an error from a location: one that may pass is not yet possible, and counts for nothing.
func (w *Worker) fromLocations(ctx context.Context, err error) error {
	if storage.Retryable(err) {
		return w.notYet(ctx, err)
	}
	return err
}

// placeReader is an upload read at its location, as pipeline reads it. What it fails with is marked, so that an object
// that has gone or changed ends the scan and a location that is down is waited for.
type placeReader struct {
	r      storage.Reader
	scanID string
}

func (p placeReader) Size() int64 { return p.r.Size() }

func (p placeReader) Open(ctx context.Context) (io.ReadCloser, error) {
	body, err := p.r.Open(ctx)
	if err != nil {
		return nil, p.mark(err)
	}
	return placeBody{body, p}, nil
}

func (p placeReader) OpenRange(ctx context.Context, off, n int64) (io.ReadCloser, error) {
	body, err := p.r.OpenRange(ctx, off, n)
	if err != nil {
		return nil, p.mark(err)
	}
	return placeBody{body, p}, nil
}

func (p placeReader) mark(err error) error {
	if err == nil || errors.Is(err, io.EOF) {
		return err
	}
	return &placeError{scanID: p.scanID, err: err}
}

type placeBody struct {
	io.ReadCloser
	p placeReader
}

func (b placeBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	return n, b.p.mark(err)
}

// placeError marks an error met while pipeline reads an upload at its location.
type placeError struct {
	scanID string
	err    error
}

func (e *placeError) Error() string { return e.err.Error() }
func (e *placeError) Unwrap() error { return e.err }

// atLocation is the reader of a scan whose upload was written to a tag location, pinned by its ETag.
func (w *Worker) atLocation(ctx context.Context, job *queue.Job) (placeReader, error) {
	row, err := w.Records.Get(ctx, job.ID)
	if err != nil {
		return placeReader{}, w.fromDB(ctx, err)
	}
	at, ok, err := stored(row)
	switch {
	case err != nil:
		return placeReader{}, err
	case !ok:
		return placeReader{}, fmt.Errorf("worker: scan %s: its row has no stored_at", job.ID)
	}
	at.ETag = job.ETag
	return placeReader{r: w.Locations.Reader(at, job.Size), scanID: job.ID}, nil
}
