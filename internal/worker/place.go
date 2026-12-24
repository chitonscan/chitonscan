package worker

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"unicode"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/obs"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/records"
	"github.com/chitonscan/chitonscan/internal/storage"
	"github.com/chitonscan/chitonscan/internal/store"
)

// Locations is storage: delivering to a location, reading and recording at one, and probing them.
type Locations interface {
	Deliver(ctx context.Context, src storage.Source, to config.Location, name string, h storage.Hashes) error
	Open(ctx context.Context, loc config.Location, path string) (storage.Reader, storage.Origin, error)
	Pinned(loc config.Location, path string, o storage.Origin) (storage.Reader, error)
	Record(ctx context.Context, loc config.Location, path string, o storage.Origin, r storage.Outcome) error
	Probe(ctx context.Context) map[string]bool
}

// The kinds of a place task, and the task, which storage defines because the web role makes it too.
const (
	placeDeliver = storage.PlaceDeliver
	placeRecord  = storage.PlaceRecord
	placeHold    = storage.PlaceHold
	placeDiscard = storage.PlaceDiscard
)

type placeTask = storage.PlaceTask

// The timeline entries and metric results of a held upload's end.
const (
	eventMovedByUser = "moved_by_user"
	eventDiscarded   = "discarded"
	eventExpired     = "expired"
)

// The values of a scan's placement.
const (
	placementNone    = "none"
	placementPending = "pending"
	placementDone    = "done"
	placementFailed  = "failed"
	placementHeld    = "held"
	placementDiscard = "discarded"
	placementExpired = "expired"
)

// maxSignatures is the longest value of the signatures tag, which S3 limits.
const maxSignatures = 256

// signatures are the names of the signatures a result found, each once, in order, separated by a space. S3 allows a tag
// only letters, digits and "_ . : / = + - @" (and spaces), so any other character in a name becomes "_". Where they do
// not fit the tag they are cut at a whole signature and end with the count of those left out: "Sig.A Sig.B +12 more".
// The tag is always written.
func signatures(findings []records.Finding) string {
	var names []string
	seen := map[string]bool{}
	for _, f := range findings {
		name := strings.Map(tagRune, f.Signature)
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	if all := strings.Join(names, " "); len(all) <= maxSignatures {
		return all
	}
	// The most whole signatures that leave room for the count of the rest.
	kept, size := 0, 0
	for i, n := range names {
		size += len(n)
		if i > 0 {
			size++
		}
		if size+1+len(more(len(names)-i-1)) > maxSignatures {
			break
		}
		kept = i + 1
	}
	if kept == 0 {
		return more(len(names))
	}
	return strings.Join(names[:kept], " ") + " " + more(len(names)-kept)
}

// tagRune is r if an S3 tag value may hold it as part of a name, otherwise "_".
func tagRune(r rune) rune {
	if r < unicode.MaxASCII && (unicode.IsLetter(r) || unicode.IsDigit(r)) || strings.ContainsRune("_.:/=+-@", r) {
		return r
	}
	return '_'
}

// more is the tail of a cut list: how many signatures it leaves out.
func more(n int) string { return fmt.Sprintf("+%d more", n) }

// plan says what becomes of the artefact of a scan that is completing: the place task it is to have, or none, and the
// placement the row is completed with. A scan with no storage location has neither.
func (w *Worker) plan(job *queue.Job, c records.Completion) (*placeTask, string) {
	switch {
	case job.Storage == "":
		return nil, ""
	case job.Ref:
		return w.planReference(job, c)
	case job.Via != viaUI:
		return nil, ""
	}
	// An interactive upload goes where its result says.
	if c.Outcome == queue.OutcomeFailed && c.Reason == queue.ReasonCancelled {
		return &placeTask{Kind: placeHold, Reason: queue.ReasonCancelled}, placementPending
	}
	loc, ok := w.Config().Locations[job.Storage]
	if !ok {
		// The clean target is gone, so where else it goes is not known: held, as a delivery that cannot be made.
		return &placeTask{Kind: placeHold, Reason: storage.ReasonStorageUnavailable}, placementPending
	}
	target := storage.Destination(loc, c.Outcome, c.Caution)
	if target == "delete" {
		return nil, placementDone
	}
	name := job.Target
	if name == "" {
		name = job.ID
	}
	return &placeTask{Kind: placeDeliver, To: target, Name: name, SHA256: job.SHA256, Size: job.Size}, placementPending
}

// planReference is the recording of a reference's outcome at its origin: clean, pua or infected, and unsure for a
// result that is flagged treat with caution, or Rejected, or Failed (other than cancelled) once the object was read.
// A cancelled scan says nothing about the object and leaves it as it is.
func (w *Worker) planReference(job *queue.Job, c records.Completion) (*placeTask, string) {
	result := ""
	switch {
	case c.Outcome == queue.OutcomeInfected:
		result = "infected"
	case c.Outcome == queue.OutcomeClean && !c.Caution:
		result = "clean"
	case c.Outcome == queue.OutcomePUA && !c.Caution:
		result = "pua"
	case c.Outcome == queue.OutcomeFailed && c.Reason == queue.ReasonCancelled:
	default:
		result = "unsure"
	}
	if result == "" || job.Origin == "" {
		return nil, ""
	}
	var o storage.Origin
	if err := json.Unmarshal([]byte(job.Origin), &o); err != nil {
		w.Log.Warn("worker: the job record's origin", "scan", job.ID, "error", err)
		return nil, ""
	}
	return &placeTask{Kind: placeRecord, To: job.Storage, Name: job.Target, Origin: o, Outcome: storage.Outcome{
		Result: result, ScanID: job.ID, Signatures: signatures(c.Findings), SHA256: job.SHA256}}, placementPending
}

// queuePlace queues the place task.
func (w *Worker) queuePlace(ctx context.Context, scanID string, t *placeTask) error {
	payload, err := json.Marshal(t)
	if err != nil {
		return fmt.Errorf("worker: the place task: %w", err)
	}
	return w.enqueue(ctx, queue.Task{Kind: queue.KindPlace, ScanID: scanID, Payload: payload})
}

// Place makes the placement of a completed scan. A fault that may pass is returned, to be tried again; any other
// ends it: an upload is held for its user, and a reference is marked failed.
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
	case row.Placement != placementPending:
		return w.placed(ctx, row) // done by an earlier attempt: only what follows is made sure of
	}
	if t.Kind == placeDiscard || t.ByUser {
		if gone, err := w.originalGone(ctx, row); err != nil {
			return err
		} else if gone {
			return w.expire(ctx, row, placementPending)
		}
	}
	if t.Kind == placeDiscard {
		return w.discard(ctx, row)
	}
	if t.ByUser && t.SHA256 == "" {
		if err := w.hashOriginal(ctx, row, &t); err != nil {
			return err
		}
	}
	err = w.placeNow(ctx, row, t)
	switch {
	case err == nil && t.ByUser:
		return w.movedByUser(ctx, row, t)
	case err == nil:
		return w.end(ctx, row, placementDone, "", t.To, t.Kind)
	case ctx.Err() != nil:
		return fmt.Errorf("%w: %w", queue.ErrNotYet, err)
	case storage.Retryable(err):
		return err // tried again, up to max_attempts, and then PlaceGaveUp
	}
	reason, ok := storage.ReasonOf(err)
	if !ok {
		return err
	}
	return w.failPlacement(ctx, row, t.Kind, reason)
}

// placeNow does the work of a placement.
func (w *Worker) placeNow(ctx context.Context, row *records.Scan, t placeTask) error {
	if t.Kind == placeHold {
		return &storage.Error{Reason: t.Reason, Err: errors.New("held for its user")}
	}
	loc, ok := w.Config().Locations[t.To]
	if !ok {
		return &storage.Error{Reason: storage.ReasonStorageUnavailable, Err: fmt.Errorf("location %q is gone", t.To)}
	}
	switch t.Kind {
	case placeDeliver:
		src := func(ctx context.Context) (io.ReadCloser, error) { return w.Store.Get(ctx, originalKey(row.ID)) }
		return w.Locations.Deliver(ctx, src, loc, t.Name, storage.Hashes{SHA256: t.SHA256, Size: t.Size})
	case placeRecord:
		return w.Locations.Record(ctx, loc, t.Name, t.Origin, t.Outcome)
	}
	return fmt.Errorf("worker: place task kind %q", t.Kind)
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
	case row.Placement != placementPending:
		return w.placed(ctx, row)
	}
	reason := storage.ReasonStorageUnavailable
	if t.Kind == placeHold {
		reason = t.Reason
	}
	return w.failPlacement(ctx, row, t.Kind, reason)
}

// failPlacement ends a placement that cannot be made. An upload is held for its user, with its original; a reference
// is marked failed. Either way the scan's outcome stands.
func (w *Worker) failPlacement(ctx context.Context, row *records.Scan, kind, reason string) error {
	if row.ByReference || kind == placeRecord {
		return w.end(ctx, row, placementFailed, reason, "", kind)
	}
	return w.hold(ctx, row, kind, reason)
}

// originalGone is whether a held upload's original is no longer in the working bucket.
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

// expire ends a held upload that the bucket no longer has: its placement is expired, but only from the placement
// the caller saw (held for retention, pending for a move or discard), so that a move that has completed meanwhile is
// not overwritten.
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

// discard deletes a held upload's original, at its user's request.
func (w *Worker) discard(ctx context.Context, row *records.Scan) error {
	if err := w.Store.DeleteScan(ctx, row.ID, false); err != nil {
		return w.fromStore(ctx, err)
	}
	if err := w.Records.SetPlacement(ctx, row.ID, records.Placement{State: placementDiscard}); err != nil {
		return w.fromDB(ctx, err)
	}
	w.endEvent(ctx, row, eventDiscarded, nil)
	return nil
}

// movedByUser ends a held upload's move: delivered, so the original goes, and the timeline says who moved it.
func (w *Worker) movedByUser(ctx context.Context, row *records.Scan, t placeTask) error {
	err := w.Records.SetPlacement(ctx, row.ID, records.Placement{State: placementDone, PlacedTo: t.To})
	if err != nil {
		return w.fromDB(ctx, err)
	}
	w.endEvent(ctx, row, eventMovedByUser, map[string]string{"to": t.To})
	if err := w.Store.DeleteScan(ctx, row.ID, false); err != nil {
		return w.fromStore(ctx, err)
	}
	return nil
}

// endEvent writes a held upload's end into the timeline and counts it. A timeline that cannot be written does not
// undo the end.
func (w *Worker) endEvent(ctx context.Context, row *records.Scan, event string, detail any) {
	obs.Placements.WithLabelValues("upload", event, "").Inc()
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

// hold holds an upload: its original is tagged, its other objects are deleted, and the row says so. An original that
// is gone cannot be held, and the placement is failed.
func (w *Worker) hold(ctx context.Context, row *records.Scan, kind, reason string) error {
	expires, err := w.Store.Hold(ctx, originalKey(row.ID))
	switch {
	case errors.Is(err, store.ErrNotFound):
		return w.end(ctx, row, placementFailed, reason, "", kind)
	case err != nil:
		return w.fromStore(ctx, err)
	}
	if err := w.Store.DeleteScan(ctx, row.ID, true); err != nil {
		return w.fromStore(ctx, err)
	}
	p := records.Placement{State: placementHeld, Reason: reason}
	if !expires.IsZero() {
		p.HeldUntil = &expires
	}
	if err := w.Records.SetPlacement(ctx, row.ID, p); err != nil {
		return w.fromDB(ctx, err)
	}
	obs.Placements.WithLabelValues(kindOf(row, kind), placementHeld, reason).Inc()
	w.publishHeld(ctx, row)
	return w.after(ctx, row)
}

// end records how a placement ended, deletes what the scan left in the working bucket and makes sure of the callback.
func (w *Worker) end(ctx context.Context, row *records.Scan, state, reason, placedTo, kind string) error {
	err := w.Records.SetPlacement(ctx, row.ID, records.Placement{State: state, Reason: reason, PlacedTo: placedTo})
	if err != nil {
		return w.fromDB(ctx, err)
	}
	obs.Placements.WithLabelValues(kindOf(row, kind), state, reason).Inc()
	if err := w.Store.DeleteScan(ctx, row.ID, false); err != nil {
		return w.fromStore(ctx, err)
	}
	return w.after(ctx, row)
}

// placed is what a task that finds the placement already made does: the working copy is gone, and the callback is
// queued, as the earlier attempt may have stopped before either.
func (w *Worker) placed(ctx context.Context, row *records.Scan) error {
	if row.Placement == placementDone || row.Placement == placementFailed {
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

func kindOf(row *records.Scan, kind string) string {
	if row.ByReference || kind == placeRecord {
		return "reference"
	}
	return "upload"
}

// Storage is the periodic probe of the locations: storage_location_up for each.
func (w *Worker) Storage(ctx context.Context) error {
	up := w.Locations.Probe(ctx)
	obs.StorageLocationUp.Reset() // a location that is gone is not left reading as it was
	for name, ok := range up {
		v := 0.0
		if ok {
			v = 1
		}
		obs.StorageLocationUp.WithLabelValues(name).Set(v)
	}
	if n, err := w.Records.CountHeld(ctx); err == nil {
		obs.HeldUploads.Set(float64(n))
	}
	return nil
}

// A reference is read in its location: in place when its bucket is versioned, and otherwise into the working copy.

// openReference reads the artefact a reference names, records its hashes and origin, and says whether the scan was
// decided here (it could not be read, or is too large) or meanwhile.
func (w *Worker) openReference(ctx context.Context, job *queue.Job) (done bool, err error) {
	loc, ok := w.Config().Locations[job.Storage]
	if !ok || !loc.Reference {
		return true, w.referenceFailed(ctx, job, "the storage location is not available for references")
	}
	r, origin, err := w.Locations.Open(ctx, loc, job.Target)
	switch {
	case err == nil:
	case errors.Is(err, storage.ErrGone):
		return true, w.referenceFailed(ctx, job, "the artefact is not in the location, or is not a regular file")
	default:
		return false, w.fromLocations(ctx, err)
	}
	limit := int64(w.Config().Settings.ScanMaxTotalBytes)
	if origin.Size > limit {
		return true, w.decide(ctx, job.ID, queue.OutcomeRejected, queue.ReasonTooLarge)
	}
	body, err := r.Open(ctx)
	if err != nil {
		return w.readFailed(ctx, job, err)
	}
	defer func() { _ = body.Close() }()
	var hashes store.Hashes
	if origin.InPlace() {
		hashes, err = store.Hash(body, limit)
	} else {
		hashes, err = w.Store.Put(ctx, originalKey(job.ID), body, limit)
	}
	switch {
	case err == nil:
	case errors.Is(err, store.ErrTooLarge):
		return true, w.decide(ctx, job.ID, queue.OutcomeRejected, queue.ReasonTooLarge)
	case ctx.Err() != nil:
		return false, fmt.Errorf("%w: %w", queue.ErrNotYet, err)
	default:
		return w.readFailed(ctx, job, err)
	}
	if hashes.Size != origin.Size {
		return true, w.referenceFailed(ctx, job, "the artefact changed while it was read")
	}
	recorded, err := json.Marshal(origin)
	if err != nil {
		return false, fmt.Errorf("worker: the origin: %w", err)
	}
	change := queue.PhaseChange{
		From: queue.PhaseActive, To: queue.PhaseActive,
		SHA256: hex.EncodeToString(hashes.SHA256), SHA1: hex.EncodeToString(hashes.SHA1),
		MD5: hex.EncodeToString(hashes.MD5), Size: hashes.Size, Entropy: hashes.Entropy,
		Set: queue.Job{Origin: string(recorded), InPlace: origin.InPlace()},
	}
	if err := w.Queue.SetPhase(ctx, job.ID, change); err != nil {
		if errors.Is(err, queue.ErrAlreadyDecided) {
			return true, w.enqueue(ctx, queue.Task{Kind: queue.KindFinish, ScanID: job.ID})
		}
		return false, w.fromQueue(ctx, err)
	}
	job.SHA256, job.SHA1, job.MD5, job.Size = change.SHA256, change.SHA1, change.MD5, change.Size
	job.Entropy = change.Entropy
	job.Origin, job.InPlace = change.Set.Origin, change.Set.InPlace
	return false, nil
}

// readFailed sorts an error from reading the artefact: it is gone or changed, the location is down, or the working
// store is.
func (w *Worker) readFailed(ctx context.Context, job *queue.Job, err error) (bool, error) {
	switch {
	case errors.Is(err, storage.ErrGone):
		return true, w.referenceFailed(ctx, job, "the artefact is gone or has changed")
	case storage.Retryable(err):
		return false, w.fromLocations(ctx, err)
	}
	return false, w.fromStore(ctx, err)
}

// fromLocations sorts an error from a location: one that may pass is not yet possible, and counts for nothing.
func (w *Worker) fromLocations(ctx context.Context, err error) error {
	if storage.Retryable(err) {
		return w.notYet(ctx, err)
	}
	return err
}

// referenceFailed decides a reference that cannot be read Failed fetch_failed, keeping why as the failed prepare part.
func (w *Worker) referenceFailed(ctx context.Context, job *queue.Job, detail string) error {
	return w.fetchFailed(ctx, job.ID, detail)
}

// placeReader is a reference read in place, as pipeline reads it. What it fails with is marked, so that a version that
// has gone ends the scan and a location that is down is waited for.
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

// placeError marks an error met while pipeline reads an artefact in place.
type placeError struct {
	scanID string
	err    error
}

func (e *placeError) Error() string { return e.err.Error() }
func (e *placeError) Unwrap() error { return e.err }

// inPlace is the reader of a scan whose artefact is read in its location.
func (w *Worker) inPlace(job *queue.Job) (placeReader, error) {
	loc, ok := w.Config().Locations[job.Storage]
	if !ok {
		return placeReader{}, fmt.Errorf("worker: scan %s: location %q is gone", job.ID, job.Storage)
	}
	var o storage.Origin
	if err := json.Unmarshal([]byte(job.Origin), &o); err != nil {
		return placeReader{}, fmt.Errorf("worker: scan %s: the job record's origin: %w", job.ID, err)
	}
	r, err := w.Locations.Pinned(loc, job.Target, o)
	if err != nil {
		return placeReader{}, err
	}
	return placeReader{r: r, scanID: job.ID}, nil
}
