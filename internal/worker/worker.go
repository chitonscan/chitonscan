// Package worker is what each task does: the stage functions that queue runs, and the worker pod's signature watch.
// It holds no logic about content (pipeline's) and no storage code (store's and records').
package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/db"
	"github.com/chitonscan/chitonscan/internal/engine"
	"github.com/chitonscan/chitonscan/internal/notify"
	"github.com/chitonscan/chitonscan/internal/obs"
	"github.com/chitonscan/chitonscan/internal/pipeline"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/records"
	"github.com/chitonscan/chitonscan/internal/storage"
	"github.com/chitonscan/chitonscan/internal/store"
)

// Pipeline is pipeline.
type Pipeline interface {
	Prepare(ctx context.Context, in pipeline.Artefact) (pipeline.Prepared, error)
	Split(in pipeline.Artefact) *pipeline.Split
	Scan(ctx context.Context, in pipeline.Artefact, emit func(queue.Part) error) (pipeline.Scanned, error)
	Part(ctx context.Context, in pipeline.Artefact, p queue.Part) (pipeline.PartResult, error)
	Result(ctx context.Context, job *queue.Job, results map[string]queue.PartResult) (pipeline.Result, error)
	Blocked(size int64, h pipeline.Hashes) bool
	RARVersion(ctx context.Context) string
}

// Queue is queue.Client.
type Queue interface {
	Decide(ctx context.Context, scanID, outcome, reason string) error
	SetPhase(ctx context.Context, scanID string, ch queue.PhaseChange) error
	Enqueue(ctx context.Context, t queue.Task) error
	Passwords(ctx context.Context, scanID string) ([]obs.Secret, error)
	PartDone(ctx context.Context, scanID, key string, r queue.PartResult, endOfWalk bool) error
	PartResults(ctx context.Context, scanID string) (map[string]queue.PartResult, error)
	Finished(ctx context.Context, scanID string) error
	Publish(ctx context.Context, userID string, job *queue.Job, e queue.Event)
	WriteHeartbeat(ctx context.Context, h queue.Heartbeat) error
	Complete(ctx context.Context, scanID string) error
	SetNoCache(ctx context.Context, scanID string) error
	// For the lost-scan check.
	Job(ctx context.Context, scanID string) (*queue.Job, error)
	Release(ctx context.Context, scanID string) error
	TaskQueued(ctx context.Context, kind, scanID string) (bool, error)
	Requeue(ctx context.Context, t queue.Task) error
	DropWaitingCopy(ctx context.Context, scanID string) (bool, error)
	Admitted(ctx context.Context) ([]queue.Admission, error)
	Unadmit(ctx context.Context, scanID, owner string) error
}

// Fetcher is fetch: an artefact's body, given to sink. It fails with a *fetch.Error when the artefact cannot be
// retrieved; an error that is sink's own is returned as it is.
type Fetcher interface {
	Fetch(ctx context.Context, rawURL string, token obs.Secret, sink func(io.Reader) error) error
}

// Notifier is notify: one attempt at a callback.
type Notifier interface {
	Send(ctx context.Context, scanID string, p notify.Payload) (notify.Result, time.Duration, error)
}

// Store is the working bucket.
type Store interface {
	Put(ctx context.Context, key string, r io.Reader, max int64) (store.Hashes, error)
	Get(ctx context.Context, key string) (io.ReadCloser, error)
	GetRange(ctx context.Context, key string, off, n int64) (io.ReadCloser, error)
	DeleteScan(ctx context.Context, scanID string, keepOriginal bool) error
	// For an upload that is held, and one whose original may still be there.
	Hold(ctx context.Context, key string) (time.Time, error)
	Head(ctx context.Context, key string) (size int64, expires time.Time, err error)
}

// Records is records.
type Records interface {
	SetRunning(ctx context.Context, scanID string) error
	Event(ctx context.Context, scanID, event string, detail any) error
	Complete(ctx context.Context, scanID string, c records.Completion) (receivedAt time.Time, err error)
	Get(ctx context.Context, scanID string) (*records.Scan, error)
	SetCallback(ctx context.Context, scanID, state string, until *time.Time) error
	// For the lost-scan check and retention.
	Unfinished(ctx context.Context, olderThan time.Time) ([]records.Scan, error)
	PendingCallbacks(ctx context.Context, olderThan time.Time) ([]records.Scan, error)
	Delete(ctx context.Context, scanID string) error
	SetResume(ctx context.Context, scanID, callbackURL string) error
	Retain(ctx context.Context, before time.Time) (deleted int, err error)
	SetPlacement(ctx context.Context, scanID string, p records.Placement) error
	PendingPlacements(ctx context.Context, olderThan time.Time) ([]records.Scan, error)
	HeldBefore(ctx context.Context, t time.Time, limit int) ([]records.Scan, error)
	CountHeld(ctx context.Context) (int, error)
	ExpirePlacement(ctx context.Context, scanID, from string) (bool, error)
	// For corrections.
	Corrections(ctx context.Context, sha256 string) (records.Corrected, error)
	SetStored(ctx context.Context, scanID string, at json.RawMessage) error
	SharesFileLocked(ctx context.Context, scanID, sha256 string, storedAt json.RawMessage) (bool, error)
	GiveUp(ctx context.Context, scanID, sha256 string, storedAt json.RawMessage, placement string) (bool, error)
	AbandonChange(ctx context.Context, scanID, reason string) error
}

// Pinger is the inspector, or clamd: whether it answers.
type Pinger interface {
	Ping(ctx context.Context) error
}

// Deps is what New needs.
type Deps struct {
	Queue      Queue
	Store      Store
	Records    Records
	Pipeline   Pipeline
	Inspector  Inspector
	Engine     Pinger
	Fetcher    Fetcher
	Locations  Locations
	Notifier   Notifier
	Cache      Cache  // nil when there is none
	Blocklists Loaded // nil when there is none; the version of the lists clamd has
	Signatures *Signatures
	Config     func() *config.Snapshot
	Log        *slog.Logger
	// Render is the body of the callback of a scan that was asked for in the MetaDefender dialect, which the worker
	// cannot build itself, as it cannot import the package that knows the dialect. Nil when that is not served.
	Render func(*records.Scan) ([]byte, error)
}

// Worker runs the stages of a scan.
type Worker struct {
	Deps
	now        func() time.Time
	retryDelay time.Duration
}

// New returns a Worker.
func New(d Deps) *Worker {
	if d.Log == nil {
		d.Log = slog.New(slog.DiscardHandler)
	}
	return &Worker{Deps: d, now: time.Now, retryDelay: config.RetryDelay}
}

// Handlers are the stages, for queue.Server.
func (w *Worker) Handlers() queue.Handlers {
	return queue.Handlers{Prepare: w.Prepare, Scan: w.Scan, Part: w.Part, Finish: w.Finish, FinishGaveUp: w.FinishGaveUp,
		Place: w.Place, PlaceGaveUp: w.PlaceGaveUp, Callback: w.Callback, Periodic: map[string]func(context.Context) error{
			queue.KindLost: w.Lost, queue.KindRetention: w.Retention, queue.KindStorage: w.Storage,
		}}
}

// Errors are sorted by the dependency that gave them. One that is down, or not ready, is not yet possible: the task
// waits in its slot for up to retry_delay, then goes back without using a retry. Anything else counts towards
// max_attempts, so a file that makes clamd fail, or hang until the engine's ceiling, ends the scan when the task is
// given up, and is not retried for ever.

// notYet waits up to retry_delay, or until ctx ends (the worker is stopping, or the scan was decided), and returns
// queue.ErrNotYet.
func (w *Worker) notYet(ctx context.Context, err error) error {
	t := time.NewTimer(w.retryDelay)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
	return fmt.Errorf("%w: %w", queue.ErrNotYet, err)
}

// fromQueue sorts an error from Valkey.
func (w *Worker) fromQueue(ctx context.Context, err error) error {
	if queue.Unavailable(err) {
		return w.notYet(ctx, err)
	}
	return err
}

// fromDB sorts an error from PostgreSQL.
func (w *Worker) fromDB(ctx context.Context, err error) error {
	if db.Unavailable(err) {
		return w.notYet(ctx, err)
	}
	return err
}

// fromStore sorts an error from the working store.
func (w *Worker) fromStore(ctx context.Context, err error) error {
	if store.Unavailable(err) {
		return w.notYet(ctx, err)
	}
	return err
}

// fromPipeline sorts an error from pipeline, which reads the artefact through the store and asks tool, the inspector
// or clamd. A cancelled ctx is the worker stopping or the scan decided, which the queue tells apart.
func (w *Worker) fromPipeline(ctx context.Context, err error, tool Pinger) error {
	var se *storeError
	var pe *placeError
	switch {
	case ctx.Err() != nil:
		return fmt.Errorf("%w: %w", queue.ErrNotYet, err)
	case errors.As(err, &se):
		return w.fromStore(ctx, se.err)
	case errors.As(err, &pe) && errors.Is(pe.err, storage.ErrGone):
		// An upload that disappears or changes mid-scan ends the scan.
		return w.fetchFailed(ctx, pe.scanID, "the artefact is gone or has changed")
	case errors.As(err, &pe):
		return w.fromLocations(ctx, pe.err)
	}
	pctx, cancel := context.WithTimeout(ctx, w.retryDelay)
	defer cancel()
	// No free slot within the wait is clamd busy with other scans, which is clamd answering.
	if perr := tool.Ping(pctx); perr != nil && !errors.Is(perr, engine.ErrNoSlot) {
		return w.notYet(ctx, fmt.Errorf("%w (not ready: %w)", err, perr))
	}
	return err
}

// clamd is clamd, ready when it answers PING and the signature watch has its version.
type clamd struct{ w *Worker }

func (c clamd) Ping(ctx context.Context) error {
	if err := c.w.Signatures.Ready(); err != nil {
		return err
	}
	return c.w.Engine.Ping(ctx)
}

// scanners are the tools a scan asks: clamd, and for a walk the inspector.
func (w *Worker) scanners() Pinger { return both{clamd{w}, w.Inspector} }

type both [2]Pinger

func (b both) Ping(ctx context.Context) error {
	if err := b[0].Ping(ctx); err != nil {
		return err
	}
	return b[1].Ping(ctx)
}

// storeError marks an error from the working store, met while pipeline reads the artefact.
type storeError struct{ err error }

func (e *storeError) Error() string { return e.err.Error() }
func (e *storeError) Unwrap() error { return e.err }

func fromStore(err error) error {
	if err == nil || errors.Is(err, io.EOF) {
		return err
	}
	return &storeError{err}
}

// reader is the artefact in the working store, as pipeline reads it.
type reader struct {
	st   Store
	key  string
	size int64
}

func (r reader) Open(ctx context.Context) (io.ReadCloser, error) {
	body, err := r.st.Get(ctx, r.key)
	if err != nil {
		return nil, fromStore(err)
	}
	return storeBody{body}, nil
}

func (r reader) OpenRange(ctx context.Context, off, n int64) (io.ReadCloser, error) {
	body, err := r.st.GetRange(ctx, r.key, off, n)
	if err != nil {
		return nil, fromStore(err)
	}
	return storeBody{body}, nil
}

func (r reader) Size() int64 { return r.size }

// storeBody marks the errors of a body read from the store.
type storeBody struct{ io.ReadCloser }

func (b storeBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	return n, fromStore(err)
}

// originalKey is where ingress stores an upload.
func originalKey(scanID string) string { return "artefacts/" + scanID + "/original" }

// artefact is the scan's artefact, as pipeline takes it, with the password given for it.
func (w *Worker) artefact(ctx context.Context, job *queue.Job) (pipeline.Artefact, error) {
	var rd pipeline.Reader = reader{st: w.Store, key: originalKey(job.ID), size: job.Size}
	if job.ETag != "" {
		in, err := w.atLocation(ctx, job)
		if err != nil {
			return pipeline.Artefact{}, err
		}
		rd = in
	}
	a := pipeline.Artefact{
		ScanID: job.ID,
		Reader: rd,
		Hashes: pipeline.Hashes{SHA256: job.SHA256, SHA1: job.SHA1, MD5: job.MD5}, Entropy: job.Entropy,
		Type: job.Format, SignatureVersion: w.Signatures.Version().Signature, Interactive: job.Via == viaUI,
	}
	corrected, err := correctionsOf(job)
	if err != nil {
		return a, err
	}
	a.Corrected = pipeline.Corrected{Signatures: corrected.Signatures, Reasons: corrected.Reasons}
	pw, err := w.Queue.Passwords(ctx, job.ID)
	if err != nil {
		return a, w.fromQueue(ctx, err)
	}
	a.Passwords = pw
	if len(pw) > 0 { // a verdict for content opened with a password is not for a sender without it
		if err := w.noCache(ctx, job); err != nil {
			return a, err
		}
	}
	return a, nil
}
