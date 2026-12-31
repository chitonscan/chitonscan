package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/chitonscan/chitonscan/internal/obs"
	"github.com/chitonscan/chitonscan/internal/pipeline"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/records"
	"github.com/chitonscan/chitonscan/internal/storage"
)

// The keys under which partDone keeps what a step found that is not a numbered part.
const (
	keyPrepare = "prepare"
	keyWhole   = "whole"
	keyWalk    = "walk"
)

// eventReplyDiscarded is the timeline entry for a reply of clamd's that was set aside.
const eventReplyDiscarded = "reply_discarded"

// Prepare runs the checks before the scan. A prepare taken after queuedUntil, before its work started, ends the scan
// queue_timeout. The first take sets the deadline. A decision ends with finish queued; otherwise the scan moves to
// stage scan, its row to running, and scan is queued.
func (w *Worker) Prepare(ctx context.Context, job *queue.Job) error {
	now := w.now()
	// A webhook that has not been fetched expires, whatever else is the case.
	if job.ExpiresAt > 0 && job.SHA256 == "" && now.Unix() >= job.ExpiresAt {
		return w.decide(ctx, job.ID, queue.OutcomeFailed, queue.ReasonExpired)
	}
	if job.Deadline == 0 {
		if job.QueuedUntil > 0 && now.Unix() > job.QueuedUntil {
			return w.decide(ctx, job.ID, queue.OutcomeFailed, queue.ReasonQueueTimeout)
		}
		deadline := now.Add(time.Duration(w.Config().Settings.ScanTimeout)).Unix()
		if done, err := w.set(ctx, job.ID, queue.Job{Deadline: deadline}); done || err != nil {
			return err
		}
	}

	switch {
	case job.SHA256 == "" && job.WebhookJSON != "":
		// An artefact to fetch: a webhook's, or the address a MetaDefender request gave.
		if done, err := w.fetch(ctx, job); done || err != nil {
			return err
		}
	}
	// What was corrected for this content applies to this scan.
	if done, err := w.corrections(ctx, job); done || err != nil {
		return err
	}
	a, err := w.artefact(ctx, job)
	if err != nil {
		return err
	}
	// The scan is scanned under the profile of the worker that first takes it.
	if job.Profile == "" {
		job.Profile = w.profile(ctx)
		if done, err := w.set(ctx, job.ID, queue.Job{Profile: job.Profile}); done || err != nil {
			return err
		}
	} else if err := w.meetProfile(ctx, job); err != nil {
		return err
	}
	if done, err := w.fromCache(ctx, job); done || err != nil {
		return err
	}
	prepared, err := w.Pipeline.Prepare(ctx, a)
	if err != nil {
		return w.fromPipeline(ctx, err, w.Inspector)
	}
	next := queue.Job{Stage: queue.StageScan, Task: queue.KindScan, Format: prepared.Type}
	if prepared.NeedsPassword {
		// The checks left are the scan stage's, which waits for the password: nothing is recorded of what Prepare
		// found, since the run that has the password finds it again.
		next.Deferred = queue.DeferredPending
	} else {
		done, split, err := w.judged(ctx, job, prepared)
		if done || err != nil {
			return err
		}
		next.Split = split
	}
	if done, err := w.set(ctx, job.ID, next); done || err != nil {
		return err
	}
	if err := w.Records.SetRunning(ctx, job.ID); err != nil {
		return w.fromDB(ctx, err)
	}
	return w.enqueue(ctx, queue.Task{Kind: queue.KindScan, ScanID: job.ID})
}

// judged records what Prepare found and ends the scan if that decides it. done is true when it did, or when the scan
// was decided meanwhile. split is the record of the split of an archive that is to be walked, if there is one.
func (w *Worker) judged(ctx context.Context, job *queue.Job, prepared pipeline.Prepared) (done bool, split string,
	err error) {
	countHashMatches(prepared.Found)
	found, err := prepared.Found.Queue()
	if err != nil {
		return false, "", err
	}
	// partDone decides an infected scan itself, and queues finish.
	if err := w.Queue.PartDone(ctx, job.ID, keyPrepare, found, false); err != nil {
		return false, "", w.fromQueue(ctx, err)
	}
	if prepared.Decided {
		if prepared.Found.Infected {
			return true, "", nil
		}
		return true, "", w.decide(ctx, job.ID, queue.OutcomeRejected, prepared.Found.Reason)
	}
	if prepared.Split != nil { // an archive at or below the file limit that is to be walked
		split, err = splitRecord(prepared.Split)
	}
	return false, split, err
}

// checks runs the checks that Prepare left for the password, with the password if there is one: the same Prepare, so
// that every check runs, in order, before anything is scanned. Without one it is the wait. done is true when the scan
// was decided or waits.
func (w *Worker) checks(ctx context.Context, job *queue.Job, a *pipeline.Artefact) (done bool, err error) {
	prepared, err := w.Pipeline.Prepare(ctx, *a)
	if err != nil {
		return true, w.fromPipeline(ctx, err, w.Inspector)
	}
	if prepared.NeedsPassword {
		return true, w.waitForPassword(ctx, job)
	}
	done, split, err := w.judged(ctx, job, prepared)
	if done || err != nil {
		return true, err
	}
	next := queue.Job{Format: prepared.Type, Split: split, Deferred: queue.DeferredDone}
	if done, err := w.set(ctx, job.ID, next); done || err != nil {
		return true, err
	}
	job.Format, job.Split, job.Deferred = prepared.Type, split, queue.DeferredDone
	a.Type = prepared.Type
	return false, nil
}

// waitForPassword moves the scan to awaiting_password and tells the user, whose scan it is, that it needs one. The wait
// pushes the deadline out by its own length, so that it cannot use up the scan's time; a scan waits once. A scan
// already waiting, the task having run before, is left as it is.
func (w *Worker) waitForPassword(ctx context.Context, job *queue.Job) error {
	wait := time.Duration(w.Config().Settings.ScanPasswordWait)
	err := w.Queue.SetPhase(ctx, job.ID, queue.PhaseChange{From: queue.PhaseActive, To: queue.PhaseAwaitingPassword,
		Set: queue.Job{WaitUntil: w.now().Add(wait).Unix(), Deadline: job.Deadline + int64(wait/time.Second)}})
	switch {
	case errors.Is(err, queue.ErrAlreadyDecided):
		return w.enqueue(ctx, queue.Task{Kind: queue.KindFinish, ScanID: job.ID})
	case errors.Is(err, queue.ErrPhase):
		return nil
	case err != nil:
		return w.fromQueue(ctx, err)
	}
	userID := ""
	if row, err := w.Records.Get(ctx, job.ID); err == nil && row.UserID != nil {
		userID = *row.UserID
	}
	w.Queue.Publish(ctx, userID, job, queue.Event{Type: queue.EventPasswordRequired, ScanID: job.ID})
	return nil
}

// Scan scans the artefact. A whole scan's result is its single part, which decides the scan; a chunked or walked scan
// emits its parts through emit, and ends with the end of the walk and what the walk itself found. A whole scan that
// could not look at all of an archive is followed by its walk.
func (w *Worker) Scan(ctx context.Context, job *queue.Job, emit func(queue.Part) error) error {
	if err := w.Signatures.Ready(); err != nil {
		return w.notYet(ctx, err)
	}
	a, err := w.artefact(ctx, job)
	if err != nil {
		return err
	}
	if err := w.meetProfile(ctx, job); err != nil {
		return err
	}
	if job.Deferred == queue.DeferredPending {
		if done, err := w.checks(ctx, job, &a); done || err != nil {
			return err
		}
	}
	if done, err := w.split(ctx, job, &a); done || err != nil {
		return err
	}
	scanned, err := w.Pipeline.Scan(ctx, a, emit)
	if err != nil {
		return w.fromPipeline(ctx, err, w.scanners())
	}
	if scanned.NeedsPassword {
		return w.waitForPassword(ctx, job)
	}
	// The profile at the end of the scan, before anything it found can decide the scan, so that finish sees nocache.
	if err := w.meetProfile(ctx, job); err != nil {
		return err
	}
	if scanned.Walk != nil {
		// What is kept beside the walk goes first: once the split is recorded, a retry goes straight to the walk.
		if err := w.partDone(ctx, job.ID, keyWhole, scanned.Result, false); err != nil {
			return err
		}
		if done, err := w.record(ctx, job.ID, scanned.Walk); done || err != nil {
			return err
		}
		a.Split = scanned.Walk
		if scanned, err = w.Pipeline.Scan(ctx, a, emit); err != nil {
			return w.fromPipeline(ctx, err, w.scanners())
		}
		if scanned.NeedsPassword {
			return w.waitForPassword(ctx, job)
		}
		if err := w.meetProfile(ctx, job); err != nil {
			return err
		}
	}
	if scanned.Single {
		return w.partDone(ctx, job.ID, keyWhole, scanned.Result, true)
	}
	if err := w.partDone(ctx, job.ID, keyWalk, scanned.Result, true); err != nil {
		return err
	}
	_, err = w.set(ctx, job.ID, queue.Job{Stage: queue.StageParts})
	return err
}

func (w *Worker) partDone(ctx context.Context, scanID, key string, r pipeline.PartResult, endOfWalk bool) error {
	q, err := r.Queue()
	if err != nil {
		return err
	}
	return w.fromQueue(ctx, w.Queue.PartDone(ctx, scanID, key, q, endOfWalk))
}

// split sets how the artefact is cut into parts, if it is: as the job record has it, or else as the settings give,
// recorded before anything is cut, so that a retry cuts the same bytes. done is true when the scan was decided
// meanwhile.
func (w *Worker) split(ctx context.Context, job *queue.Job, a *pipeline.Artefact) (done bool, err error) {
	if job.Split != "" {
		if err := json.Unmarshal([]byte(job.Split), &a.Split); err != nil {
			return false, fmt.Errorf("worker: the job record's split: %w", err)
		}
		return false, nil
	}
	if a.Split = w.Pipeline.Split(*a); a.Split == nil {
		return false, nil
	}
	return w.record(ctx, job.ID, a.Split)
}

// record writes the split to the job record.
func (w *Worker) record(ctx context.Context, scanID string, s *pipeline.Split) (done bool, err error) {
	record, err := splitRecord(s)
	if err != nil {
		return false, err
	}
	return w.set(ctx, scanID, queue.Job{Split: record})
}

func splitRecord(s *pipeline.Split) (string, error) {
	b, err := json.Marshal(s)
	if err != nil {
		return "", fmt.Errorf("worker: split: %w", err)
	}
	return string(b), nil
}

// Part scans one part; the queue keeps its result.
func (w *Worker) Part(ctx context.Context, job *queue.Job, p queue.Part) (queue.PartResult, error) {
	if err := w.Signatures.Ready(); err != nil {
		return queue.PartResult{}, w.notYet(ctx, err)
	}
	a, err := w.artefact(ctx, job)
	if err != nil {
		return queue.PartResult{}, err
	}
	if err := w.meetProfile(ctx, job); err != nil {
		return queue.PartResult{}, err
	}
	r, err := w.Pipeline.Part(ctx, a, p)
	if err != nil {
		return queue.PartResult{}, w.fromPipeline(ctx, err, w.scanners())
	}
	if err := w.meetProfile(ctx, job); err != nil {
		return queue.PartResult{}, err
	}
	for _, reply := range r.Detail.Discarded {
		detail := map[string]any{"signature": reply, "part": p.N}
		if err := w.Records.Event(ctx, job.ID, eventReplyDiscarded, detail); err != nil {
			return queue.PartResult{}, w.fromDB(ctx, err)
		}
	}
	return r.Queue()
}

// Finish builds the decided scan's result from what partDone kept, writes it to the scan's row, announces it, deletes
// the artefact and completes the job record, last.
func (w *Worker) Finish(ctx context.Context, job *queue.Job) error {
	parts, err := w.Queue.PartResults(ctx, job.ID)
	if err != nil {
		return w.fromQueue(ctx, err)
	}
	res, err := w.Pipeline.Result(ctx, job, parts)
	if err != nil {
		return err
	}
	findings := make([]records.Finding, len(res.Findings))
	for i, f := range res.Findings {
		findings[i] = records.Finding{Signature: f.Signature, Kind: f.Kind, Severity: f.Severity, Location: f.Location,
			Corrected: f.Corrected}
	}
	c := records.Completion{
		Outcome: res.Outcome, Reason: res.Reason, Detail: res.Detail, Mode: res.Mode, Coverage: res.Coverage,
		SignatureVersion: res.SignatureVersion, DetectedType: res.DetectedType, Caution: res.Caution,
		CautionReasons: res.CautionReasons, Findings: findings,
	}
	if res.Cautions != nil {
		if c.Cautions, err = json.Marshal(res.Cautions); err != nil {
			return fmt.Errorf("worker: cautions: %w", err)
		}
	}
	if res.Corrected {
		applied, err := correctionsOf(job)
		if err != nil {
			return err
		}
		if c.Correction, err = json.Marshal(records.Correction{Result: records.ResultClean, By: applied.By,
			Note: applied.Note, At: applied.At}); err != nil {
			return fmt.Errorf("worker: correction: %w", err)
		}
	}
	setArtefact(&c, job)
	w.toCache(ctx, job, res)
	return w.complete(ctx, job, c)
}

// FinishGaveUp completes a scan whose finish was given up, with the outcome already decided, or failed with
// finish_failed if there is none, in a minimal result without findings.
func (w *Worker) FinishGaveUp(ctx context.Context, job *queue.Job) error {
	if job.Outcome == "" {
		job.Outcome, job.Reason = queue.OutcomeFailed, queue.ReasonFinishFailed
		err := w.Queue.Decide(ctx, job.ID, job.Outcome, job.Reason)
		if errors.Is(err, queue.ErrAlreadyDecided) {
			return err // decided meanwhile: the next attempt completes it with that outcome
		}
		if err != nil {
			return w.fromQueue(ctx, err)
		}
	}
	c := records.Completion{Outcome: job.Outcome, Reason: job.Reason, DetectedType: job.Format}
	setArtefact(&c, job)
	return w.complete(ctx, job, c)
}

// setArtefact sets what is known of the artefact: its size and hash once it was stored.
func setArtefact(c *records.Completion, job *queue.Job) {
	if job.SHA256 != "" {
		size := job.Size
		c.Size, c.SHA256 = &size, job.SHA256
	}
}

// complete is finish's work after the result: the row, then fin:, then the callback or the placement, then the
// artefact, then the job record. Each step is safe to repeat. A scan with a storage location has a placement to make:
// its row is completed with it pending, and the place task follows, which queues the callback and deletes the
// artefact when it is done.
func (w *Worker) complete(ctx context.Context, job *queue.Job, c records.Completion) error {
	var at *storage.At
	if job.Storage != "" {
		row, err := w.Records.Get(ctx, job.ID)
		if err != nil {
			return w.fromDB(ctx, err)
		}
		a, ok, err := stored(row)
		if err != nil {
			return err
		}
		if ok {
			at = &a
		}
	}
	task, placement := w.plan(job, c, at)
	c.Placement = placement
	callback, err := w.wantsCallback(ctx, job)
	if err != nil {
		return err
	}
	if callback {
		// A repeated finish leaves the row as it was, callback_until included.
		c.CallbackPending = true
		until := w.now().Add(time.Duration(w.Config().Settings.CallbackRetryFor))
		c.CallbackUntil = &until
	}
	received, err := w.Records.Complete(ctx, job.ID, c)
	if err != nil {
		return w.fromDB(ctx, err)
	}
	if !received.IsZero() { // the row was completed now, not by an earlier attempt
		countCompleted(job.Via, c, w.now().Sub(received))
	}
	if err := w.Queue.Finished(ctx, job.ID); err != nil {
		return w.fromQueue(ctx, err)
	}
	w.publishCompleted(ctx, job)
	if task != nil {
		// The original is kept until the upload is placed, or held.
		if err := w.Store.DeleteScan(ctx, job.ID, true); err != nil {
			return w.fromStore(ctx, err)
		}
		if err := w.queuePlace(ctx, job.ID, task); err != nil {
			return err
		}
		return w.fromQueue(ctx, w.Queue.Complete(ctx, job.ID))
	}
	if callback {
		if err := w.queueCallbackOf(ctx, job); err != nil {
			return err
		}
	}
	if err := w.Store.DeleteScan(ctx, job.ID, false); err != nil {
		return w.fromStore(ctx, err)
	}
	return w.fromQueue(ctx, w.Queue.Complete(ctx, job.ID))
}

// decide decides the scan and queues finish; a scan already decided only has finish made sure of.
func (w *Worker) decide(ctx context.Context, scanID, outcome, reason string) error {
	if err := w.Queue.Decide(ctx, scanID, outcome, reason); err != nil && !errors.Is(err, queue.ErrAlreadyDecided) {
		return w.fromQueue(ctx, err)
	}
	return w.enqueue(ctx, queue.Task{Kind: queue.KindFinish, ScanID: scanID})
}

// set writes fields of an active, undecided scan's record. done is true when the scan was decided meanwhile, and
// finish has been made sure of.
func (w *Worker) set(ctx context.Context, scanID string, fields queue.Job) (done bool, err error) {
	err = w.Queue.SetPhase(ctx, scanID, queue.PhaseChange{From: queue.PhaseActive, To: queue.PhaseActive, Set: fields})
	if errors.Is(err, queue.ErrAlreadyDecided) {
		return true, w.enqueue(ctx, queue.Task{Kind: queue.KindFinish, ScanID: scanID})
	}
	if err != nil {
		return false, w.fromQueue(ctx, err)
	}
	return false, nil
}

func (w *Worker) enqueue(ctx context.Context, t queue.Task) error {
	return w.fromQueue(ctx, w.Queue.Enqueue(ctx, t))
}

// countHashMatches counts the whole-file hash matches the checks found, by source.
func countHashMatches(r pipeline.PartResult) {
	for _, f := range r.Detail.Findings {
		switch {
		case f.Kind == pipeline.KindPolicy:
		case strings.HasPrefix(f.Signature, "Blocklist."):
			obs.HashMatches.WithLabelValues("blocklist").Inc()
		default:
			obs.HashMatches.WithLabelValues("engine").Inc()
		}
	}
}

// countCompleted counts a completed scan.
func countCompleted(via string, c records.Completion, took time.Duration) {
	obs.ScansCompleted.WithLabelValues(via, c.Outcome).Inc()
	obs.ScanOutcomes.WithLabelValues(c.Outcome, c.Reason).Inc()
	obs.ScanDuration.WithLabelValues(via, c.Mode).Observe(took.Seconds())
	for _, r := range c.CautionReasons {
		obs.CautionFlags.WithLabelValues(r).Inc()
	}
}

// corrections reads what is recorded for the content, once its SHA-256 is known, and keeps it in the job record.
func (w *Worker) corrections(ctx context.Context, job *queue.Job) (done bool, err error) {
	if job.SHA256 == "" {
		return false, nil
	}
	c, err := w.Records.Corrections(ctx, job.SHA256)
	if err != nil {
		return true, w.fromDB(ctx, err)
	}
	if len(c.Signatures) == 0 && len(c.Reasons) == 0 {
		return false, nil
	}
	b, err := json.Marshal(c)
	if err != nil {
		return true, fmt.Errorf("worker: corrections: %w", err)
	}
	job.Corrected = string(b)
	return w.set(ctx, job.ID, queue.Job{Corrected: job.Corrected})
}
