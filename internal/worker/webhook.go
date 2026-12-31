package worker

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/chitonscan/chitonscan/internal/fetch"
	"github.com/chitonscan/chitonscan/internal/notify"
	"github.com/chitonscan/chitonscan/internal/obs"
	"github.com/chitonscan/chitonscan/internal/pipeline"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/records"
	"github.com/chitonscan/chitonscan/internal/store"
)

// viaWebhook is how a webhook scan was requested.
const (
	viaWebhook      = "webhook"
	viaUI           = "ui"
	viaMetadefender = "metadefender"
)

// The states of a callback in the scan's row.
const (
	callbackPending   = "pending"
	callbackDelivered = "delivered"
	callbackFailed    = "failed"
)

// fetch gets a webhook's artefact into the working store and records its hashes. done is true when the scan has been
// decided: here, because the artefact could not be fetched or is too large, or meanwhile.
func (w *Worker) fetch(ctx context.Context, job *queue.Job) (done bool, err error) {
	hook, err := job.Webhook()
	switch {
	case err != nil:
		return false, err
	case hook == nil || hook.URL == "":
		return false, fmt.Errorf("worker: scan %s has no artefact address", job.ID)
	}
	var hashes store.Hashes
	limit := int64(w.Config().Settings.ScanMaxTotalBytes)
	err = w.Fetcher.Fetch(ctx, hook.URL, obs.Secret(hook.Token), func(body io.Reader) error {
		var err error
		hashes, err = w.Store.Put(ctx, originalKey(job.ID), body, limit)
		return err
	})
	var fetchErr *fetch.Error
	switch {
	case err == nil:
	case ctx.Err() != nil:
		return false, fmt.Errorf("%w: %w", queue.ErrNotYet, err)
	case errors.Is(err, store.ErrTooLarge):
		return true, w.decide(ctx, job.ID, queue.OutcomeRejected, queue.ReasonTooLarge)
	case errors.As(err, &fetchErr):
		return true, w.fetchFailed(ctx, job.ID, fetchErr.Detail)
	default:
		return false, w.fromStore(ctx, err)
	}

	change := queue.PhaseChange{
		From: queue.PhaseActive, To: queue.PhaseActive,
		SHA256: hex.EncodeToString(hashes.SHA256), SHA1: hex.EncodeToString(hashes.SHA1),
		MD5: hex.EncodeToString(hashes.MD5), Size: hashes.Size, Entropy: hashes.Entropy,
	}
	if err := w.Queue.SetPhase(ctx, job.ID, change); err != nil {
		if errors.Is(err, queue.ErrAlreadyDecided) {
			return true, w.enqueue(ctx, queue.Task{Kind: queue.KindFinish, ScanID: job.ID})
		}
		return false, w.fromQueue(ctx, err)
	}
	job.SHA256, job.SHA1, job.MD5, job.Size = change.SHA256, change.SHA1, change.MD5, change.Size
	job.Entropy = change.Entropy
	return false, nil
}

// fetchFailed decides a scan whose artefact could not be fetched or read Failed fetch_failed, keeping the detail as the
// failed prepare part, for the result.
func (w *Worker) fetchFailed(ctx context.Context, scanID, detail string) error {
	failed, err := pipeline.PartResult{Failed: true, Reason: queue.ReasonFetchFailed,
		Detail: pipeline.Detail{Text: detail}}.Queue()
	if err != nil {
		return err
	}
	if err := w.Queue.PartDone(ctx, scanID, keyPrepare, failed, false); err != nil {
		return w.fromQueue(ctx, err)
	}
	return w.decide(ctx, scanID, queue.OutcomeFailed, queue.ReasonFetchFailed)
}

// callbackBody is the body of a callback (schemas/callback.schema.json): the scan's result, as its row has it.
type callbackBody struct {
	ScanID           string            `json:"scanId"`
	JobID            *string           `json:"jobId"`
	Outcome          string            `json:"outcome"`
	Reason           *string           `json:"reason"`
	Findings         []callbackFinding `json:"findings"`
	SHA256           *string           `json:"sha256"`
	Size             *int64            `json:"size"`
	Coverage         *string           `json:"coverage"`
	Caution          bool              `json:"caution"`
	CautionReasons   []string          `json:"cautionReasons"`
	SignatureVersion *string           `json:"signatureVersion"`
	CompletedAt      time.Time         `json:"completedAt"`
}

type callbackFinding struct {
	Signature string   `json:"signature"`
	Kind      string   `json:"kind"`
	Severity  string   `json:"severity"`
	Location  []string `json:"location"`
	Corrected bool     `json:"corrected,omitempty"`
}

// wantsCallback is whether the scan has a callback to make: a webhook scan always has; a scan asked for in the
// MetaDefender dialect has one when the request gave a callback address, which is the row's resume.
func (w *Worker) wantsCallback(ctx context.Context, job *queue.Job) (bool, error) {
	switch job.Via {
	case viaWebhook:
		return true, nil
	case viaMetadefender:
		row, err := w.Records.Get(ctx, job.ID)
		if err != nil {
			return false, w.fromDB(ctx, err)
		}
		return row.Resume != nil && *row.Resume != "", nil
	}
	return false, nil
}

// queueCallbackOf queues the callback of a scan that finish has completed: to the job record's address for a webhook,
// and to the row's for a scan of the MetaDefender dialect.
func (w *Worker) queueCallbackOf(ctx context.Context, job *queue.Job) error {
	if job.Via == viaMetadefender {
		return w.queueCallback(ctx, job.ID, "", false)
	}
	return w.queueWebhookCallback(ctx, job)
}

// queueWebhookCallback queues the callback of a webhook scan that finish has completed, to the job record's address.
func (w *Worker) queueWebhookCallback(ctx context.Context, job *queue.Job) error {
	hook, err := job.Webhook()
	switch {
	case err != nil:
		return err
	case hook == nil:
		return fmt.Errorf("worker: scan %s has no callback address", job.ID)
	}
	return w.queueCallback(ctx, job.ID, hook.CallbackURL, false)
}

// queueCallback queues the callback of a scan whose row is completed: every callback, from finish, from a lost scan
// and from a lost callback, is built here from the row, so each sends the same body under the same webhook-id. The
// address is the one given, or the row's resume when none is; the key is the row's token. A callback already delivered
// or failed is not queued again. again is for a callback whose task has gone: Requeue frees its id first.
func (w *Worker) queueCallback(ctx context.Context, scanID, address string, again bool) error {
	row, err := w.Records.Get(ctx, scanID)
	if err != nil {
		return w.fromDB(ctx, err)
	}
	if row.CallbackState == nil || *row.CallbackState != callbackPending || row.Outcome == nil || row.CompletedAt == nil {
		return nil
	}
	if address == "" && row.Resume != nil {
		address = *row.Resume
	}
	if address == "" {
		return fmt.Errorf("worker: scan %s has no callback address", scanID)
	}
	tokenID := ""
	if row.TokenID != nil {
		tokenID = *row.TokenID
	}
	body := callbackBody{
		ScanID: row.ID, JobID: row.CallerJobID, Outcome: *row.Outcome, Reason: row.Reason,
		Findings: make([]callbackFinding, 0, len(row.Findings)), SHA256: row.SHA256, Size: row.Size,
		Coverage: row.Coverage, Caution: row.Caution, CautionReasons: append([]string{}, row.CautionReasons...),
		SignatureVersion: row.SignatureVersion, CompletedAt: row.CompletedAt.UTC(),
	}
	for _, f := range row.Findings {
		body.Findings = append(body.Findings, callbackFinding{
			Signature: f.Signature, Kind: f.Kind, Severity: f.Severity, Location: append([]string{}, f.Location...),
			Corrected: f.Corrected,
		})
	}
	b, err := w.callbackBytes(row, body)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(notify.Payload{URL: address, TokenID: tokenID, Body: b})
	if err != nil {
		return fmt.Errorf("worker: the callback task: %w", err)
	}
	task := queue.Task{Kind: queue.KindCallback, ScanID: scanID, Payload: payload}
	if again { // the callback's task is completed or set aside: its id is freed first
		return w.fromQueue(ctx, w.Queue.Requeue(ctx, task))
	}
	return w.enqueue(ctx, task)
}

// callbackBytes is the body of the callback of a scan: the native body, or, for a scan that was asked for in the
// MetaDefender dialect, the rendering of its row that Deps.Render gives.
func (w *Worker) callbackBytes(row *records.Scan, native callbackBody) ([]byte, error) {
	if row.Via == viaMetadefender {
		if w.Render == nil {
			return nil, fmt.Errorf("worker: scan %s was asked for in a dialect that is not served", row.ID)
		}
		b, err := w.Render(row)
		if err != nil {
			return nil, fmt.Errorf("worker: the callback body: %w", err)
		}
		return b, nil
	}
	b, err := json.Marshal(native)
	if err != nil {
		return nil, fmt.Errorf("worker: the callback body: %w", err)
	}
	return b, nil
}

// Callback makes one attempt at a scan's callback, and settles it in the scan's row once it is delivered, refused or
// out of time. Between attempts it asks the queue for another, never later than callback_until.
func (w *Worker) Callback(ctx context.Context, scanID string, payload json.RawMessage) error {
	var p notify.Payload
	if err := json.Unmarshal(payload, &p); err != nil {
		return fmt.Errorf("worker: the callback task of scan %s: %w", scanID, err)
	}
	row, err := w.Records.Get(ctx, scanID)
	switch {
	case errors.Is(err, records.ErrNotFound):
		return nil // the record is gone
	case err != nil:
		return w.fromDB(ctx, err)
	case row.CallbackState == nil || *row.CallbackState != callbackPending:
		return nil // settled by an earlier attempt
	}
	until := w.now()
	if row.CallbackUntil != nil {
		until = *row.CallbackUntil
	}
	if !w.now().Before(until) {
		// No Send counts this: the last one counted a retry.
		obs.Callbacks.WithLabelValues("failed").Inc()
		w.Log.Warn("worker: a callback was not delivered in time", "scan", scanID)
		return w.settle(ctx, scanID, callbackFailed)
	}

	result, after, err := w.Notifier.Send(ctx, scanID, p)
	switch result {
	case notify.Delivered:
		return w.settle(ctx, scanID, callbackDelivered)
	case notify.Failed:
		reason := "refused"
		if errors.Is(err, notify.ErrKeyRevoked) {
			reason = "key_revoked"
		}
		w.Log.Warn("worker: a callback failed", "scan", scanID, "reason", reason, "error", err)
		return w.settle(ctx, scanID, callbackFailed)
	}
	if ctx.Err() != nil { // the worker is stopping: not the receiver's failure
		return fmt.Errorf("%w: %w", queue.ErrNotYet, err)
	}
	return &queue.RetryError{After: after, Until: until, Err: err}
}

// settle records how a callback ended.
func (w *Worker) settle(ctx context.Context, scanID, state string) error {
	if err := w.Records.SetCallback(ctx, scanID, state, nil); err != nil && !errors.Is(err, records.ErrNotFound) {
		return w.fromDB(ctx, err)
	}
	return nil
}
