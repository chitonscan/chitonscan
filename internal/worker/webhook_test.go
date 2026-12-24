package worker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/fetch"
	"github.com/chitonscan/chitonscan/internal/notify"
	"github.com/chitonscan/chitonscan/internal/obs"
	"github.com/chitonscan/chitonscan/internal/pipeline"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/records"
)

const (
	artefactURL = "https://repo.example/files/app.tar.gz"
	callbackURL = "https://repo.example/hooks/chitonscan"
)

// webhook adds an active webhook job whose artefact has not been fetched.
func (f *fake) webhook(id string) *queue.Job {
	f.mu.Lock()
	defer f.mu.Unlock()
	hook, _ := queue.Webhook{URL: artefactURL, Token: "host-credential", //nolint:gosec // a test value
		CallbackURL: callbackURL, KeyID: "token-1"}.Encode()
	j := &queue.Job{ID: id, Phase: queue.PhaseActive, Stage: queue.StagePrepare, Task: queue.KindPrepare, Via: "webhook",
		Profile: f.profile, QueuedUntil: time.Now().Add(time.Hour).Unix(), ExpiresAt: time.Now().Add(time.Hour).Unix(),
		WebhookJSON: hook, JobID: "build-1", Submitter: "token-1"}
	f.jobs[id] = j
	cp := *j
	return &cp
}

func TestPrepareFetchesAWebhook(t *testing.T) {
	e := newEnv(t)
	job := e.f.webhook("s")
	e.fetch.body = []byte("the artefact")
	e.p.prepared = clean()
	if err := e.w.Prepare(t.Context(), job); err != nil {
		t.Fatal(err)
	}
	if got := string(e.f.objects[originalKey("s")]); got != "the artefact" {
		t.Errorf("stored %q", got)
	}
	if len(e.fetch.urls) != 1 || e.fetch.urls[0] != artefactURL || e.fetch.token[0] != "host-credential" {
		t.Errorf("fetched %v with %v", e.fetch.urls, e.fetch.token)
	}
	j := e.f.job("s")
	sum := hex.EncodeToString(mustSum("the artefact"))
	if j.SHA256 != sum || j.Size != 12 || j.Entropy <= 0 || j.Stage != queue.StageScan || j.Outcome != "" {
		t.Errorf("job %+v", j)
	}
	if e.p.got.Hashes.SHA256 != sum || e.p.got.Reader.Size() != 12 {
		t.Errorf("the pipeline got %+v", e.p.got)
	}
	if !e.f.queued(queue.KindScan, "s") {
		t.Error("scan is queued")
	}

	// Once fetched it is not fetched again, though prepare runs again.
	again := e.f.job("s")
	again.Stage, again.Task = queue.StagePrepare, queue.KindPrepare
	e.f.jobs["s"].Stage = queue.StagePrepare
	if err := e.w.Prepare(t.Context(), &again); err != nil {
		t.Fatal(err)
	}
	if len(e.fetch.urls) != 1 {
		t.Errorf("fetched %d times", len(e.fetch.urls))
	}
}

func mustSum(s string) []byte {
	sum := sha256.Sum256([]byte(s))
	return sum[:]
}

func TestPrepareExpires(t *testing.T) {
	e := newEnv(t)
	job := e.f.webhook("s")
	job.ExpiresAt = time.Now().Add(-time.Second).Unix()
	if err := e.w.Prepare(t.Context(), job); err != nil {
		t.Fatal(err)
	}
	if j := e.f.job("s"); j.Outcome != queue.OutcomeFailed || j.Reason != queue.ReasonExpired {
		t.Errorf("job %+v", j)
	}
	if len(e.fetch.urls) != 0 || !e.f.queued(queue.KindFinish, "s") {
		t.Error("nothing is fetched, and finish is queued")
	}

	// Before anything else: a scan that is also past queuedUntil expires.
	e = newEnv(t)
	job = e.f.webhook("s")
	job.ExpiresAt, job.QueuedUntil = time.Now().Add(-time.Second).Unix(), time.Now().Add(-time.Second).Unix()
	_ = e.w.Prepare(t.Context(), job)
	if e.f.job("s").Reason != queue.ReasonExpired {
		t.Errorf("reason %s", e.f.job("s").Reason)
	}

	// A scan whose artefact has been fetched never expires.
	e = newEnv(t)
	job = e.f.active("s", []byte("x"))
	job.Via, job.ExpiresAt = "webhook", time.Now().Add(-time.Hour).Unix()
	e.p.prepared = clean()
	if err := e.w.Prepare(t.Context(), job); err != nil {
		t.Fatal(err)
	}
	if e.f.job("s").Outcome != "" {
		t.Errorf("a fetched artefact expired: %+v", e.f.job("s"))
	}
}

func TestPrepareFetchFails(t *testing.T) {
	e := newEnv(t)
	job := e.f.webhook("s")
	e.fetch.err = &fetch.Error{Detail: "HTTP 404"}
	if err := e.w.Prepare(t.Context(), job); err != nil {
		t.Fatal(err)
	}
	j := e.f.job("s")
	if j.Outcome != queue.OutcomeFailed || j.Reason != queue.ReasonFetchFailed || !e.f.queued(queue.KindFinish, "s") {
		t.Errorf("job %+v", j)
	}
	if len(e.f.objects) != 0 || e.f.running["s"] || e.f.queued(queue.KindScan, "s") {
		t.Error("nothing is stored, run or scanned")
	}
	// The result has the detail, and nothing that names an address.
	res, err := e.p.Result(t.Context(), &j, e.f.parts["s"])
	if err != nil || res.Outcome != queue.OutcomeFailed || res.Reason != queue.ReasonFetchFailed || res.Detail != "HTTP 404" {
		t.Errorf("result %+v, %v", res, err)
	}
}

func TestPrepareFetchTooLarge(t *testing.T) {
	e := newEnv(t)
	job := e.f.webhook("s")
	e.fetch.body = bytes.Repeat([]byte("x"), 11)
	snap := &config.Snapshot{Settings: config.Defaults()}
	snap.Settings.ScanMaxTotalBytes = 10
	e.w.Config = func() *config.Snapshot { return snap }
	if err := e.w.Prepare(t.Context(), job); err != nil {
		t.Fatal(err)
	}
	if j := e.f.job("s"); j.Outcome != queue.OutcomeRejected || j.Reason != queue.ReasonTooLarge {
		t.Errorf("job %+v", j)
	}
}

func TestPrepareFetchDependencyDown(t *testing.T) {
	// The store is down while the artefact is stored: the task goes back, with nothing decided.
	e := newEnv(t)
	job := e.f.webhook("s")
	e.fetch.body = []byte("x")
	e.f.fail["Put"] = down
	if err := e.w.Prepare(t.Context(), job); !errors.Is(err, queue.ErrNotYet) || e.f.job("s").Outcome != "" {
		t.Errorf("store down: %v, %+v", err, e.f.job("s"))
	}

	// Valkey is down when the hashes are recorded.
	e = newEnv(t)
	job = e.f.webhook("s")
	e.fetch.body = []byte("x")
	e.f.fail["SetPhase"] = down
	if err := e.w.Prepare(t.Context(), job); !errors.Is(err, queue.ErrNotYet) {
		t.Errorf("valkey down: %v", err)
	}

	// The worker is stopping while the artefact is fetched.
	e = newEnv(t)
	job = e.f.webhook("s")
	e.fetch.err = context.Canceled
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := e.w.Prepare(ctx, job); !errors.Is(err, queue.ErrNotYet) || e.f.job("s").Outcome != "" {
		t.Errorf("stopping: %v, %+v", err, e.f.job("s"))
	}

	// A failure that is neither the host's nor a dependency's counts as an attempt.
	e = newEnv(t)
	job = e.f.webhook("s")
	e.fetch.err = errors.New("something else")
	if err := e.w.Prepare(t.Context(), job); err == nil || errors.Is(err, queue.ErrNotYet) || e.f.job("s").Outcome != "" {
		t.Errorf("other: %v", err)
	}
}

func TestPrepareDecidedWhileFetching(t *testing.T) {
	e := newEnv(t)
	job := e.f.webhook("s")
	e.fetch.body = []byte("x")
	e.f.jobs["s"].Outcome = queue.OutcomeFailed // cancelled meanwhile
	if err := e.w.Prepare(t.Context(), job); err != nil {
		t.Fatal(err)
	}
	if !e.f.queued(queue.KindFinish, "s") || e.f.queued(queue.KindScan, "s") {
		t.Errorf("tasks %v", e.f.tasks)
	}
}

// finishedWebhook is a webhook scan decided infected, as finish takes it.
func finishedWebhook(e *env) *queue.Job {
	job := e.f.webhook("s")
	job.SHA256, job.Size, job.Format = "ab", 5, "text"
	e.f.jobs["s"].SHA256, e.f.jobs["s"].Outcome = "ab", queue.OutcomeInfected
	job.Outcome = queue.OutcomeInfected
	found, _ := pipeline.PartResult{Infected: true, Detail: pipeline.Detail{SignatureVersion: "daily-1",
		Findings: []pipeline.Finding{{Signature: "Eicar-Signature", Kind: pipeline.KindMalware,
			Severity: pipeline.SeverityCritical}}}}.Queue()
	e.f.parts["s"] = map[string]queue.PartResult{keyWhole: found}
	return job
}

func TestFinishQueuesTheCallback(t *testing.T) {
	e := newEnv(t)
	job := finishedWebhook(e)
	before := time.Now()
	for range 2 {
		if err := e.w.Finish(t.Context(), job); err != nil {
			t.Fatal(err)
		}
	}
	row := e.f.rows["s"]
	retry := time.Duration(config.Defaults().CallbackRetryFor)
	if !row.CallbackPending || row.CallbackUntil == nil || row.CallbackUntil.Before(before.Add(retry)) ||
		row.CallbackUntil.After(time.Now().Add(retry)) {
		t.Errorf("row %+v", row)
	}
	// Queued after the row and before the artefact is deleted, and again by the second run, with the same body.
	if got := strings.Join(e.f.calls, ","); got != "RecordsComplete,Finished,Publish,DeleteScan,Complete,Finished,Publish,DeleteScan,Complete" {
		t.Errorf("order: %s", got)
	}
	if !e.f.queued(queue.KindCallback, "s") || len(e.f.called("Requeue")) != 0 {
		t.Fatal("the callback is not queued, or queued as one that had gone")
	}
	var p notify.Payload
	if err := json.Unmarshal(e.f.payloads["callback:s"], &p); err != nil {
		t.Fatal(err)
	}
	if p.URL != callbackURL || p.TokenID != "token-1" {
		t.Errorf("payload %+v", p)
	}
	var body map[string]any
	if err := json.Unmarshal(p.Body, &body); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"scanId", "jobId", "outcome", "reason", "findings", "sha256", "size", "coverage", "caution",
		"cautionReasons", "signatureVersion", "completedAt"} {
		if _, ok := body[k]; !ok {
			t.Errorf("the body has no %s: %s", k, p.Body)
		}
	}
	if len(body) != 12 || body["scanId"] != "s" || body["jobId"] != "build-1" || body["outcome"] != "infected" ||
		body["signatureVersion"] != "daily-1" || body["sha256"] != "ab" {
		t.Errorf("body %s", p.Body)
	}
	if strings.Contains(string(e.f.payloads["callback:s"]), "host-credential") {
		t.Error("the artefact host's credential is in the callback")
	}
}

func TestFinishQueuesNoCallbackFor(t *testing.T) {
	// An upload has none.
	e := newEnv(t)
	job := e.f.active("s", []byte("hello"))
	e.f.jobs["s"].Outcome, job.Outcome = queue.OutcomeInfected, queue.OutcomeInfected
	found, _ := pipeline.PartResult{Infected: true}.Queue()
	e.f.parts["s"] = map[string]queue.PartResult{keyWhole: found}
	if err := e.w.Finish(t.Context(), job); err != nil || e.f.queued(queue.KindCallback, "s") || e.f.rows["s"].CallbackPending {
		t.Errorf("upload: %v, %v, %+v", err, e.f.queued(queue.KindCallback, "s"), e.f.rows["s"])
	}

	// A callback that is already settled is not queued again.
	e = newEnv(t)
	job = finishedWebhook(e)
	if err := e.w.Finish(t.Context(), job); err != nil {
		t.Fatal(err)
	}
	e.f.tasks = nil
	state := callbackDelivered
	e.f.scans["s"].CallbackState = &state
	if err := e.w.Finish(t.Context(), job); err != nil || e.f.queued(queue.KindCallback, "s") {
		t.Errorf("settled: %v, %v", err, e.f.tasks)
	}
}

func TestFinishCallbackDependencyDown(t *testing.T) {
	e := newEnv(t)
	job := finishedWebhook(e)
	e.f.fail["Get"] = down
	if err := e.w.Finish(t.Context(), job); !errors.Is(err, queue.ErrNotYet) || e.f.job("s").Phase == queue.PhaseDone {
		t.Errorf("records down: %v", err)
	}
	e = newEnv(t)
	job = finishedWebhook(e)
	e.f.fail["Enqueue"] = down
	if err := e.w.Finish(t.Context(), job); !errors.Is(err, queue.ErrNotYet) || e.f.job("s").Phase == queue.PhaseDone {
		t.Errorf("valkey down: %v", err)
	}
}

func TestFinishGaveUpQueuesTheCallback(t *testing.T) {
	e := newEnv(t)
	job := e.f.webhook("s")
	if err := e.w.FinishGaveUp(t.Context(), job); err != nil {
		t.Fatal(err)
	}
	if row := e.f.rows["s"]; row.Outcome != queue.OutcomeFailed || !row.CallbackPending || !e.f.queued(queue.KindCallback, "s") {
		t.Errorf("row %+v, tasks %v", row, e.f.tasks)
	}
	var p notify.Payload
	var body struct {
		Outcome, Reason string
		JobID           string
		Findings        []any
	}
	if err := json.Unmarshal(e.f.payloads["callback:s"], &p); err != nil || json.Unmarshal(p.Body, &body) != nil ||
		body.Outcome != queue.OutcomeFailed || body.Reason != queue.ReasonFinishFailed || body.JobID != "build-1" ||
		body.Findings == nil {
		t.Errorf("body %s, %v", p.Body, err)
	}
}

// callbackTask is a completed webhook scan whose callback is pending until until.
func callbackTask(e *env, until time.Time) json.RawMessage {
	state := callbackPending
	e.f.scans["s"] = &records.Scan{ID: "s", CallbackState: &state, CallbackUntil: &until}
	p, _ := json.Marshal(notify.Payload{URL: callbackURL, TokenID: "token-1", Body: json.RawMessage(`{"scanId":"s"}`)})
	return p
}

func TestCallback(t *testing.T) {
	failed := obs.Callbacks.WithLabelValues("failed")
	for name, c := range map[string]struct {
		answer notify.Result
		err    error
		state  string
	}{
		"delivered": {notify.Delivered, nil, "delivered"},
		"refused":   {notify.Failed, errors.New("notify: HTTP 404"), "failed"},
		"revoked":   {notify.Failed, notify.ErrKeyRevoked, "failed"},
	} {
		e := newEnv(t)
		payload := callbackTask(e, time.Now().Add(time.Hour))
		e.notify.answers = []sent{{result: c.answer, err: c.err}}
		n := testutil.ToFloat64(failed)
		if err := e.w.Callback(t.Context(), "s", payload); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := *e.f.scans["s"].CallbackState; got != c.state {
			t.Errorf("%s: the row says %s", name, got)
		}
		if len(e.notify.got) != 1 || e.notify.got[0].URL != callbackURL || e.notify.got[0].TokenID != "token-1" ||
			string(e.notify.got[0].Body) != `{"scanId":"s"}` {
			t.Errorf("%s: sent %+v", name, e.notify.got)
		}
		if testutil.ToFloat64(failed) != n {
			t.Errorf("%s: the worker counted a failure that Send counts", name)
		}
	}
}

func TestCallbackRetries(t *testing.T) {
	e := newEnv(t)
	until := time.Now().Add(time.Hour).Truncate(time.Second)
	payload := callbackTask(e, until)
	cause := errors.New("notify: HTTP 503")
	e.notify.answers = []sent{{result: notify.Retry, after: 90 * time.Second, err: cause}}
	var retry *queue.RetryError
	err := e.w.Callback(t.Context(), "s", payload)
	if !errors.As(err, &retry) || retry.After != 90*time.Second || !retry.Until.Equal(until) || !errors.Is(err, cause) {
		t.Fatalf("Callback = %v", err)
	}
	if *e.f.scans["s"].CallbackState != callbackPending {
		t.Error("a callback to be tried again is still pending")
	}

	// The worker stopping is not the receiver failing: the task goes back without a retry.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := e.w.Callback(ctx, "s", payload); !errors.Is(err, queue.ErrNotYet) {
		t.Errorf("stopping: %v", err)
	}
}

func TestCallbackOutOfTime(t *testing.T) {
	e := newEnv(t)
	payload := callbackTask(e, time.Now().Add(-time.Second))
	failed := obs.Callbacks.WithLabelValues("failed")
	n := testutil.ToFloat64(failed)
	if err := e.w.Callback(t.Context(), "s", payload); err != nil {
		t.Fatal(err)
	}
	if *e.f.scans["s"].CallbackState != callbackFailed || len(e.notify.got) != 0 {
		t.Errorf("state %s, sent %d", *e.f.scans["s"].CallbackState, len(e.notify.got))
	}
	if testutil.ToFloat64(failed) != n+1 {
		t.Error("giving up is counted as a failure")
	}
}

func TestCallbackNothingToDo(t *testing.T) {
	// Settled, or with no record: nothing is sent.
	for _, state := range []string{callbackDelivered, callbackFailed, "none"} {
		e := newEnv(t)
		payload := callbackTask(e, time.Now().Add(time.Hour))
		e.f.scans["s"].CallbackState = &state
		if err := e.w.Callback(t.Context(), "s", payload); err != nil || len(e.notify.got) != 0 {
			t.Errorf("%s: %v, sent %d", state, err, len(e.notify.got))
		}
	}
	e := newEnv(t)
	if err := e.w.Callback(t.Context(), "gone", json.RawMessage(`{}`)); err != nil || len(e.notify.got) != 0 {
		t.Errorf("no row: %v", err)
	}
	// A task that is not a callback is an error, not a delivery.
	if err := e.w.Callback(t.Context(), "s", json.RawMessage(`[`)); err == nil {
		t.Error("a payload that is not JSON")
	}
}

func TestCallbackDependencyDown(t *testing.T) {
	e := newEnv(t)
	payload := callbackTask(e, time.Now().Add(time.Hour))
	e.f.fail["Get"] = down
	if err := e.w.Callback(t.Context(), "s", payload); !errors.Is(err, queue.ErrNotYet) || len(e.notify.got) != 0 {
		t.Errorf("records down: %v", err)
	}
	e.f.fail["Get"] = nil
	e.f.fail["SetCallback"] = down
	if err := e.w.Callback(t.Context(), "s", payload); !errors.Is(err, queue.ErrNotYet) {
		t.Errorf("settling: %v", err)
	}
}

const mdCallback = "https://app.example/md-hook"

// metadefender is a finished scan asked for in the MetaDefender dialect, with the address of its callback in its row, if
// it has one.
func metadefender(e *env, resume string) *queue.Job {
	job := finishedWebhook(e)
	job.Via, job.WebhookJSON, job.JobID = viaMetadefender, "", ""
	e.f.jobs["s"].Via, e.f.jobs["s"].WebhookJSON, e.f.jobs["s"].JobID = viaMetadefender, "", ""
	e.f.scans["s"] = &records.Scan{ID: "s", Via: viaMetadefender, Resume: &resume}
	e.w.Render = func(row *records.Scan) ([]byte, error) { return []byte(`{"data_id":"` + row.ID + `"}`), nil }
	return job
}

// A scan of the MetaDefender dialect that gave a callback address is called back there, with the body the dialect
// renders, signed with the key of its token.
func TestFinishQueuesTheMetadefenderCallback(t *testing.T) {
	e := newEnv(t)
	job := metadefender(e, mdCallback)
	if err := e.w.Finish(t.Context(), job); err != nil {
		t.Fatal(err)
	}
	row := e.f.rows["s"]
	if !row.CallbackPending || row.CallbackUntil == nil || !e.f.queued(queue.KindCallback, "s") {
		t.Fatalf("row %+v, queued %v", row, e.f.queued(queue.KindCallback, "s"))
	}
	var p notify.Payload
	if err := json.Unmarshal(e.f.payloads["callback:s"], &p); err != nil {
		t.Fatal(err)
	}
	if p.URL != mdCallback || p.TokenID != "token-1" || string(p.Body) != `{"data_id":"s"}` {
		t.Errorf("payload %+v, body %s", p, p.Body)
	}
}

func TestFinishQueuesNoMetadefenderCallbackWithoutAnAddress(t *testing.T) {
	e := newEnv(t)
	job := metadefender(e, "")
	if err := e.w.Finish(t.Context(), job); err != nil || e.f.queued(queue.KindCallback, "s") || e.f.rows["s"].CallbackPending {
		t.Errorf("%v, queued %v, row %+v", err, e.f.queued(queue.KindCallback, "s"), e.f.rows["s"])
	}
}

// A scan of the dialect cannot be called back if nothing renders its body: that is an error, not the native body, which
// its receiver does not read.
func TestMetadefenderCallbackNeedsARenderer(t *testing.T) {
	e := newEnv(t)
	job := metadefender(e, mdCallback)
	e.w.Render = nil
	if err := e.w.Finish(t.Context(), job); err == nil || e.f.queued(queue.KindCallback, "s") {
		t.Errorf("%v, queued %v", err, e.f.queued(queue.KindCallback, "s"))
	}
}

// The callback that follows a placement is queued for a scan of the dialect as for a webhook's.
func TestPlacementQueuesTheMetadefenderCallback(t *testing.T) {
	e := newEnv(t)
	metadefender(e, mdCallback)
	state, done := callbackPending, time.Now()
	outcome := queue.OutcomeClean
	row := e.f.scans["s"]
	row.CallbackState, row.Outcome, row.CompletedAt = &state, &outcome, &done
	if err := e.w.after(t.Context(), row); err != nil || !e.f.queued(queue.KindCallback, "s") {
		t.Errorf("%v, queued %v", err, e.f.queued(queue.KindCallback, "s"))
	}
}

// An artefact that a request of the dialect named is fetched as a webhook's is, whatever the scan's via, and with no
// callback.
func TestPrepareFetchesAMetadefenderArtefact(t *testing.T) {
	e := newEnv(t)
	job := e.f.webhook("s")
	hook, _ := queue.Webhook{URL: artefactURL, KeyID: "token-1"}.Encode()
	job.Via, job.WebhookJSON = viaMetadefender, hook
	e.f.jobs["s"].Via, e.f.jobs["s"].WebhookJSON = viaMetadefender, hook
	e.fetch.body = []byte("the artefact")
	e.p.prepared = clean()
	if err := e.w.Prepare(t.Context(), job); err != nil {
		t.Fatal(err)
	}
	if len(e.fetch.urls) != 1 || e.fetch.urls[0] != artefactURL || e.fetch.token[0] != "" ||
		string(e.f.objects[originalKey("s")]) != "the artefact" || !e.f.queued(queue.KindScan, "s") {
		t.Errorf("fetched %v with %v, stored %q", e.fetch.urls, e.fetch.token, e.f.objects[originalKey("s")])
	}
}
