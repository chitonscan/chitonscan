package worker

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/obs"
	"github.com/chitonscan/chitonscan/internal/pipeline"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/records"
	"github.com/chitonscan/chitonscan/internal/storage"
)

// places is Locations, keeping what it was asked.
type places struct {
	moved   []string // "destination name"
	hashes  []storage.Hashes
	tagged  []string // "name outcome signatures"
	deleted []string
	body    []byte // what the source read
	err     error  // what Move, Tag and Delete fail with
	data    []byte // what an upload kept in a tag location holds
	readErr error  // what reading it fails with
	up      map[string]bool
	probed  []bool // what each probe asked about
}

func (p *places) Move(ctx context.Context, src storage.Source, to config.Storage, name, _ string, h storage.Hashes) (
	storage.At, error) {
	p.hashes = append(p.hashes, h)
	if p.err != nil {
		return storage.At{}, p.err
	}
	r, err := src(ctx)
	if err != nil {
		return storage.At{}, err
	}
	defer func() { _ = r.Close() }()
	p.body, _ = io.ReadAll(r)
	p.moved = append(p.moved, to.Path+" "+name)
	return storage.At{Path: to.Path, Name: name}, nil
}

func (p *places) Tag(_ context.Context, at storage.At, t storage.Tags) error {
	if p.err != nil {
		return p.err
	}
	p.tagged = append(p.tagged, at.Name+" "+t.Outcome+" "+t.Signatures)
	return nil
}

func (p *places) Delete(_ context.Context, at storage.At) error {
	if p.err != nil {
		return p.err
	}
	p.deleted = append(p.deleted, at.Name)
	return nil
}

func (p *places) Unchanged(context.Context, storage.At, storage.Hashes) error { return nil }

func (p *places) Reader(storage.At, int64) storage.Reader {
	return keptReader{memReader(p.data), p}
}

func (p *places) Open(ctx context.Context, at storage.At, size int64) (io.ReadCloser, error) {
	return p.Reader(at, size).Open(ctx)
}

func (p *places) Probe(_ context.Context, volumes bool) map[string]bool {
	p.probed = append(p.probed, volumes)
	return p.up
}

type memReader []byte

func (m memReader) Size() int64 { return int64(len(m)) }
func (m memReader) Open(context.Context) (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(m)), nil
}
func (m memReader) OpenRange(_ context.Context, off, n int64) (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(m[off : off+n])), nil
}

// keptReader is memReader, or what reading fails with.
type keptReader struct {
	memReader
	p *places
}

func (k keptReader) Open(ctx context.Context) (io.ReadCloser, error) {
	if k.p.readErr != nil {
		return nil, k.p.readErr
	}
	return k.memReader.Open(ctx)
}

func (k keptReader) OpenRange(ctx context.Context, off, n int64) (io.ReadCloser, error) {
	if k.p.readErr != nil {
		return nil, k.p.readErr
	}
	return k.memReader.OpenRange(ctx, off, n)
}

func to(path string) config.Setting { return config.Setting{To: &config.Storage{Path: path}} }

// withLocations gives the worker a configuration that has locations, and storage that is a fake.
func (e *env) withLocations() *places {
	del, keep := config.Setting{Delete: true}, config.Setting{Keep: true}
	snap := &config.Snapshot{Settings: config.Defaults(), Locations: map[string]config.Location{
		"builds": {Name: "builds", Flow: config.FlowMove, Clean: to("/builds"), PUA: to("/builds"),
			Unsure: to("/review"), Infected: to("/quarantine")},
		"drop":   {Name: "drop", Flow: config.FlowMove, Clean: to("/drop"), PUA: to("/drop"), Unsure: del, Infected: del},
		"tagged": {Name: "tagged", Flow: config.FlowTag, Clean: keep, PUA: keep, Unsure: keep, Infected: del},
	}}
	e.w.Config = func() *config.Snapshot { return snap }
	p := &places{data: []byte("hello")}
	e.w.Locations = p
	return p
}

const keptAt = `{"url":"http://s3/b","credentials":"keys","name":"report.pdf","etag":"e1"}`

// kept makes job's upload one that was written to a tag location: no original, its row's stored_at and the job's ETag.
func (e *env) kept(job *queue.Job) {
	e.f.scans[job.ID].StoredAt = json.RawMessage(keptAt)
	e.f.jobs[job.ID].ETag, job.ETag = "e1", "e1"
	delete(e.f.objects, originalKey(job.ID))
}

// storing is an interactive upload for a location, found to be what outcome says.
func (e *env) storing(outcome, location, target string, caution bool) *queue.Job {
	job := e.interactive("s", []byte("hello"))
	j := e.f.jobs["s"]
	j.Storage, j.Target = location, target
	job.Storage, job.Target = location, target
	var found pipeline.PartResult
	switch outcome {
	case queue.OutcomeInfected:
		found = pipeline.PartResult{Infected: true, Detail: pipeline.Detail{Findings: []pipeline.Finding{
			{Signature: "Eicar-Signature", Kind: pipeline.KindMalware, Severity: pipeline.SeverityCritical}}}}
	case queue.OutcomePUA:
		found = pipeline.PartResult{PUA: true, Detail: pipeline.Detail{Findings: []pipeline.Finding{
			{Signature: "PUA.Win.Tool", Kind: pipeline.KindPUA, Severity: pipeline.SeverityMedium}}}}
	}
	if caution {
		found.Detail.Caution = []string{"mismatch"}
	}
	q, _ := found.Queue()
	e.f.parts["s"] = map[string]queue.PartResult{keyWhole: q}
	decided := cmp.Or(outcome, queue.OutcomeClean)
	e.f.jobs["s"].Outcome, job.Outcome = decided, decided
	return job
}

// decided is a job that was decided as it says, with no part results.
func (e *env) decided(job *queue.Job, outcome, reason string) {
	e.f.jobs[job.ID].Outcome, e.f.jobs[job.ID].Reason = outcome, reason
	job.Outcome, job.Reason = outcome, reason
	e.f.parts[job.ID] = map[string]queue.PartResult{}
}

func (e *env) placeTaskOf(t *testing.T, id string) placeTask {
	t.Helper()
	var p placeTask
	if err := json.Unmarshal(e.f.payloads[queue.KindPlace+":"+id], &p); err != nil {
		t.Fatalf("no place task: %v", err)
	}
	return p
}

func TestFinishPlansPlacement(t *testing.T) {
	for _, tc := range []struct {
		name, outcome string
		caution       bool
		to            string
	}{
		{"clean goes to its destination", "", false, "/builds"},
		{"infected goes to its destination", queue.OutcomeInfected, false, "/quarantine"},
		{"unsure goes to its destination", "", true, "/review"},
		{"PUA with caution is unsure", queue.OutcomePUA, true, "/review"},
	} {
		e := newEnv(t)
		e.withLocations()
		job := e.storing(tc.outcome, "builds", "report.pdf", tc.caution)
		if err := e.w.Finish(t.Context(), job); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		got := e.placeTaskOf(t, "s")
		got.SHA256, got.Size = "", 0
		want := placeTask{Kind: storage.PlaceMove, Location: "builds", To: config.Storage{Path: tc.to}, Name: "report.pdf"}
		if got != want {
			t.Errorf("%s: task %+v, want %+v", tc.name, got, want)
		}
		if p := e.f.scans["s"].Placement; p != placementPending {
			t.Errorf("%s: placement %q", tc.name, p)
		}
		if _, ok := e.f.objects[originalKey("s")]; !ok {
			t.Errorf("%s: the original is kept until it is placed", tc.name)
		}
	}
}

// An upload kept in a tag location is tagged with its result, or deleted where the result is set to delete.
func TestPlaceTagsAndDeletes(t *testing.T) {
	for _, tc := range []struct {
		name, outcome string
		caution       bool
		kind          string
		tagged        string
		placedTo      string
	}{
		{"clean", "", false, storage.PlaceTag, "report.pdf clean ", "tagged"},
		{"flagged is unsure", queue.OutcomePUA, true, storage.PlaceTag, "report.pdf unsure PUA.Win.Tool", "tagged"},
		{"infected is deleted", queue.OutcomeInfected, false, storage.PlaceDelete, "", ""},
	} {
		e := newEnv(t)
		p := e.withLocations()
		job := e.storing(tc.outcome, "tagged", "report.pdf", tc.caution)
		e.kept(job)
		if err := e.w.Finish(t.Context(), job); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := e.placeTaskOf(t, "s"); got.Kind != tc.kind || got.At.ETag != "e1" {
			t.Errorf("%s: task %+v", tc.name, got)
		}
		e.f.calls = nil
		if err := e.w.Place(t.Context(), "s", e.f.payloads[queue.KindPlace+":s"]); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := e.f.called("SetPlacement"); len(got) != 1 || got[0] != "SetPlacement done  "+tc.placedTo {
			t.Errorf("%s: %q", tc.name, got)
		}
		keeps := tc.kind == storage.PlaceTag
		if keeps && (len(p.tagged) != 1 || p.tagged[0] != tc.tagged) {
			t.Errorf("%s: tagged %q", tc.name, p.tagged)
		}
		if !keeps && (len(p.deleted) != 1 || p.deleted[0] != "report.pdf") {
			t.Errorf("%s: deleted %q", tc.name, p.deleted)
		}
		if got := e.f.scans["s"].StoredAt != nil; got != keeps {
			t.Errorf("%s: stored_at %s", tc.name, e.f.scans["s"].StoredAt)
		}
	}
}

func TestFinishDeleteOutcome(t *testing.T) {
	e := newEnv(t)
	e.withLocations()
	job := e.storing(queue.OutcomeInfected, "drop", "", false)
	if err := e.w.Finish(t.Context(), job); err != nil {
		t.Fatal(err)
	}
	if e.f.queued(queue.KindPlace, "s") || e.f.scans["s"].Placement != placementDone || len(e.f.objects) != 0 {
		t.Errorf("deleting leaves a done placement and nothing behind: %v %q", e.f.tasks, e.f.scans["s"].Placement)
	}
}

// A location that is gone, or whose flow no longer matches where the upload is, holds it.
func TestFinishThatCannotBePlacedHolds(t *testing.T) {
	for _, tc := range []struct {
		name, location string
		kept           bool
	}{
		{"gone", "nowhere", false},
		{"now tag, the upload in the working bucket", "tagged", false},
		{"now move, the upload at a location", "builds", true},
	} {
		e := newEnv(t)
		e.withLocations()
		job := e.storing("", tc.location, "report.pdf", false)
		if tc.kept {
			e.kept(job)
		}
		if err := e.w.Finish(t.Context(), job); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := e.placeTaskOf(t, "s"); got.Kind != storage.PlaceHold || got.Reason != storage.ReasonStorageUnavailable {
			t.Errorf("%s: task %+v", tc.name, got)
		}
	}
}

func TestFinishWithoutStorage(t *testing.T) {
	e := newEnv(t)
	e.withLocations()
	job := e.interactive("s", []byte("x"))
	e.decided(job, queue.OutcomeClean, "")
	if err := e.w.Finish(t.Context(), job); err != nil {
		t.Fatal(err)
	}
	if e.f.queued(queue.KindPlace, "s") || e.f.scans["s"].Placement != "none" {
		t.Error("a scan with no location has no placement")
	}
}

// An upload kept in a tag location is read there, not from the working bucket; one that has gone or changed ends the
// scan fetch_failed.
func TestAnUploadIsReadAtItsLocation(t *testing.T) {
	e := newEnv(t)
	p := e.withLocations()
	job := e.storing("", "tagged", "report.pdf", false)
	e.kept(job)
	a, err := e.w.artefact(t.Context(), job)
	if err != nil {
		t.Fatal(err)
	}
	body, err := a.Reader.Open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := io.ReadAll(body); string(got) != "hello" {
		t.Errorf("read %q", got)
	}
	p.readErr = storage.ErrGone
	_, err = a.Reader.Open(t.Context())
	e.f.jobs["s"].Outcome, job.Outcome = "", ""
	if err := e.w.fromPipeline(t.Context(), err, e.w.Inspector); err != nil {
		t.Fatal(err)
	}
	if j := e.f.jobs["s"]; j.Outcome != queue.OutcomeFailed || j.Reason != queue.ReasonFetchFailed {
		t.Errorf("job %+v", j)
	}
}

func TestPlaceMoves(t *testing.T) {
	e := newEnv(t)
	p := e.withLocations()
	job := e.storing("", "builds", "", false)
	if err := e.w.Finish(t.Context(), job); err != nil {
		t.Fatal(err)
	}
	task := e.f.payloads[queue.KindPlace+":s"]
	for range 2 { // a repeat only makes sure of what follows
		if err := e.w.Place(t.Context(), "s", task); err != nil {
			t.Fatal(err)
		}
	}
	if len(p.moved) != 1 || p.moved[0] != "/builds s" || string(p.body) != "hello" {
		t.Errorf("moved %v %q", p.moved, p.body)
	}
	if s := e.f.scans["s"]; s.Placement != placementDone || len(e.f.objects) != 0 || len(s.StoredAt) == 0 {
		t.Errorf("done, and the original is deleted: %q %v %s", s.Placement, e.f.objects, s.StoredAt)
	}
}

func TestPlaceHoldsWhenItCannotBeMade(t *testing.T) {
	for _, reason := range []string{storage.ReasonVerifyFailed, storage.ReasonRecordFailed} {
		e := newEnv(t)
		p := e.withLocations()
		p.err = &storage.Error{Reason: reason, Err: errors.New("x")}
		job := e.storing("", "builds", "", false)
		if err := e.w.Finish(t.Context(), job); err != nil {
			t.Fatal(err)
		}
		if err := e.w.Place(t.Context(), "s", e.f.payloads[queue.KindPlace+":s"]); err != nil {
			t.Fatalf("%s: %v", reason, err)
		}
		if got := e.f.called("SetPlacement"); len(got) != 1 || got[0] != "SetPlacement held "+reason+" " {
			t.Errorf("%s: %v", reason, got)
		}
		if _, ok := e.f.objects[originalKey("s")]; !ok {
			t.Errorf("%s: a held upload keeps its original", reason)
		}
		if len(e.f.called("Hold")) != 1 {
			t.Errorf("%s: the original is retagged held", reason)
		}
	}
}

// An upload kept in a tag location whose tagging fails is held where it is, with no expiry.
func TestPlaceHoldsATagUploadWhereItIs(t *testing.T) {
	e := newEnv(t)
	p := e.withLocations()
	p.err = &storage.Error{Reason: storage.ReasonOriginChanged, Err: errors.New("x")}
	job := e.storing("", "tagged", "report.pdf", false)
	e.kept(job)
	if err := e.w.Finish(t.Context(), job); err != nil {
		t.Fatal(err)
	}
	if err := e.w.Place(t.Context(), "s", e.f.payloads[queue.KindPlace+":s"]); err != nil {
		t.Fatal(err)
	}
	s := e.f.scans["s"]
	if s.Placement != placementHeld || s.HeldUntil != nil || len(s.StoredAt) == 0 || len(e.f.called("Hold")) != 0 {
		t.Errorf("%q %v %s %v", s.Placement, s.HeldUntil, s.StoredAt, e.f.called("Hold"))
	}
}

func TestPlaceRetriesWhatMayPass(t *testing.T) {
	e := newEnv(t)
	p := e.withLocations()
	p.err = &storage.Error{Reason: storage.ReasonStorageUnavailable, Err: errors.New("down")}
	job := e.storing("", "builds", "", false)
	if err := e.w.Finish(t.Context(), job); err != nil {
		t.Fatal(err)
	}
	task := e.f.payloads[queue.KindPlace+":s"]
	if err := e.w.Place(t.Context(), "s", task); err == nil {
		t.Error("an unavailable store is tried again")
	}
	if e.f.scans["s"].Placement != placementPending {
		t.Error("still pending")
	}
	// Given up: held as storage_unavailable.
	if err := e.w.PlaceGaveUp(t.Context(), "s", task); err != nil {
		t.Fatal(err)
	}
	if got := e.f.called("SetPlacement"); len(got) != 1 || got[0] != "SetPlacement held storage_unavailable " {
		t.Errorf("%v", got)
	}
}

func TestPlaceHoldsACancelledUpload(t *testing.T) {
	e := newEnv(t)
	e.withLocations()
	job := e.storing("", "builds", "", false)
	e.decided(job, queue.OutcomeFailed, queue.ReasonCancelled)
	if err := e.w.Finish(t.Context(), job); err != nil {
		t.Fatal(err)
	}
	if err := e.w.Place(t.Context(), "s", e.f.payloads[queue.KindPlace+":s"]); err != nil {
		t.Fatal(err)
	}
	if got := e.f.called("SetPlacement"); len(got) != 1 || got[0] != "SetPlacement held cancelled " {
		t.Errorf("%v", got)
	}
}

func TestPlaceCallbackFollowsPlacement(t *testing.T) {
	// A webhook's callback is not queued until its upload is placed, or held.
	for _, placeErr := range []error{nil, &storage.Error{Reason: storage.ReasonVerifyFailed, Err: errors.New("x")}} {
		e := newEnv(t)
		p := e.withLocations()
		p.err = placeErr
		job := e.f.active("s", []byte("hello"))
		for _, x := range []*queue.Job{job, e.f.jobs["s"]} {
			x.Via, x.Storage, x.Target = viaWebhook, "builds", "app.tar"
		}
		e.f.scans["s"] = &records.Scan{ID: "s", Via: viaWebhook, Resume: ptr(callbackURL), TokenID: ptr("t")}
		e.decided(job, queue.OutcomeClean, "")
		if err := e.w.Finish(t.Context(), job); err != nil {
			t.Fatal(err)
		}
		if e.f.queued(queue.KindCallback, "s") || !e.f.queued(queue.KindPlace, "s") {
			t.Fatalf("tasks %v", e.f.tasks)
		}
		if err := e.w.Place(t.Context(), "s", e.f.payloads[queue.KindPlace+":s"]); err != nil {
			t.Fatal(err)
		}
		if !e.f.queued(queue.KindCallback, "s") {
			t.Errorf("%v: tasks %v", placeErr, e.f.tasks)
		}
	}
}

func TestLostPlacement(t *testing.T) {
	done := time.Now().Add(-time.Hour)
	// An upload whose place task is gone and which is still in S3 is held, as lost: in the working bucket, or at its
	// tag location. One that is not there any more is expired.
	for _, tc := range []struct{ kept, gone bool }{{false, false}, {true, false}, {false, true}, {true, true}} {
		e := newEnv(t)
		p := e.withLocations()
		e.f.scans["s"] = &records.Scan{ID: "s", Via: viaUI, Storage: ptr("builds"), Placement: placementPending,
			CompletedAt: &done}
		switch {
		case tc.kept:
			e.f.scans["s"].StoredAt = json.RawMessage(keptAt)
		case !tc.gone:
			e.f.objects[originalKey("s")] = []byte("x")
		}
		if tc.gone {
			p.readErr = storage.ErrGone
		}
		if err := e.w.Lost(t.Context()); err != nil {
			t.Fatal(err)
		}
		want := placementHeld
		if tc.gone {
			want = placementExpired
		}
		if got := e.f.scans["s"]; got.Placement != want {
			t.Errorf("%+v: %q, want %q", tc, got.Placement, want)
		}
		if got := e.f.called("SetPlacement"); !tc.gone && (len(got) != 1 || got[0] != "SetPlacement held lost ") {
			t.Errorf("%+v: %v", tc, got)
		}
	}
}

func TestStorageProbe(t *testing.T) {
	e := newEnv(t)
	p := e.withLocations()
	p.up = map[string]bool{"builds": true, "drop": false}
	if err := e.w.Storage(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(p.probed, []bool{false}) {
		t.Errorf("a worker probes S3 storages only: %v", p.probed)
	}
	if _, ok := e.w.Handlers().Periodic[queue.KindStorage]; !ok {
		t.Error("the storage task is periodic")
	}
}

// heldUpload is an upload held for its user: a cancelled one, placed.
func (e *env) heldUpload(t *testing.T) {
	t.Helper()
	job := e.storing("", "builds", "", false)
	e.decided(job, queue.OutcomeFailed, queue.ReasonCancelled)
	if err := e.w.Finish(t.Context(), job); err != nil {
		t.Fatal(err)
	}
	if err := e.w.Place(t.Context(), "s", e.f.payloads[queue.KindPlace+":s"]); err != nil {
		t.Fatal(err)
	}
	if e.f.scans["s"].Placement != placementHeld {
		t.Fatalf("not held: %s", e.f.scans["s"].Placement)
	}
}

// claim is what the web role does to a held upload before it queues the user's task.
func (e *env) claim(t *testing.T, task placeTask) json.RawMessage {
	t.Helper()
	e.f.scans["s"].Placement = placementPending
	e.f.calls, e.f.events = nil, nil
	b, err := json.Marshal(task)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// mine is a held upload placed by its user, as web makes it.
var mine = placeTask{Kind: storage.PlaceMove, Location: "builds", To: config.Storage{Path: "/review"}, Name: "mine.bin",
	ByUser: true}

// A held upload in a tag location is tagged where it is when its user places it, deleted when they discard it, and
// expired when it is no longer there.
func TestHeldTagUpload(t *testing.T) {
	held := func() (*env, *places, placeTask) {
		e := newEnv(t)
		p := e.withLocations()
		job := e.storing("", "tagged", "report.pdf", false)
		e.kept(job)
		e.decided(job, queue.OutcomeFailed, queue.ReasonCancelled)
		if err := e.w.Finish(t.Context(), job); err != nil {
			t.Fatal(err)
		}
		if err := e.w.Place(t.Context(), "s", e.f.payloads[queue.KindPlace+":s"]); err != nil {
			t.Fatal(err)
		}
		if e.f.scans["s"].Placement != placementHeld || len(p.tagged) != 0 {
			t.Fatalf("held, untagged: %q %v", e.f.scans["s"].Placement, p.tagged)
		}
		at, _, err := stored(e.f.scans["s"])
		if err != nil {
			t.Fatal(err)
		}
		return e, p, placeTask{Location: "tagged", At: at, ByUser: true}
	}

	e, p, task := held()
	task.Kind, task.Tags = storage.PlaceTag, storage.Tags{Outcome: storage.ResultUnsure, ScanID: "s"}
	if err := e.w.Place(t.Context(), "s", e.claim(t, task)); err != nil {
		t.Fatal(err)
	}
	if len(p.tagged) != 1 || p.tagged[0] != "report.pdf unsure " || e.f.scans["s"].Placement != placementDone ||
		len(e.f.scans["s"].StoredAt) == 0 {
		t.Errorf("placed: %v %q %s", p.tagged, e.f.scans["s"].Placement, e.f.scans["s"].StoredAt)
	}

	e, p, task = held()
	task.Kind = storage.PlaceDiscard
	if err := e.w.Place(t.Context(), "s", e.claim(t, task)); err != nil {
		t.Fatal(err)
	}
	if len(p.deleted) != 1 || e.f.scans["s"].Placement != placementDiscard || e.f.scans["s"].StoredAt != nil {
		t.Errorf("discarded: %v %q %s", p.deleted, e.f.scans["s"].Placement, e.f.scans["s"].StoredAt)
	}

	e, p, task = held()
	p.readErr = storage.ErrGone
	task.Kind = storage.PlaceDiscard
	if err := e.w.Place(t.Context(), "s", e.claim(t, task)); err != nil {
		t.Fatal(err)
	}
	if len(p.deleted) != 0 || e.f.scans["s"].Placement != placementExpired {
		t.Errorf("gone: %v %q", p.deleted, e.f.scans["s"].Placement)
	}
}

func TestHoldPublishesHeld(t *testing.T) {
	e := newEnv(t)
	e.withLocations()
	e.f.scans["s"] = &records.Scan{ID: "s", Via: viaUI, Storage: ptr("builds"), UserID: ptr("u1"), Placement: placementPending}
	e.heldUpload(t)
	if len(e.f.events) == 0 || e.f.events[len(e.f.events)-1] != "u1 held s" {
		t.Errorf("events %v", e.f.events)
	}
}

func TestMovedByUser(t *testing.T) {
	e := newEnv(t)
	p := e.withLocations()
	e.heldUpload(t)
	task := e.claim(t, mine)
	if err := e.w.Place(t.Context(), "s", task); err != nil {
		t.Fatal(err)
	}
	if len(p.moved) != 1 || p.moved[0] != "/review mine.bin" || string(p.body) != "hello" {
		t.Errorf("moved %v %q", p.moved, p.body)
	}
	if len(p.hashes) != 1 || len(p.hashes[0].SHA256) != 64 || p.hashes[0].Size != 5 {
		t.Errorf("a row with no SHA-256 is hashed for the move: %+v", p.hashes)
	}
	if s := e.f.scans["s"]; s.Placement != placementDone || len(e.f.objects) != 0 {
		t.Errorf("done, and the original is deleted: %q %v", s.Placement, e.f.objects)
	}
	if got := e.f.called("Event"); len(got) != 1 || !strings.HasPrefix(got[0], "Event s moved_by_user") {
		t.Errorf("timeline %v", got)
	}
}

func TestMoveThatFailsHoldsAgain(t *testing.T) {
	e := newEnv(t)
	p := e.withLocations()
	e.f.scans["s"] = &records.Scan{ID: "s", Via: viaUI, Storage: ptr("builds"), UserID: ptr("u1"), Placement: placementPending}
	e.heldUpload(t)
	p.err = &storage.Error{Reason: storage.ReasonVerifyFailed, Err: errors.New("x")}
	task := e.claim(t, mine)
	if err := e.w.Place(t.Context(), "s", task); err != nil {
		t.Fatal(err)
	}
	if got := e.f.called("SetPlacement"); len(got) != 1 || got[0] != "SetPlacement held verify_failed " {
		t.Errorf("%v", got)
	}
	if _, ok := e.f.objects[originalKey("s")]; !ok {
		t.Error("an upload whose move failed keeps its original")
	}
	if len(e.f.events) == 0 || e.f.events[len(e.f.events)-1] != "u1 held s" {
		t.Errorf("held is published again: %v", e.f.events)
	}
}

func TestDiscard(t *testing.T) {
	e := newEnv(t)
	e.withLocations()
	e.heldUpload(t)
	task := e.claim(t, placeTask{Kind: storage.PlaceDiscard})
	for range 2 { // a repeat finds the placement made
		if err := e.w.Place(t.Context(), "s", task); err != nil {
			t.Fatal(err)
		}
	}
	if s := e.f.scans["s"]; s.Placement != placementDiscard || len(e.f.objects) != 0 {
		t.Errorf("discarded, and the original is deleted: %q %v", s.Placement, e.f.objects)
	}
	if got := e.f.called("Event"); len(got) != 1 || !strings.HasPrefix(got[0], "Event s discarded") {
		t.Errorf("timeline %v", got)
	}
}

func TestMoveAndDiscardOfAGoneUploadExpire(t *testing.T) {
	for _, task := range []placeTask{
		mine,
		{Kind: storage.PlaceDiscard},
	} {
		e := newEnv(t)
		p := e.withLocations()
		e.heldUpload(t)
		delete(e.f.objects, originalKey("s")) // the bucket's lifecycle rule removed it
		if err := e.w.Place(t.Context(), "s", e.claim(t, task)); err != nil {
			t.Fatal(err)
		}
		if e.f.scans["s"].Placement != placementExpired || len(p.moved) != 0 {
			t.Errorf("%s: %q %v", task.Kind, e.f.scans["s"].Placement, p.moved)
		}
		if got := e.f.called("Event"); len(got) != 1 || !strings.HasPrefix(got[0], "Event s expired") {
			t.Errorf("%s: timeline %v", task.Kind, got)
		}
	}
}

func TestRetentionMarksGoneHeldUploadsExpired(t *testing.T) {
	e := newEnv(t)
	now := time.Date(2026, 12, 17, 3, 17, 0, 0, time.UTC)
	e.w.now = func() time.Time { return now }
	past, future := now.Add(-time.Hour), now.Add(time.Hour)
	for id, until := range map[string]*time.Time{"gone": &past, "kept": &past, "later": &future, "norule": nil} {
		e.f.scans[id] = &records.Scan{ID: id, Placement: placementHeld, HeldUntil: until}
		if id != "gone" {
			e.f.objects[originalKey(id)] = []byte("x")
		}
	}
	e.f.objects[originalKey("later")] = []byte("x")
	if err := e.w.Retention(t.Context()); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{"gone": placementExpired, "kept": placementHeld, "later": placementHeld, "norule": placementHeld} {
		if got := e.f.scans[id].Placement; got != want {
			t.Errorf("%s: %s, want %s", id, got, want)
		}
	}
}

func TestStorageTaskCountsHeldUploads(t *testing.T) {
	e := newEnv(t)
	e.withLocations().up = map[string]bool{}
	for _, id := range []string{"a", "b"} {
		e.f.scans[id] = &records.Scan{ID: id, Placement: placementHeld}
	}
	e.f.scans["c"] = &records.Scan{ID: "c", Placement: placementDone}
	if err := e.w.Storage(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := testutil.ToFloat64(obs.HeldUploads); got != 2 {
		t.Errorf("held_uploads %v, want 2", got)
	}
}

// Retention lists a held upload, its user moves it, and retention then finds the original gone: the placement the
// move reached is not overwritten.
func TestRetentionDoesNotExpireAnUploadThatMovedOn(t *testing.T) {
	e := newEnv(t)
	now := time.Date(2026, 12, 17, 3, 17, 0, 0, time.UTC)
	e.w.now = func() time.Time { return now }
	past := now.Add(-time.Hour)
	e.f.scans["s"] = &records.Scan{ID: "s", Placement: placementHeld, HeldUntil: &past}
	e.f.objects[originalKey("s")] = []byte("x")
	e.f.beforeHead = func(key string) { // the move completes between the listing and the check
		e.f.scans["s"].Placement = placementDone
		delete(e.f.objects, key)
	}
	if err := e.w.Retention(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := e.f.scans["s"].Placement; got != placementDone {
		t.Errorf("placement %q, want done: expiry overwrote the move", got)
	}
	if got := e.f.called("Event"); len(got) != 0 {
		t.Errorf("an expiry that did not happen is in the timeline: %v", got)
	}
}

// A move or discard task that finds the original gone expires the upload only while it is pending.
func TestGoneUploadExpiresOnlyFromPending(t *testing.T) {
	e := newEnv(t)
	e.withLocations()
	e.heldUpload(t)
	delete(e.f.objects, originalKey("s"))
	task := e.claim(t, placeTask{Kind: storage.PlaceDiscard})
	e.f.beforeHead = func(string) { e.f.scans["s"].Placement = placementDone } // the lost-scan check or another task
	if err := e.w.Place(t.Context(), "s", task); err != nil {
		t.Fatal(err)
	}
	if got := e.f.scans["s"].Placement; got != placementDone {
		t.Errorf("placement %q, want done", got)
	}
}

func TestLostCopies(t *testing.T) {
	now := time.Now()
	long, short := now.Add(-config.CopyWait-time.Minute), now.Add(-config.CopyWait+time.Minute)
	for _, tc := range []struct {
		name            string
		placed          time.Time
		queued, waiting bool
		want, reason    string
	}{
		{"not taken after copy_wait", long, true, true, placementHeld, storage.ReasonStorageUnavailable},
		{"younger than copy_wait", short, true, true, placementPending, ""},
		{"could not be removed", long, true, false, placementPending, ""},
		{"no task", short, false, false, placementHeld, queue.ReasonLost},
	} {
		e := newEnv(t)
		e.withLocations()
		e.w.now = func() time.Time { return now }
		e.f.scans["s"] = &records.Scan{ID: "s", Via: viaUI, Storage: ptr("builds"), Placement: placementPending,
			CompletedAt: &tc.placed, PlacementAt: &tc.placed}
		e.f.objects[originalKey("s")] = []byte("x")
		if tc.queued {
			e.f.tasks = []string{queue.KindPlace + ":s"}
		}
		e.f.waiting = map[string]bool{"s": tc.waiting}
		if err := e.w.Lost(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := e.f.scans["s"].Placement; got != tc.want {
			t.Errorf("%s: placement %s, want %s", tc.name, got, tc.want)
		}
		var reasons []string
		for _, p := range e.f.placements {
			reasons = append(reasons, p.Reason)
		}
		if tc.reason != "" && !slices.Equal(reasons, []string{tc.reason}) {
			t.Errorf("%s: reasons %v, want %s", tc.name, reasons, tc.reason)
		}
		if tc.name == "younger than copy_wait" && !e.f.waiting["s"] {
			t.Errorf("%s: the copy was removed", tc.name)
		}
	}
}

func TestVolumeTasks(t *testing.T) {
	for _, tc := range []struct {
		name, outcome, location string
		cancelled, volume       bool
	}{
		{name: "a move to a volume", outcome: queue.OutcomeClean, location: "builds", volume: true},
		{name: "a tag", outcome: queue.OutcomeClean, location: "tagged"},
		{name: "a delete", outcome: queue.OutcomeInfected, location: "tagged"},
		{name: "a hold", outcome: queue.OutcomeClean, location: "builds", cancelled: true},
		{name: "a move to S3", outcome: queue.OutcomeClean, location: "objects"},
	} {
		e := newEnv(t)
		e.withLocations()
		s3 := config.Setting{To: &config.Storage{URL: "http://s3/b", Credentials: "keys"}}
		e.w.Config().Locations["objects"] = config.Location{Name: "objects", Flow: config.FlowMove, Clean: s3, PUA: s3,
			Unsure: s3, Infected: s3}
		job := e.storing(tc.outcome, tc.location, "", false)
		if tc.location == "tagged" {
			e.kept(job)
		}
		if tc.cancelled {
			e.decided(job, queue.OutcomeFailed, queue.ReasonCancelled)
		}
		if err := e.w.Finish(t.Context(), job); err != nil {
			t.Fatal(err)
		}
		key := queue.KindPlace + ":s"
		if !e.f.queued(queue.KindPlace, "s") {
			t.Fatalf("%s: no place task", tc.name)
		}
		if got := e.f.volume[key]; got != tc.volume {
			t.Errorf("%s: Volume %v, want %v", tc.name, got, tc.volume)
		}
	}
}
