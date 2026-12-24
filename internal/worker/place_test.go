package worker

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	delivered []string // "to name"
	hashes    []storage.Hashes
	recorded  []string // "to path result"
	body      []byte   // what the source read
	err       error    // what Deliver and Record fail with
	opened    storage.Origin
	data      []byte
	openErr   error
	up        map[string]bool
}

func (p *places) Deliver(ctx context.Context, src storage.Source, to config.Location, name string, h storage.Hashes) error {
	p.hashes = append(p.hashes, h)
	if p.err != nil {
		return p.err
	}
	r, err := src(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	p.body, _ = io.ReadAll(r)
	p.delivered = append(p.delivered, to.Name+" "+name)
	return nil
}

func (p *places) Open(_ context.Context, _ config.Location, _ string) (storage.Reader, storage.Origin, error) {
	if p.openErr != nil {
		return nil, storage.Origin{}, p.openErr
	}
	return memReader(p.data), p.opened, nil
}

func (p *places) Pinned(_ config.Location, _ string, _ storage.Origin) (storage.Reader, error) {
	return memReader(p.data), nil
}

func (p *places) Record(_ context.Context, loc config.Location, path string, _ storage.Origin, o storage.Outcome) error {
	if p.err != nil {
		return p.err
	}
	p.recorded = append(p.recorded, loc.Name+" "+path+" "+o.Result)
	return nil
}

func (p *places) Probe(context.Context) map[string]bool { return p.up }

type memReader []byte

func (m memReader) Size() int64 { return int64(len(m)) }
func (m memReader) Open(context.Context) (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(m)), nil
}
func (m memReader) OpenRange(_ context.Context, off, n int64) (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(m[off : off+n])), nil
}

// withLocations gives the worker a configuration that has locations, and storage that is a fake.
func (e *env) withLocations() *places {
	snap := &config.Snapshot{Settings: config.Defaults(), Locations: map[string]config.Location{
		"builds":     {Name: "builds", Deliver: true, Reference: true, Unsure: "review", Infected: "quarantine"},
		"drop":       {Name: "drop", Deliver: true, Unsure: "delete", Infected: "delete"},
		"review":     {Name: "review", Deliver: true},
		"quarantine": {Name: "quarantine", Deliver: true},
	}}
	e.w.Config = func() *config.Snapshot { return snap }
	p := &places{}
	e.w.Locations = p
	return p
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
		name, outcome, location string
		caution                 bool
		want                    placeTask
		placement               string
	}{
		{"clean goes to the target", "", "builds", false, placeTask{Kind: placeDeliver, To: "builds", Name: "report.pdf"}, placementPending},
		{"infected goes to its location", queue.OutcomeInfected, "builds", false, placeTask{Kind: placeDeliver, To: "quarantine", Name: "report.pdf"}, placementPending},
		{"unsure goes to its location", "", "builds", true, placeTask{Kind: placeDeliver, To: "review", Name: "report.pdf"}, placementPending},
		{"PUA with caution is unsure", queue.OutcomePUA, "builds", true, placeTask{Kind: placeDeliver, To: "review", Name: "report.pdf"}, placementPending},
	} {
		e := newEnv(t)
		e.withLocations()
		job := e.storing(tc.outcome, tc.location, "report.pdf", tc.caution)
		if err := e.w.Finish(t.Context(), job); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		got := e.placeTaskOf(t, "s")
		got.SHA256, got.Size = "", 0
		if got != tc.want {
			t.Errorf("%s: task %+v, want %+v", tc.name, got, tc.want)
		}
		if p := e.f.scans["s"].Placement; p != tc.placement {
			t.Errorf("%s: placement %q", tc.name, p)
		}
		if _, ok := e.f.objects[originalKey("s")]; !ok {
			t.Errorf("%s: the original is kept until it is placed", tc.name)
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

func TestPlaceDelivers(t *testing.T) {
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
	if len(p.delivered) != 1 || p.delivered[0] != "builds s" || string(p.body) != "hello" {
		t.Errorf("delivered %v %q", p.delivered, p.body)
	}
	if s := e.f.scans["s"]; s.Placement != placementDone || len(e.f.objects) != 0 {
		t.Errorf("done, and the original is deleted: %q %v", s.Placement, e.f.objects)
	}
}

func TestPlaceHoldsWhenItCannotBeMade(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    error
		reason string
	}{
		{"target exists", &storage.Error{Reason: storage.ReasonTargetExists, Err: errors.New("x")}, storage.ReasonTargetExists},
		{"verify failed", &storage.Error{Reason: storage.ReasonVerifyFailed, Err: errors.New("x")}, storage.ReasonVerifyFailed},
	} {
		e := newEnv(t)
		p := e.withLocations()
		p.err = tc.err
		job := e.storing("", "builds", "", false)
		if err := e.w.Finish(t.Context(), job); err != nil {
			t.Fatal(err)
		}
		if err := e.w.Place(t.Context(), "s", e.f.payloads[queue.KindPlace+":s"]); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := e.f.called("SetPlacement"); len(got) != 1 || got[0] != "SetPlacement held "+tc.reason+" " {
			t.Errorf("%s: %v", tc.name, got)
		}
		if _, ok := e.f.objects[originalKey("s")]; !ok {
			t.Errorf("%s: a held upload keeps its original", tc.name)
		}
		if len(e.f.called("Hold")) != 1 {
			t.Errorf("%s: the original is retagged held", tc.name)
		}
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
	// A webhook reference: its callback is not queued until the outcome is recorded.
	e := newEnv(t)
	p := e.withLocations()
	job := e.f.active("s", []byte("hello"))
	j := e.f.jobs["s"]
	for _, x := range []*queue.Job{job, j} {
		x.Via, x.Ref, x.Storage, x.Target = viaWebhook, true, "builds", "out/app.tar"
		x.Origin = `{"VersionID":"v1","Size":5}`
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
	if len(p.recorded) != 1 || p.recorded[0] != "builds out/app.tar clean" || !e.f.queued(queue.KindCallback, "s") {
		t.Errorf("recorded %v, tasks %v", p.recorded, e.f.tasks)
	}
	// A reference that cannot be recorded is failed, not held, and the callback still goes.
	e = newEnv(t)
	p = e.withLocations()
	p.err = &storage.Error{Reason: storage.ReasonOriginChanged, Err: errors.New("x")}
	job = e.f.active("s", []byte("hello"))
	j = e.f.jobs["s"]
	for _, x := range []*queue.Job{job, j} {
		x.Via, x.Ref, x.Storage, x.Target = viaWebhook, true, "builds", "out/app.tar"
		x.Origin = `{"VersionID":"v1","Size":5}`
	}
	e.f.scans["s"] = &records.Scan{ID: "s", Via: viaWebhook, Resume: ptr(callbackURL), TokenID: ptr("t")}
	e.decided(job, queue.OutcomeClean, "")
	if err := e.w.Finish(t.Context(), job); err != nil {
		t.Fatal(err)
	}
	if err := e.w.Place(t.Context(), "s", e.f.payloads[queue.KindPlace+":s"]); err != nil {
		t.Fatal(err)
	}
	if got := e.f.called("SetPlacement"); len(got) != 1 || got[0] != "SetPlacement failed origin_changed " || !e.f.queued(queue.KindCallback, "s") {
		t.Errorf("%v, tasks %v", got, e.f.tasks)
	}
}

// An unsure result is recorded as unsure: an untagged object would look unscanned.
func TestUnsureReferenceIsRecorded(t *testing.T) {
	for _, tc := range []struct {
		name, outcome, reason string
		caution               bool
		want                  string // the recorded result; "" for none
	}{
		{"flagged clean", queue.OutcomeClean, "", true, "unsure"},
		{"flagged PUA", queue.OutcomePUA, "", true, "unsure"},
		{"rejected", queue.OutcomeRejected, queue.ReasonBombLimit, false, "unsure"},
		{"failed", queue.OutcomeFailed, queue.ReasonFetchFailed, false, "unsure"},
		{"cancelled says nothing", queue.OutcomeFailed, queue.ReasonCancelled, false, ""},
		{"infected stays infected", queue.OutcomeInfected, "", true, "infected"},
	} {
		e := newEnv(t)
		e.withLocations()
		job := e.f.active("s", []byte("hello"))
		for _, x := range []*queue.Job{job, e.f.jobs["s"]} {
			x.Ref, x.Storage, x.Target, x.Origin = true, "builds", "a", `{"VersionID":"v1"}`
		}
		e.f.scans["s"] = &records.Scan{ID: "s"}
		found := pipeline.PartResult{}
		if tc.caution {
			found.Detail.Caution = []string{"mismatch"}
		}
		if tc.outcome == queue.OutcomeInfected {
			found.Infected = true
		}
		if tc.outcome == queue.OutcomePUA {
			found.PUA = true
		}
		q, _ := found.Queue()
		e.f.parts["s"] = map[string]queue.PartResult{keyWhole: q}
		e.f.jobs["s"].Outcome, job.Outcome = tc.outcome, tc.outcome
		e.f.jobs["s"].Reason, job.Reason = tc.reason, tc.reason
		if err := e.w.Finish(t.Context(), job); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if tc.want == "" {
			if e.f.queued(queue.KindPlace, "s") || e.f.scans["s"].Placement != "none" {
				t.Errorf("%s: nothing is recorded", tc.name)
			}
			continue
		}
		if got := e.placeTaskOf(t, "s"); got.Kind != placeRecord || got.Outcome.Result != tc.want {
			t.Errorf("%s: task %+v, want a record of %s", tc.name, got, tc.want)
		}
	}
}

// The verdict tag is always written: signatures that do not fit are cut at a whole signature, with the count left out.
func TestSignaturesTagIsCutAtASignature(t *testing.T) {
	list := func(n int) []records.Finding {
		var fs []records.Finding
		for i := range n {
			fs = append(fs, records.Finding{Signature: fmt.Sprintf("Win.Trojan.Sample-%04d", i)})
		}
		return fs
	}
	if got := signatures(append(list(3), list(3)...)); got != "Win.Trojan.Sample-0000 Win.Trojan.Sample-0001 Win.Trojan.Sample-0002" {
		t.Errorf("a short list is whole and each once: %q", got)
	}
	for _, n := range []int{12, 13, 200} {
		got := signatures(list(n))
		if len(got) > maxSignatures {
			t.Fatalf("%d signatures: %d bytes, over %d", n, len(got), maxSignatures)
		}
		cut := strings.LastIndex(got, " +")
		if cut < 0 {
			t.Fatalf("%d signatures: no count of the rest in %q", n, got)
		}
		kept := strings.Split(got[:cut], " ")
		for i, k := range kept {
			if k != list(n)[i].Signature {
				t.Fatalf("%d signatures: %q is not a whole signature", n, k)
			}
		}
		if want := fmt.Sprintf(" +%d more", n-len(kept)); got[cut:] != want {
			t.Errorf("%d signatures: the tail %q, want %q", n, got[cut:], want)
		}
		if len(got)+len(" Win.Trojan.Sample-0000") <= maxSignatures {
			t.Errorf("%d signatures: another would have fit", n)
		}
	}
	// A character S3 does not allow in a tag becomes "_".
	if got := signatures([]records.Finding{{Signature: "Heur.A!b,c é"}}); got != "Heur.A_b_c__" {
		t.Errorf("a name with characters a tag cannot hold: %q", got)
	}
	// One name longer than the tag: only the count.
	long := []records.Finding{{Signature: strings.Repeat("x", 300)}, {Signature: "b"}}
	if got := signatures(long); got != "+2 more" {
		t.Errorf("a name that cannot fit: %q", got)
	}
}

func TestOpenReference(t *testing.T) {
	// Not in place: copied to the working bucket.
	e := newEnv(t)
	p := e.withLocations()
	p.data, p.opened = []byte("hello"), storage.Origin{Size: 5, ETag: "e"}
	job := e.f.active("s", nil)
	delete(e.f.objects, originalKey("s"))
	for _, x := range []*queue.Job{job, e.f.jobs["s"]} {
		x.Ref, x.Storage, x.Target, x.SHA256, x.Size = true, "builds", "a", "", 0
	}
	done, err := e.w.openReference(t.Context(), job)
	if err != nil || done {
		t.Fatalf("%v %v", done, err)
	}
	if string(e.f.objects[originalKey("s")]) != "hello" || e.f.jobs["s"].InPlace || e.f.jobs["s"].SHA256 == "" || job.Size != 5 || job.Entropy < 1.9 || job.Entropy > 2 {
		t.Errorf("job %+v", e.f.jobs["s"])
	}

	// In place: nothing is written, and the job says so.
	e = newEnv(t)
	p = e.withLocations()
	p.data, p.opened = []byte("hello"), storage.Origin{Size: 5, VersionID: "v1"}
	job = e.f.active("s", nil)
	delete(e.f.objects, originalKey("s"))
	for _, x := range []*queue.Job{job, e.f.jobs["s"]} {
		x.Ref, x.Storage, x.Target, x.SHA256, x.Size = true, "builds", "a", "", 0
	}
	if done, err := e.w.openReference(t.Context(), job); err != nil || done {
		t.Fatalf("%v %v", done, err)
	}
	if _, ok := e.f.objects[originalKey("s")]; ok || !e.f.jobs["s"].InPlace || e.f.jobs["s"].SHA256 == "" {
		t.Errorf("in place: %+v, objects %v", e.f.jobs["s"], e.f.objects)
	}
	if _, ok := e.f.objects[originalKey("s")]; ok {
		t.Error("nothing is stored")
	}
}

func TestOpenReferenceRefusals(t *testing.T) {
	for _, tc := range []struct {
		name      string
		location  string
		openErr   error
		size      int64
		outcome   string
		reason    string
		wantRetry bool
	}{
		{"gone", "builds", storage.ErrGone, 5, queue.OutcomeFailed, queue.ReasonFetchFailed, false},
		{"location removed", "nowhere", nil, 5, queue.OutcomeFailed, queue.ReasonFetchFailed, false},
		{"not for references", "drop", nil, 5, queue.OutcomeFailed, queue.ReasonFetchFailed, false},
		{"too large", "builds", nil, 1 << 62, queue.OutcomeRejected, queue.ReasonTooLarge, false},
		{"unavailable", "builds", &storage.Error{Reason: storage.ReasonStorageUnavailable, Err: errors.New("x")}, 5, "", "", true},
	} {
		e := newEnv(t)
		p := e.withLocations()
		p.data, p.openErr, p.opened = []byte("hello"), tc.openErr, storage.Origin{Size: tc.size, VersionID: "v"}
		job := e.f.active("s", nil)
		for _, x := range []*queue.Job{job, e.f.jobs["s"]} {
			x.Ref, x.Storage, x.Target, x.SHA256 = true, tc.location, "a", ""
		}
		done, err := e.w.openReference(t.Context(), job)
		if tc.wantRetry {
			if err == nil || done {
				t.Errorf("%s: %v %v", tc.name, done, err)
			}
			continue
		}
		if err != nil || !done {
			t.Errorf("%s: %v %v", tc.name, done, err)
		}
		if j := e.f.jobs["s"]; j.Outcome != tc.outcome || j.Reason != tc.reason {
			t.Errorf("%s: job %+v", tc.name, j)
		}
	}
}

func TestLostPlacement(t *testing.T) {
	// An upload whose place task is gone and whose original is still there is held, as lost.
	e := newEnv(t)
	e.withLocations()
	done := time.Now().Add(-time.Hour)
	e.f.scans["s"] = &records.Scan{ID: "s", Via: viaUI, Storage: ptr("builds"), Placement: placementPending, CompletedAt: &done}
	e.f.objects[originalKey("s")] = []byte("x")
	if err := e.w.Lost(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := e.f.called("SetPlacement"); len(got) != 1 || got[0] != "SetPlacement held lost " {
		t.Errorf("%v", got)
	}
	// Without its original, or a reference: failed, lost.
	e = newEnv(t)
	e.withLocations()
	e.f.scans["s"] = &records.Scan{ID: "s", Via: viaUI, Storage: ptr("builds"), Placement: placementPending, CompletedAt: &done}
	if err := e.w.Lost(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := e.f.called("SetPlacement"); len(got) != 1 || got[0] != "SetPlacement failed lost " {
		t.Errorf("%v", got)
	}
}

func TestStorageProbe(t *testing.T) {
	e := newEnv(t)
	p := e.withLocations()
	p.up = map[string]bool{"builds": true, "drop": false}
	if err := e.w.Storage(t.Context()); err != nil {
		t.Fatal(err)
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
	task := e.claim(t, placeTask{Kind: placeDeliver, To: "review", Name: "mine.bin", ByUser: true})
	if err := e.w.Place(t.Context(), "s", task); err != nil {
		t.Fatal(err)
	}
	if len(p.delivered) != 1 || p.delivered[0] != "review mine.bin" || string(p.body) != "hello" {
		t.Errorf("delivered %v %q", p.delivered, p.body)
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
	p.err = &storage.Error{Reason: storage.ReasonTargetExists, Err: errors.New("x")}
	task := e.claim(t, placeTask{Kind: placeDeliver, To: "review", Name: "mine.bin", ByUser: true})
	if err := e.w.Place(t.Context(), "s", task); err != nil {
		t.Fatal(err)
	}
	if got := e.f.called("SetPlacement"); len(got) != 1 || got[0] != "SetPlacement held target_exists " {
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
	task := e.claim(t, placeTask{Kind: placeDiscard})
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
		{Kind: placeDeliver, To: "review", Name: "n", ByUser: true},
		{Kind: placeDiscard},
	} {
		e := newEnv(t)
		p := e.withLocations()
		e.heldUpload(t)
		delete(e.f.objects, originalKey("s")) // the bucket's lifecycle rule removed it
		if err := e.w.Place(t.Context(), "s", e.claim(t, task)); err != nil {
			t.Fatal(err)
		}
		if e.f.scans["s"].Placement != placementExpired || len(p.delivered) != 0 {
			t.Errorf("%s: %q %v", task.Kind, e.f.scans["s"].Placement, p.delivered)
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
	task := e.claim(t, placeTask{Kind: placeDiscard})
	e.f.beforeHead = func(string) { e.f.scans["s"].Placement = placementDone } // the lost-scan check or another task
	if err := e.w.Place(t.Context(), "s", task); err != nil {
		t.Fatal(err)
	}
	if got := e.f.scans["s"].Placement; got != placementDone {
		t.Errorf("placement %q, want done", got)
	}
}
