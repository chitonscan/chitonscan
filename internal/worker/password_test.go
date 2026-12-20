package worker

import (
	"slices"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/pipeline"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/records"
)

// interactive is an active scan the user started from the web interface, whose row names them.
func (e *env) interactive(id string, body []byte) *queue.Job {
	job := e.f.active(id, body)
	e.f.jobs[id].Via, job.Via = viaUI, viaUI
	user := "u1"
	e.f.scans[id] = &records.Scan{ID: id, UserID: &user}
	return job
}

// needsPassword is a Prepare that finds the archive's headers encrypted until it is given the password.
func needsPassword(password string) func(pipeline.Artefact) pipeline.Prepared {
	return func(a pipeline.Artefact) pipeline.Prepared {
		if len(a.Passwords) == 0 || string(a.Passwords[0]) != password {
			return pipeline.Prepared{Type: "sevenzip", NeedsPassword: true}
		}
		return pipeline.Prepared{Type: "sevenzip", Found: pipeline.PartResult{Detail: pipeline.Detail{SignatureVersion: "daily-1"}}}
	}
}

func TestInteractiveIsPassedToThePipeline(t *testing.T) {
	e := newEnv(t)
	e.p.prepared = clean()
	for via, want := range map[string]bool{viaUI: true, "api": false, viaWebhook: false} {
		id := "s-" + via
		job := e.f.active(id, []byte("x"))
		e.f.jobs[id].Via, job.Via = via, via
		if via == viaWebhook {
			continue // fetched first; the flag is the same code
		}
		if err := e.w.Prepare(t.Context(), job); err != nil {
			t.Fatal(err)
		}
		if e.p.got.Interactive != want {
			t.Errorf("via %s: interactive %v", via, e.p.got.Interactive)
		}
	}
}

// A prepare that needs the password does not decide, record what it found or split: it leaves the checks to the scan
// stage, which waits.
func TestPrepareDefersForAPassword(t *testing.T) {
	e := newEnv(t)
	job := e.interactive("s", []byte("x"))
	e.p.prepare = needsPassword("pw")
	if err := e.w.Prepare(t.Context(), job); err != nil {
		t.Fatal(err)
	}
	j := e.f.job("s")
	if j.Stage != queue.StageScan || j.Task != queue.KindScan || j.Deferred != queue.DeferredPending || j.Outcome != "" ||
		j.Phase != queue.PhaseActive || j.Split != "" || j.Format != "sevenzip" {
		t.Errorf("job: %+v", j)
	}
	if _, ok := e.f.parts["s"][keyPrepare]; ok {
		t.Error("what a deferred prepare found is kept: the run with the password finds it again")
	}
	if !e.f.running["s"] || !e.f.queued(queue.KindScan, "s") {
		t.Error("the row runs and scan is queued")
	}
}

// The scan stage runs the checks first, and with no password it waits: the move, the times, one event to the user.
func TestDeferredChecksWaitForThePassword(t *testing.T) {
	e := newEnv(t)
	job := e.interactive("s", []byte("x"))
	e.p.prepare = needsPassword("pw")
	if err := e.w.Prepare(t.Context(), job); err != nil {
		t.Fatal(err)
	}
	deadline := e.f.job("s").Deadline
	before := time.Now()
	scan := e.f.job("s")
	if err := e.w.Scan(t.Context(), &scan, nil); err != nil {
		t.Fatal(err)
	}
	j := e.f.job("s")
	wait := time.Duration(config.Defaults().ScanPasswordWait)
	if j.Phase != queue.PhaseAwaitingPassword || j.Deferred != queue.DeferredPending || j.Outcome != "" {
		t.Errorf("job: %+v", j)
	}
	if d := time.Unix(j.WaitUntil, 0); d.Before(before.Add(wait).Add(-time.Second)) || d.After(time.Now().Add(wait)) {
		t.Errorf("waitUntil %v, want now + scan.password_wait", d)
	}
	if j.Deadline != deadline+int64(wait/time.Second) {
		t.Errorf("deadline moved by %ds, want %ds", j.Deadline-deadline, wait/time.Second)
	}
	if !slices.Equal(e.f.events, []string{"u1 password_required s"}) {
		t.Errorf("events %q", e.f.events)
	}
	if _, ok := e.f.parts["s"][keyPrepare]; ok || e.p.gets != 2 {
		t.Errorf("nothing is recorded while it waits (%d prepares)", e.p.gets)
	}

	// The task run again, as a redelivery: the scan is waiting already, so nothing is moved or published twice.
	again := e.f.job("s")
	again.Phase = queue.PhaseActive // what the task read when it started
	if err := e.w.Scan(t.Context(), &again, nil); err != nil {
		t.Fatal(err)
	}
	if got := e.f.job("s"); got.Deadline != j.Deadline || len(e.f.events) != 1 {
		t.Errorf("a repeat moved the deadline to %d and published %q", got.Deadline, e.f.events)
	}
}

// After the password the same Prepare runs, every check with it: what it finds is kept, the split recorded, the
// deferral cleared, and the scan goes on in the same task. A scan it rejects ends there.
func TestResumeRunsTheChecksWithThePassword(t *testing.T) {
	e := newEnv(t)
	job := e.interactive("s", []byte("x"))
	e.p.prepare = func(a pipeline.Artefact) pipeline.Prepared {
		p := needsPassword("pw")(a)
		p.Split = &pipeline.Split{Stride: 10, Overlap: 1}
		return p
	}
	if err := e.w.Prepare(t.Context(), job); err != nil {
		t.Fatal(err)
	}
	scan := e.f.job("s")
	if err := e.w.Scan(t.Context(), &scan, nil); err != nil {
		t.Fatal(err)
	}
	// The user posts the password: the phase is active again, the password kept, the task the resume.
	e.f.jobs["s"].Phase, e.f.jobs["s"].Task = queue.PhaseActive, queue.KindScanResume
	e.f.passwords["s"] = []string{"pw"}
	e.p.result = &pipeline.PartResult{Detail: pipeline.Detail{SignatureVersion: "daily-1"}}
	resumed := e.f.job("s")
	if err := e.w.Scan(t.Context(), &resumed, nil); err != nil {
		t.Fatal(err)
	}
	j := e.f.job("s")
	// The scan went on, in the same task, to its result.
	if j.Deferred != queue.DeferredDone || j.Split == "" || j.Phase != queue.PhaseActive || j.Outcome != queue.OutcomeClean {
		t.Errorf("job: %+v", j)
	}
	if _, ok := e.f.parts["s"][keyPrepare]; !ok {
		t.Error("what the checks found is kept under prepare")
	}
	if !e.p.got.Interactive || len(e.p.got.Passwords) != 1 || e.p.got.Passwords[0] != "pw" {
		t.Errorf("artefact %+v", e.p.got)
	}
	// A task that comes again, the checks done, does not run them again.
	n := e.p.gets
	again := e.f.job("s")
	if err := e.w.Scan(t.Context(), &again, nil); err != nil {
		t.Fatal(err)
	}
	if e.p.gets != n {
		t.Error("the checks were run again")
	}
}

func TestResumeRejectedByTheChecks(t *testing.T) {
	e := newEnv(t)
	job := e.interactive("s", []byte("x"))
	e.p.prepare = needsPassword("pw")
	if err := e.w.Prepare(t.Context(), job); err != nil {
		t.Fatal(err)
	}
	e.f.passwords["s"] = []string{"pw"}
	e.p.prepare = func(pipeline.Artefact) pipeline.Prepared {
		p := pipeline.Prepared{Type: "sevenzip", Decided: true}
		p.Found.Rejected, p.Found.Reason = true, pipeline.ReasonBombLimit
		return p
	}
	scan := e.f.job("s")
	if err := e.w.Scan(t.Context(), &scan, nil); err != nil {
		t.Fatal(err)
	}
	if j := e.f.job("s"); j.Outcome != queue.OutcomeRejected || j.Reason != pipeline.ReasonBombLimit {
		t.Errorf("a bomb found with the password: %+v", j)
	}
	if !e.f.queued(queue.KindFinish, "s") {
		t.Error("finish is queued")
	}
}

// A walk that stops at an encrypted entry is the same wait, with nothing recorded of the walk's end.
func TestWalkWaitsForThePassword(t *testing.T) {
	e := newEnv(t)
	job := e.interactive("s", []byte("x"))
	e.p.prepared = clean()
	if err := e.w.Prepare(t.Context(), job); err != nil {
		t.Fatal(err)
	}
	e.p.needs = true
	scan := e.f.job("s")
	if err := e.w.Scan(t.Context(), &scan, nil); err != nil {
		t.Fatal(err)
	}
	if j := e.f.job("s"); j.Phase != queue.PhaseAwaitingPassword || j.Outcome != "" {
		t.Errorf("job: %+v", j)
	}
	if _, ok := e.f.parts["s"][keyWalk]; ok || !slices.Equal(e.f.events, []string{"u1 password_required s"}) {
		t.Errorf("the walk did not end: parts %v, events %q", e.f.parts["s"], e.f.events)
	}
	// The password comes: the walk is made again and ends.
	e.f.jobs["s"].Phase = queue.PhaseActive
	e.f.passwords["s"] = []string{"pw"}
	e.p.result = &pipeline.PartResult{Detail: pipeline.Detail{SignatureVersion: "daily-1"}}
	resumed := e.f.job("s")
	if err := e.w.Scan(t.Context(), &resumed, nil); err != nil {
		t.Fatal(err)
	}
	if j := e.f.job("s"); j.Phase != queue.PhaseActive || len(e.f.events) != 1 {
		t.Errorf("job after the resume: %+v", j)
	}
}

// A scan decided while its task decides to wait is not moved: finish is made sure of.
func TestWaitForADecidedScan(t *testing.T) {
	e := newEnv(t)
	job := e.interactive("s", []byte("x"))
	e.p.prepare = needsPassword("pw")
	if err := e.w.Prepare(t.Context(), job); err != nil {
		t.Fatal(err)
	}
	e.f.jobs["s"].Outcome, e.f.jobs["s"].Reason = queue.OutcomeFailed, queue.ReasonCancelled
	scan := e.f.job("s")
	scan.Outcome = ""
	if err := e.w.Scan(t.Context(), &scan, nil); err != nil {
		t.Fatal(err)
	}
	if j := e.f.job("s"); j.Phase != queue.PhaseActive || len(e.f.events) != 0 || !e.f.queued(queue.KindFinish, "s") {
		t.Errorf("job %+v, events %q", j, e.f.events)
	}
}

// A scan that is walked asks again once the split is recorded, and that walk can meet the encrypted entry: it waits
// there as well.
func TestWaitAfterTheSplit(t *testing.T) {
	e := newEnv(t)
	job := e.interactive("s", []byte("x"))
	e.p.prepared = clean()
	if err := e.w.Prepare(t.Context(), job); err != nil {
		t.Fatal(err)
	}
	e.p.walk = &pipeline.Split{Stride: 40, Overlap: 8}
	e.p.needs = true
	scan := e.f.job("s")
	if err := e.w.Scan(t.Context(), &scan, nil); err != nil {
		t.Fatal(err)
	}
	if j := e.f.job("s"); j.Phase != queue.PhaseAwaitingPassword || j.Outcome != "" {
		t.Errorf("job: %+v", j)
	}
	if !slices.Equal(e.f.events, []string{"u1 password_required s"}) {
		t.Errorf("events %q", e.f.events)
	}
}
