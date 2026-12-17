package worker

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/engine"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/records"
)

func (f *fake) published() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.events)
}

func (f *fake) heard() []queueBeat {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]queueBeat, len(f.beats))
	for i, b := range f.beats {
		out[i] = queueBeat{b.Pod, b.Slots, b.Busy, b.SignatureVersion, b.Profile, b.LoadedAt}
	}
	return out
}

type queueBeat struct {
	pod    string
	slots  int
	busy   int
	sig    string
	prof   string
	loaded time.Time
}

// decide makes the scan ready for finish: decided clean, with the one whole part done.
func decide(e *env, job *queue.Job) {
	e.f.jobs[job.ID].Outcome, job.Outcome = queue.OutcomeClean, queue.OutcomeClean
	e.f.parts[job.ID] = map[string]queue.PartResult{keyWhole: {}}
}

// A scan that completes tells its user, and its group when it has one, once the row and the job record are final.
func TestFinishPublishesCompleted(t *testing.T) {
	e := newEnv(t)
	job := e.f.active("s", []byte("x"))
	uid := "u-1"
	e.f.scans["s"] = &records.Scan{ID: "s", UserID: &uid}
	decide(e, job)
	if err := e.w.Finish(t.Context(), job); err != nil {
		t.Fatal(err)
	}
	if got := e.f.published(); !slices.Equal(got, []string{"u-1 completed s"}) {
		t.Errorf("events %v", got)
	}
}

// A scan with no user (an API key's, a group token's) still publishes, to its group only.
func TestFinishPublishesWithoutAUser(t *testing.T) {
	e := newEnv(t)
	job := e.f.active("s", []byte("x"))
	e.f.scans["s"] = &records.Scan{ID: "s"}
	decide(e, job)
	if err := e.w.Finish(t.Context(), job); err != nil {
		t.Fatal(err)
	}
	if got := e.f.published(); !slices.Equal(got, []string{" completed s"}) {
		t.Errorf("events %v", got)
	}
}

// A row that cannot be read, or an event that cannot be sent, does not fail the finish.
func TestAnEventIsAHint(t *testing.T) {
	e := newEnv(t)
	job := e.f.active("s", []byte("x"))
	decide(e, job)
	e.f.fail["Get"] = errors.New("database down")
	if err := e.w.Finish(t.Context(), job); err != nil {
		t.Fatalf("finish failed on an unreadable row: %v", err)
	}
}

// The heartbeat gives the pod, its slots, how many are busy, the version and profile, and when the version first
// showed; a new version moves the time and nothing else does.
func TestHeartbeat(t *testing.T) {
	e := newEnv(t)
	clamd := &versioner{v: engine.Version{Engine: "1.5.5", Signature: "daily-1"}}
	sig := NewSignatures(clamd)
	sig.check(t.Context())
	e.w.Signatures = sig
	clock := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	var offset atomic.Int64
	e.w.now = func() time.Time { return clock.Add(time.Duration(offset.Load())) }
	var busy atomic.Int64
	busy.Store(2)

	ctx, stop := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- e.w.Heartbeat(ctx, "pod-1", 4, func() int { return int(busy.Load()) }, 5*time.Millisecond)
	}()
	waitFor(t, func() bool { return len(e.f.heard()) >= 2 })

	first := e.f.heard()[0]
	want := queueBeat{"pod-1", 4, 2, "daily-1", e.f.profile, clock}
	if first != want {
		t.Errorf("first beat %+v, want %+v", first, want)
	}
	// Later beats with the same version keep the first time, whatever the clock says.
	offset.Store(int64(time.Hour))
	busy.Store(0)
	mark := len(e.f.heard())
	waitFor(t, func() bool { return len(e.f.heard()) > mark+1 })
	last := e.f.heard()[len(e.f.heard())-1]
	if last.loaded != clock || last.busy != 0 || last.sig != "daily-1" {
		t.Errorf("same version: %+v", last)
	}
	// A new version moves LoadedAt to when it was first seen.
	clamd.v.Signature = "daily-2"
	sig.check(t.Context())
	mark = len(e.f.heard())
	waitFor(t, func() bool { return len(e.f.heard()) > mark+1 })
	last = e.f.heard()[len(e.f.heard())-1]
	if last.sig != "daily-2" || last.loaded != clock.Add(time.Hour) {
		t.Errorf("new version: %+v", last)
	}
	stop()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// waitFor polls until cond holds, for at most ten seconds: the beats come from a goroutine of their own.
func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(time.Millisecond)
	}
}
