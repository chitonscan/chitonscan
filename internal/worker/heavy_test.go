package worker

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/pipeline"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// sized is a runner that plays the pipeline's two points: the size from the headers, then,
// for a size that was not stated, the moment the download passes the threshold. A job holds
// until its name is released.
type sized struct {
	mu      sync.Mutex
	sizes   map[string]int64
	retried map[string]bool // the pipeline fetches again after a dropped connection: OnHeaders is called twice
	hold    map[string]chan struct{}
	started []string
}

func newSized(sizes map[string]int64, held ...string) *sized {
	s := &sized{sizes: sizes, hold: map[string]chan struct{}{}}
	for _, n := range held {
		s.hold[n] = make(chan struct{})
	}
	return s
}

func (s *sized) run(ctx context.Context, j pipeline.Job) (pipeline.Result, error) {
	size := s.sizes[j.Name]
	if j.OnHeaders != nil {
		if err := j.OnHeaders(size); err != nil {
			return pipeline.Result{}, err
		}
		if s.retried[j.Name] {
			if err := j.OnHeaders(size); err != nil {
				return pipeline.Result{}, err
			}
		}
	}
	if size < 0 && j.OnThreshold != nil {
		j.OnThreshold()
	}
	s.mu.Lock()
	s.started = append(s.started, j.Name)
	ch := s.hold[j.Name]
	s.mu.Unlock()
	if ch != nil {
		select {
		case <-ch:
		case <-ctx.Done():
			return pipeline.Result{}, context.Cause(ctx)
		}
	}
	return clean(""), nil
}

func (s *sized) release(name string) { close(s.hold[name]) }

func (s *sized) ran(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, n := range s.started {
		if n == name {
			return true
		}
	}
	return false
}

func heavyRig(t *testing.T, s *sized, slots int) *rig {
	return newRig(t, func(c *config.Worker) {
		c.Slots, c.HeavySlots, c.HeavyThreshold, c.HeavyDefer = 3, slots, 100, 300*time.Millisecond
	}, s.run)
}

func named(name, opts string) func(*queue.NewJob) {
	return func(j *queue.NewJob) {
		j.Name = name
		if opts != "" {
			j.Opts = opts
		}
	}
}

// FR-27: with one heavy slot, a second heavy job is deferred and a light one is taken instead; the
// deferral costs the job no attempt, and it runs once the first has finished.
func TestHeavySecondJobIsDeferred(t *testing.T) {
	s := newSized(map[string]int64{"h1": 500, "h2": 500, "l1": 10}, "h1")
	r := heavyRig(t, s, 1)
	r.start()
	r.admit("h1", named("h1", ""))
	eventually(t, "the first heavy job", 5*time.Second, func() bool { return s.ran("h1") })
	h2 := r.admit("h2", named("h2", ""))
	l1 := r.admit("l1", named("l1", ""))
	eventually(t, "the light job to be taken while the heavy slot is full", 5*time.Second, func() bool { return r.done_(l1) == "clean" })
	rec, ok := r.record(h2)
	if !ok || r.done_(h2) != "" || s.ran("h2") {
		t.Fatalf("the second heavy job ran: %+v", rec)
	}
	if v := testutil.ToFloat64(r.w.Metrics.HeavyJobsRunning); v != 1 {
		t.Fatalf("heavy_jobs_running = %v", v)
	}
	if !strings.Contains(r.logs.String(), `"event":"job.deferred"`) {
		t.Fatalf("no job.deferred event:\n%s", r.logs.String())
	}
	s.release("h1")
	eventually(t, "the deferred job to run after the first ends", 10*time.Second, func() bool { return r.done_(h2) == "clean" })
	if rec, _ := r.record(h2); rec.Attempts > 1 {
		t.Fatalf("a deferral counted an attempt: %+v", rec)
	}
	eventually(t, "the heavy slot to be free", 3*time.Second, func() bool { return testutil.ToFloat64(r.w.Metrics.HeavyJobsRunning) == 0 })
	r.noLeaks()
}

// FR-27: the option "always" makes a small file heavy; "never" keeps a big one light however full the slot is.
func TestHeavyOptions(t *testing.T) {
	s := newSized(map[string]int64{"a1": 10, "a2": 10, "n1": 500, "n2": 500, "h": 500}, "a1", "h")
	r := heavyRig(t, s, 1)
	r.start()
	r.admit("a1", named("a1", "heavy=always"))
	eventually(t, "a1", 5*time.Second, func() bool { return s.ran("a1") })
	if v := testutil.ToFloat64(r.w.Metrics.HeavyJobsRunning); v != 1 {
		t.Fatalf("a small file with heavy=always is not counted: %v", v)
	}
	// The slot is full: a second "always" job is deferred, a big "never" job is not.
	a2 := r.admit("a2", named("a2", "heavy=always"))
	n1 := r.admit("n1", named("n1", "heavy=never"))
	n2 := r.admit("n2", named("n2", "heavy=never"))
	eventually(t, "the never jobs", 5*time.Second, func() bool { return r.done_(n1) == "clean" && r.done_(n2) == "clean" })
	if s.ran("a2") || r.done_(a2) != "" {
		t.Fatal("a second heavy=always job ran while the slot was full")
	}
	s.release("a1")
	eventually(t, "a2 after a1", 10*time.Second, func() bool { return r.done_(a2) == "clean" })
}

// FR-27: a size that is not in the headers counts as heavy once the download passes the threshold,
// and the cap is soft: the job finishes, and the overshoot is counted.
func TestHeavyUnknownSizeOvercommits(t *testing.T) {
	s := newSized(map[string]int64{"h1": 500, "u1": -1, "h3": 500}, "h1", "u1")
	r := heavyRig(t, s, 1)
	r.start()
	r.admit("h1", named("h1", ""))
	eventually(t, "h1", 5*time.Second, func() bool { return s.ran("h1") })
	u1 := r.admit("u1", named("u1", ""))
	eventually(t, "u1 to start", 5*time.Second, func() bool { return s.ran("u1") })
	if v := testutil.ToFloat64(r.w.Metrics.HeavyOvercommit); v != 1 {
		t.Fatalf("heavy_overcommit_total = %v", v)
	}
	if v := testutil.ToFloat64(r.w.Metrics.HeavyJobsRunning); v != 2 {
		t.Fatalf("heavy_jobs_running = %v", v)
	}
	// While over the cap, no new heavy job is taken.
	h3 := r.admit("h3", named("h3", ""))
	time.Sleep(500 * time.Millisecond)
	if s.ran("h3") {
		t.Fatal("a heavy job was taken while the worker was over its cap")
	}
	s.release("u1")
	s.release("h1")
	eventually(t, "everything to finish", 10*time.Second, func() bool { return r.done_(u1) == "clean" && r.done_(h3) == "clean" })
}

// With CHITOND_HEAVY_SLOTS=0 the feature is off: every job is light and nothing is deferred.
func TestHeavyOff(t *testing.T) {
	s := newSized(map[string]int64{"b1": 500, "b2": 500})
	r := heavyRig(t, s, 0)
	r.start()
	b1, b2 := r.admit("b1", named("b1", "")), r.admit("b2", named("b2", ""))
	eventually(t, "both", 5*time.Second, func() bool { return r.done_(b1) == "clean" && r.done_(b2) == "clean" })
	if strings.Contains(r.logs.String(), "job.deferred") {
		t.Fatal("a job was deferred with heavy slots off")
	}
}

// A second fetch attempt of a heavy job, which calls OnHeaders again, neither defers the job against
// itself nor counts its slot twice.
func TestHeavyRetriedFetchCountsOnce(t *testing.T) {
	for _, slots := range []int{1, 2} {
		s := newSized(map[string]int64{"r1": 500}, "r1")
		s.retried = map[string]bool{"r1": true}
		r := heavyRig(t, s, slots)
		r.start()
		j := r.admit("r1", named("r1", ""))
		eventually(t, "the job to run", 5*time.Second, func() bool { return s.ran("r1") })
		if v := testutil.ToFloat64(r.w.Metrics.HeavyJobsRunning); v != 1 {
			t.Fatalf("slots %d: heavy_jobs_running = %v after a retried fetch", slots, v)
		}
		if strings.Contains(r.logs.String(), "job.deferred") {
			t.Fatalf("slots %d: the job was deferred against itself", slots)
		}
		s.release("r1")
		eventually(t, "the job to finish", 5*time.Second, func() bool { return r.done_(j) == "clean" })
		eventually(t, "the slot to be free", 3*time.Second, func() bool { return testutil.ToFloat64(r.w.Metrics.HeavyJobsRunning) == 0 })
		r.stop()
	}
}
