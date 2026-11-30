package worker

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/pipeline"
	"github.com/chitonscan/chitonscan/internal/queue"
)

// readFails returns the entries it read together with an error, as Valkey's
// Read does when giving the surplus back failed.
type readFails struct {
	*queue.Valkey
	failed bool
}

func (r *readFails) Read(ctx context.Context, worker string, max int, block time.Duration) ([]queue.Entry, error) {
	es, err := r.Valkey.Read(ctx, worker, max, block)
	if len(es) > 0 && !r.failed {
		r.failed = true
		return es, errors.New("give back failed")
	}
	return es, err
}

// A read that returns an entry with an error still runs it and keeps its slot:
// with one slot, a leaked slot would stop the worker for good.
func TestReadErrorKeepsEntriesAndSlots(t *testing.T) {
	r := newRig(t, func(c *config.Worker) { c.Slots = 1 }, nil)
	r.w.Queue = &readFails{Valkey: r.q}
	r.start()
	j1 := r.admit("j1", nil)
	eventually(t, "completion", 10*time.Second, func() bool { return r.done_(j1) != "" })
	j2 := r.admit("j2", nil)
	eventually(t, "the next job", 10*time.Second, func() bool { return r.done_(j2) != "" })
	if r.run.calls.Load() != 2 {
		t.Fatalf("runs = %d", r.run.calls.Load())
	}
}

// A job sealed under a key this worker lacks is put aside with its attempt given
// back, not buried, so that a worker that has the key can take it during a rotation.
func TestUnknownKeyIsNotBuried(t *testing.T) {
	// A deferral long enough that the job is still put aside when it is looked at.
	r := newRig(t, func(c *config.Worker) { c.HeavyDefer = 10 * time.Second }, nil)
	r.start()
	// Version 2 of the key, which the worker does not have.
	j := r.admit("j1", func(j *queue.NewJob) {
		b := []byte(j.Sealed)
		b[0] = 'B' // the leading base64 of a version byte other than 1
		j.Sealed = string(b)
	})
	time.Sleep(time.Second)
	rec, ok := r.record(j)
	if !ok || rec.State == queue.StateDead {
		t.Fatalf("buried: %+v", rec)
	}
	// Deferred, and the take is not counted against the job.
	if rec.State != queue.StateDelayed || rec.Attempts != 0 {
		t.Fatalf("state %q, attempts %d; want delayed with 0 attempts", rec.State, rec.Attempts)
	}
	if len(r.notif.calls()) != 0 || r.run.calls.Load() != 0 {
		t.Fatalf("%d callbacks, %d runs", len(r.notif.calls()), r.run.calls.Load())
	}
	if !strings.Contains(r.logs.String(), `"event":"job.unknown_key"`) {
		t.Fatalf("logs:\n%s", r.logs.String())
	}
}

// A result over 64 KiB is replaced by a failure the consumer can read.
func TestResultTooLargeBecomesAFailure(t *testing.T) {
	r := newRig(t, nil, func(context.Context, pipeline.Job) (pipeline.Result, error) {
		res := clean("")
		res.Body = strings.Repeat("x", queue.MaxResult+1)
		return res, nil
	})
	r.start()
	r.admit("j1", nil)
	eventually(t, "the callback", 10*time.Second, func() bool { return len(r.notif.calls()) == 1 })
	if got := r.notif.calls()[0].body; got != pipeline.FailedBody("result too large") {
		t.Fatalf("callback body %q", got)
	}
}
