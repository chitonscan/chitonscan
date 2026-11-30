package worker

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/pipeline"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// The scratch ledger and the floor, over a worker with a real Valkey.

// fakeVolume is a volume whose free space a test sets.
type fakeVolume struct {
	mu         sync.Mutex
	free, size int64
}

func (v *fakeVolume) VolumeBytes(string) (int64, int64, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.free, v.size, nil
}

func (v *fakeVolume) set(free int64) { v.mu.Lock(); v.free = free; v.mu.Unlock() }

const gib = 1 << 30

// Below the floor a worker takes no new queue job, says so in its status and its metrics, and recovers when the free
// space is back above it.
func TestScratchLowTakesNoQueueJobsAndRecovers(t *testing.T) {
	var ran atomic.Int32
	r := newRig(t, func(c *config.Worker) { c.ScratchFloor = gib }, func(context.Context, pipeline.Job) (pipeline.Result, error) {
		ran.Add(1)
		return clean(""), nil
	})
	vol := &fakeVolume{free: 100 << 20, size: 10 * gib}
	r.w.Volume = vol
	r.start()
	eventually(t, "the worker to be scratch-low with 100 MiB free of a floor of 1 GiB", 3*time.Second, func() bool {
		return r.w.scratchLow.Load() && testutil.ToFloat64(r.w.Metrics.ScratchLow) == 1
	})
	j := r.admit("low1", nil)
	eventually(t, "the status to say low", 3*time.Second, func() bool {
		v, _ := r.admin.HGet(context.Background(), "chiton:w:pod-abc123", "scratch").Result()
		return v == "low"
	})
	time.Sleep(500 * time.Millisecond)
	if ran.Load() != 0 || r.done_(j) != "" {
		t.Fatalf("a scratch-low worker took a queue job (ran %d)", ran.Load())
	}
	if v := testutil.ToFloat64(r.w.Metrics.ScratchFree); v != 100<<20 {
		t.Errorf("scratch_free_bytes = %v", v)
	}

	vol.set(5 * gib)
	r.w.checkScratch(context.Background())
	eventually(t, "the job to run once the worker recovered", 5*time.Second, func() bool { return r.done_(j) == "clean" })
	if r.w.scratchLow.Load() || testutil.ToFloat64(r.w.Metrics.ScratchLow) != 0 {
		t.Fatal("still scratch-low with 5 GiB free")
	}
	eventually(t, "the status to say ok", 3*time.Second, func() bool {
		v, _ := r.admin.HGet(context.Background(), "chiton:w:pod-abc123", "scratch").Result()
		return v == "ok"
	})
	for _, f := range []string{"scratch_free", "scratch_reserved"} {
		if n, _ := r.admin.HExists(context.Background(), "chiton:w:pod-abc123", f).Result(); !n {
			t.Errorf("the status has no %s", f)
		}
	}
}

// A scratch-low worker answers a direct scan with 503, and so does one whose ledger cannot cover the body.
func TestAPIRefusedForScratch(t *testing.T) {
	a := newAPIRig(t, twoTokens(), func(c *config.Worker) { c.ScratchFloor = gib })
	if resp, _ := a.do("POST", "/v1/scan", tokenA, []byte("hello")); resp.StatusCode != 200 {
		t.Fatalf("with room: %d", resp.StatusCode)
	}
	a.w.scratchLow.Store(true)
	resp, b := a.do("POST", "/v1/scan", tokenA, []byte("hello"))
	if resp.StatusCode != 503 || resp.Header.Get("Retry-After") == "" || !strings.Contains(string(b), "busy") {
		t.Fatalf("scratch-low: %d %s", resp.StatusCode, b)
	}
	a.w.scratchLow.Store(false)
	if resp, _ := a.do("POST", "/v1/scan", tokenA, []byte("hello")); resp.StatusCode != 200 {
		t.Fatalf("recovered: %d", resp.StatusCode)
	}
	// The upload reserves in the ledger, and gives it back.
	if n := a.w.ledger.Reserved(); n != 0 {
		t.Fatalf("a finished direct scan left %d reserved", n)
	}
	other := a.w.ledger.NewReservation()
	if err := other.Set(a.w.ledger.Total() - 2); err != nil {
		t.Fatal(err)
	}
	if resp, _ := a.do("POST", "/v1/scan", tokenA, []byte("hello")); resp.StatusCode != 503 {
		t.Fatalf("a ledger that cannot cover the body: %d", resp.StatusCode)
	}
	other.Close()
}
