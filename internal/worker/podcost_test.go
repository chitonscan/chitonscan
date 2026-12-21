package worker

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/chitonscan/chitonscan/internal/obs"
)

// fakeSetter records what is written, and sends each value on sent. The tests that call step read values, all in the
// one goroutine; the test that runs Run in another reads sent.
type fakeSetter struct {
	values []string
	sent   chan string
	fail   error
}

func (f *fakeSetter) PatchAnnotation(_ context.Context, key, value string) error {
	if key != CostAnnotation {
		return errors.New("wrong annotation " + key)
	}
	if f.fail != nil {
		return f.fail
	}
	f.values = append(f.values, value)
	if f.sent != nil {
		f.sent <- value
	}
	return nil
}

func newCost(f *fakeSetter, clock *time.Time) *PodCost {
	return &PodCost{Setter: f, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Check: time.Second,
		Interval: 10 * time.Second, Now: func() time.Time { return *clock }}
}

func count(result string) float64 {
	return testutil.ToFloat64(obs.PodDeletionCostWrites.WithLabelValues(result))
}

func TestPodCostWritesAtStartAndOnlyOnChange(t *testing.T) {
	now := time.Unix(1000, 0)
	f := &fakeSetter{}
	c := newCost(f, &now)
	c.step(context.Background(), 0)
	now = now.Add(time.Minute)
	c.step(context.Background(), 0) // unchanged
	if len(f.values) != 1 || f.values[0] != "0" {
		t.Fatalf("written %v", f.values)
	}
	c.step(context.Background(), 4)
	if len(f.values) != 2 || f.values[1] != "4" {
		t.Fatalf("written %v", f.values)
	}
}

func TestPodCostWaitsForTheInterval(t *testing.T) {
	now := time.Unix(1000, 0)
	f := &fakeSetter{}
	c := newCost(f, &now)
	c.step(context.Background(), 1)
	for _, n := range []int{2, 3, 5} {
		now = now.Add(2 * time.Second)
		c.step(context.Background(), n)
	}
	if len(f.values) != 1 {
		t.Fatalf("inside the interval: %v", f.values)
	}
	now = now.Add(5 * time.Second) // 11 s after the write
	c.step(context.Background(), 5)
	if len(f.values) != 2 || f.values[1] != "5" {
		t.Fatalf("the last of the changes is the one written: %v", f.values)
	}
}

func TestPodCostRetriesAFailedWriteAtTheNextLook(t *testing.T) {
	now := time.Unix(1000, 0)
	f := &fakeSetter{fail: errors.New("refused")}
	c := newCost(f, &now)
	failed, ok := count("failed"), count("ok")
	c.step(context.Background(), 2)
	now = now.Add(time.Second) // not the interval: nothing was written, so nothing waits
	c.step(context.Background(), 2)
	if got := count("failed") - failed; got != 2 {
		t.Errorf("failures counted %v, want 2", got)
	}
	f.fail = nil
	now = now.Add(time.Second)
	c.step(context.Background(), 2)
	if len(f.values) != 1 || f.values[0] != "2" || count("ok")-ok != 1 {
		t.Errorf("after the failure: %v, ok %v", f.values, count("ok")-ok)
	}
}

func TestPodCostRunStopsWithItsContext(t *testing.T) {
	f := &fakeSetter{sent: make(chan string, 8)}
	now := time.Unix(1000, 0)
	c := newCost(f, &now)
	c.Check = time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx, func() int { return 3 }) }()
	if first := <-f.sent; first != "3" {
		t.Errorf("the first write was %q", first)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
