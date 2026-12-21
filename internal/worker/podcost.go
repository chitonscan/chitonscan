package worker

import (
	"context"
	"log/slog"
	"strconv"
	"time"

	"github.com/chitonscan/chitonscan/internal/obs"
)

// CostAnnotation is the annotation Kubernetes reads to choose which pod a scale-down removes first.
const CostAnnotation = "controller.kubernetes.io/pod-deletion-cost"

// CostSetter writes an annotation of the worker's own Pod (kube).
type CostSetter interface {
	PatchAnnotation(ctx context.Context, key, value string) error
}

// PodCost keeps the worker's pod-deletion cost at the number of tasks it is running, so that a scale-down removes the
// idle workers first.
type PodCost struct {
	Setter   CostSetter
	Log      *slog.Logger
	Check    time.Duration // how often to look at the count
	Interval time.Duration // the shortest time between two writes
	Now      func() time.Time

	written  int       // the last value that was written
	wrote    time.Time // when it was
	has      bool      // whether anything was written
	lastWarn time.Time
}

// Run writes the count at start, then looks at busy every Check and writes again when it differs from what was last
// written, never sooner than Interval after that write. A write that fails is counted and tried again at the next look.
// It stops with ctx, leaving the annotation as it is.
func (c *PodCost) Run(ctx context.Context, busy func() int) error {
	t := time.NewTicker(c.Check)
	defer t.Stop()
	for {
		c.step(ctx, busy())
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

func (c *PodCost) step(ctx context.Context, n int) {
	now := c.Now()
	if c.has && (n == c.written || now.Sub(c.wrote) < c.Interval) {
		return
	}
	if err := c.Setter.PatchAnnotation(ctx, CostAnnotation, strconv.Itoa(n)); err != nil {
		if ctx.Err() != nil {
			return
		}
		obs.PodDeletionCostWrites.WithLabelValues("failed").Inc()
		if c.lastWarn.IsZero() || now.Sub(c.lastWarn) >= time.Minute {
			c.lastWarn = now
			c.Log.Warn("worker: pod-deletion cost not written", "err", err)
		}
		return
	}
	obs.PodDeletionCostWrites.WithLabelValues("ok").Inc()
	c.written, c.wrote, c.has = n, now, true
}
