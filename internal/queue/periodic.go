package queue

import (
	"context"
	"log/slog"
	"slices"
	"time"

	"github.com/hibiken/asynq"
)

// retentionAt is when, each day, retention is queued: 03:17 UTC.
const retentionAt = 3*time.Hour + 17*time.Minute

// RunPeriodic queues the periodic tasks of the kinds given, the ones that have handlers, until ctx ends: at each whole
// minute lost:{minute} and storage:{minute}, and once a day at 03:17 UTC retention:{day}. Each is kept until its
// period ends, so a worker whose clock fires late cannot queue the same period again; however many workers run this,
// each period runs once. now is the clock, so tests can move it.
func RunPeriodic(ctx context.Context, c *Client, kinds []string, now func() time.Time, log *slog.Logger) {
	for {
		t := now().UTC()
		next := t.Truncate(time.Minute).Add(time.Minute)
		timer := time.NewTimer(next.Sub(t))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		c.queuePeriod(ctx, now().UTC(), kinds, log)
	}
}

// queuePeriod queues the tasks of the periods that contain t.
func (c *Client) queuePeriod(ctx context.Context, t time.Time, kinds []string, log *slog.Logger) {
	minute := t.Truncate(time.Minute)
	for _, kind := range []string{KindLost, KindStorage} {
		if !slices.Contains(kinds, kind) {
			continue
		}
		c.queueOnce(ctx, kind, minute.Format("2006-01-02T15:04Z"), minute.Add(time.Minute).Sub(t), log)
	}
	day := t.Truncate(24 * time.Hour)
	if minute.Equal(day.Add(retentionAt)) && slices.Contains(kinds, KindRetention) {
		c.queueOnce(ctx, KindRetention, day.Format("2006-01-02"), day.Add(24*time.Hour).Sub(t), log)
	}
}

func (c *Client) queueOnce(ctx context.Context, kind, period string, keepFor time.Duration, log *slog.Logger) {
	if err := c.enqueue(ctx, Task{Kind: kind, Period: period}, asynq.Retention(keepFor)); err != nil {
		log.Warn("periodic task not queued", "task", kind+":"+period, "error", err)
	}
}
