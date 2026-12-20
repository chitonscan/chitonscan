package queue

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/hibiken/asynq"
	"github.com/redis/go-redis/v9"
)

// TaskQueued reports whether the task of that kind for the scan is still to run: pending, active, scheduled, retrying
// or aggregating. One completed or set aside is not, nor is one that is not there.
func (c *Client) TaskQueued(ctx context.Context, kind, scanID string) (bool, error) {
	t := Task{Kind: kind, ScanID: scanID}
	q, ok := queueOf[kind]
	if !ok {
		return false, fmt.Errorf("queue: unknown task kind %q", kind)
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	info, err := c.in.GetTaskInfo(q, t.id())
	switch {
	case errors.Is(err, asynq.ErrTaskNotFound), errors.Is(err, asynq.ErrQueueNotFound):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("queue: task %s: %w", t.id(), err)
	}
	return info.State != asynq.TaskStateArchived && info.State != asynq.TaskStateCompleted, nil
}

// Requeue queues t again under its fixed id: a task of that id that is completed or set aside is removed first, since
// the id would otherwise make queuing it do nothing. One still to run is left as it is, as with Enqueue.
func (c *Client) Requeue(ctx context.Context, t Task) error {
	q, ok := queueOf[t.Kind]
	if !ok {
		return fmt.Errorf("queue: unknown task kind %q", t.Kind)
	}
	info, err := c.in.GetTaskInfo(q, t.id())
	switch {
	case errors.Is(err, asynq.ErrTaskNotFound), errors.Is(err, asynq.ErrQueueNotFound):
	case err != nil:
		return fmt.Errorf("queue: task %s: %w", t.id(), err)
	case info.State == asynq.TaskStateArchived || info.State == asynq.TaskStateCompleted:
		if err := c.in.DeleteTask(q, t.id()); err != nil && !errors.Is(err, asynq.ErrTaskNotFound) {
			return fmt.Errorf("queue: removing task %s: %w", t.id(), err)
		}
	}
	return c.enqueue(ctx, t)
}

// Admission is one entry of adm:all: a scan, and when it was admitted.
type Admission struct {
	ScanID string
	At     time.Time
}

// Admitted is the entries of adm:all, oldest first, for the lost-scan check's last step.
func (c *Client) Admitted(ctx context.Context) ([]Admission, error) {
	zs, err := c.rdb.ZRangeWithScores(ctx, admAllKey, 0, -1).Result()
	if err != nil {
		return nil, fmt.Errorf("queue: admitted: %w", err)
	}
	out := make([]Admission, 0, len(zs))
	for _, z := range zs {
		id, _ := z.Member.(string)
		out = append(out, Admission{ScanID: id, At: time.Unix(int64(z.Score), 0).UTC()})
	}
	return out, nil
}

// AdmittedCount is how many scans adm:all holds.
func (c *Client) AdmittedCount(ctx context.Context) (int64, error) {
	n, err := c.rdb.ZCard(ctx, admAllKey).Result()
	if err != nil {
		return 0, fmt.Errorf("queue: admitted count: %w", err)
	}
	return n, nil
}

// Unadmit removes a scan that is gone or done from adm:all and, when owner is known, its owner's adm:owner:, so a crash
// never leaves an owner locked out. It is safe to repeat.
func (c *Client) Unadmit(ctx context.Context, scanID, owner string) error {
	_, err := c.rdb.TxPipelined(ctx, func(p redis.Pipeliner) error {
		p.ZRem(ctx, admAllKey, scanID)
		if owner != "" {
			p.ZRem(ctx, admOwnerKey(owner), scanID)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("queue: unadmit %s: %w", scanID, err)
	}
	return nil
}
