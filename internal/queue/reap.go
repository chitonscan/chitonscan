package queue

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

// eligible reports whether this worker may reap. After an outage the leases
// may all have lapsed while their holders still run the jobs, so a reaper acts
// only when its own process has made no failed call to Valkey for the last
// lease length and has been running that long. The holders renew first.
func (q *Valkey) eligible() bool {
	now := q.opt.Clock()
	if now.Sub(q.started) < q.opt.Lease {
		return false
	}
	if last := q.lastFail.Load(); last != 0 && now.Sub(time.Unix(0, last)) < q.opt.Lease {
		return false
	}
	return true
}

// Reap implements Queue.
func (q *Valkey) Reap(ctx context.Context, worker string, bury func(Job) error) (ReapStats, error) {
	var st ReapStats
	if !q.eligible() {
		st.Skipped = true
		return st, nil
	}
	got, err := q.rdb.SetNX(ctx, "chiton:reaper", worker, q.opt.ReapInterval).Result()
	if err != nil {
		return st, q.note(err)
	}
	if !got {
		st.Skipped = true
		return st, nil
	}
	res, err := q.call(ctx, "release")
	if err != nil {
		return st, err
	}
	st.Released = int(asInt(res))

	var errs []error
	for _, lane := range q.opt.Lanes {
		for _, l := range []string{lane, BundleMark + lane, UnpackMark + lane} {
			if err := q.reapLane(ctx, l, bury, &st, &errs); err != nil {
				return st, errors.Join(append(errs, err)...)
			}
		}
	}
	// An archive that has waited 60 seconds in an unpack stream with no unpacker alive goes back to its lane, to be scanned inline.
	if res, err := q.call(ctx, "unpackback", ms(q.unpackWait())); err != nil {
		errs = append(errs, err)
	} else {
		st.Requeued += int(asInt(res))
	}
	// Trim the dead set of entries older than 7 days.
	t, err := q.rdb.Time(ctx).Result()
	if err != nil {
		return st, errors.Join(append(errs, q.note(err))...)
	}
	cutoff := fmt.Sprint(t.Add(-DeadTTL).UnixMilli())
	if err := q.rdb.ZRemRangeByScore(ctx, "chiton:dead", "-inf", cutoff).Err(); err != nil {
		return st, errors.Join(append(errs, q.note(err))...)
	}
	// Delete group members with no pending entries that have been idle for an hour.
	for _, lane := range q.opt.Lanes {
		for _, l := range []string{lane, BundleMark + lane, UnpackMark + lane} {
			cs, err := q.rdb.XInfoConsumers(ctx, stream(l), groupOf(l)).Result()
			if err != nil {
				return st, errors.Join(append(errs, q.note(err))...)
			}
			for _, c := range cs {
				if c.Pending == 0 && c.Idle >= time.Hour {
					if err := q.rdb.XGroupDelConsumer(ctx, stream(l), groupOf(l), c.Name).Err(); err != nil {
						return st, errors.Join(append(errs, q.note(err))...)
					}
				}
			}
		}
	}
	return st, errors.Join(errs...)
}

// reapLane lists pending entries idle for at least the lease, 100 at a time,
// oldest first, and requeues or buries each.
func (q *Valkey) reapLane(ctx context.Context, lane string, bury func(Job) error, st *ReapStats, errs *[]error) error {
	start := "-"
	for {
		ps, err := q.rdb.XPendingExt(ctx, &redis.XPendingExtArgs{
			Stream: stream(lane), Group: groupOf(lane), Idle: q.opt.Lease, Start: start, End: "+", Count: 100,
		}).Result()
		if err != nil {
			return q.note(err)
		}
		for _, p := range ps {
			start = "(" + p.ID
			msgs, err := q.rdb.XRangeN(ctx, stream(lane), p.ID, p.ID, 1).Result()
			if err != nil {
				return q.note(err)
			}
			if len(msgs) == 0 { // the entry was deleted behind the group's back
				if err := q.rdb.XAck(ctx, stream(lane), groupOf(lane), p.ID).Err(); err != nil {
					return q.note(err)
				}
				st.Gone++
				continue
			}
			jk, _ := msgs[0].Values["j"].(string)
			lost, err := q.holderLost(ctx, jk)
			if err != nil {
				return err
			}
			flag := 0
			if lost {
				flag = 1
			}
			res, err := q.call(ctx, "requeue", jk, lane, p.ID, q.opt.MaxAttempts, q.maxLost(), flag)
			if err != nil {
				return err
			}
			switch s, _ := res.(string); s {
			case "requeued":
				st.Requeued++
				if lost {
					st.Lost++
				}
			case "live":
				st.Live++
			case "gone":
				st.Gone++
			case "exhausted":
				text := fmt.Sprintf("gave up after %d attempts", q.opt.MaxAttempts)
				if lost {
					text = fmt.Sprintf("gave up after its worker was lost %d times", q.maxLost())
				}
				ok, err := q.Bury(ctx, nil, JobKey(jk), text)
				if err != nil {
					return err
				}
				if !ok {
					continue
				}
				st.Buried++
				if bury == nil || strings.HasPrefix(lane, BundleMark) {
					continue // a bundle has no callback
				}
				if j, found, err := q.Get(ctx, JobKey(jk)); err != nil {
					return err
				} else if found {
					if err := bury(j); err != nil {
						*errs = append(*errs, fmt.Errorf("job %s: %w", jk, err))
					}
				}
			default:
				return fmt.Errorf("requeue: unexpected reply %v", res)
			}
		}
		if len(ps) < 100 {
			return nil
		}
	}
}
