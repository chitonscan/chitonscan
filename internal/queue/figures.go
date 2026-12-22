package queue

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
)

// Backlog is what the scanning queues hold: the figures ingress reports as `queue` in /status.
type Backlog struct {
	Waiting, Running int           // pending and active tasks; tasks waiting for a retry are in neither
	OldestWait       time.Duration // the age of the oldest pending task in any scanning queue
}

// Backlog sums the pending and the active tasks of the five scanning queues, and takes the largest age of a pending
// task among them.
func (c *Client) Backlog(ctx context.Context) (Backlog, error) {
	stats, err := c.Stats(ctx)
	if err != nil {
		return Backlog{}, err
	}
	var b Backlog
	for _, q := range stats {
		if _, ok := scanningQueues[q.Queue]; !ok {
			continue
		}
		b.Waiting += q.Pending
		b.Running += q.Active
		b.OldestWait = max(b.OldestWait, q.Latency)
	}
	return b, nil
}

// Demand is the number of workers that the backlog would keep fully busy: the tasks waiting and running divided by
// the slots of a worker, rounded up.
func (b Backlog) Demand(slots int) int {
	if slots < 1 {
		slots = 1
	}
	return (b.Waiting + b.Running + slots - 1) / slots
}

const (
	// rateWindow is how many complete seconds requestsPerSecond is the mean of.
	rateWindow = 10
	// rateKeep is how long a second's counter lives in Valkey.
	rateKeep = 30 * time.Second
	// rateEvery is how often a pod adds its count to Valkey.
	rateEvery = time.Second
)

// rateKey is the counter of the requests answered in one second (Unix time).
func rateKey(second int64) string { return "chiton:rps:" + strconv.FormatInt(second, 10) }

// rateStore is the counters in Valkey.
type rateStore interface {
	// add adds n to the counter of key and sets its lifetime.
	add(ctx context.Context, key string, n int64, keep time.Duration) error
	// sum returns the total of the counters of keys; a key with none counts as zero.
	sum(ctx context.Context, keys []string) (int64, error)
}

type valkeyRates struct{ rdb redis.UniversalClient }

func (v valkeyRates) add(ctx context.Context, key string, n int64, keep time.Duration) error {
	_, err := v.rdb.Pipelined(ctx, func(p redis.Pipeliner) error {
		p.IncrBy(ctx, key, n)
		p.Expire(ctx, key, keep)
		return nil
	})
	return err
}

func (v valkeyRates) sum(ctx context.Context, keys []string) (int64, error) {
	vals, err := v.rdb.MGet(ctx, keys...).Result()
	if err != nil {
		return 0, err
	}
	var total int64
	for _, val := range vals {
		s, ok := val.(string)
		if !ok {
			continue // no counter for that second
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("queue: requests per second: counter %q: %w", s, err)
		}
		total += n
	}
	return total, nil
}

// Rate counts the requests of an ingress pod's API listener and shares the count with the other pods through Valkey,
// so that every pod can say how many requests all of them answer each second.
type Rate struct {
	store rateStore
	log   *slog.Logger
	now   func() time.Time
	n     atomic.Int64 // requests since the last write
}

// NewRate returns a Rate that keeps its counters in Valkey.
func NewRate(rdb redis.UniversalClient, log *slog.Logger) *Rate {
	return newRate(valkeyRates{rdb}, log, time.Now)
}

func newRate(store rateStore, log *slog.Logger, now func() time.Time) *Rate {
	return &Rate{store: store, log: log, now: now}
}

// Count adds one request. It does nothing else, so it never delays or fails a request.
func (r *Rate) Count() { r.n.Add(1) }

// Middleware counts each request before the handler sees it, including the ones the handler refuses.
func (r *Rate) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.Count()
		next.ServeHTTP(w, req)
	})
}

// Run adds the count to the counter of the second that has just ended, every second, until ctx ends. A write that
// fails drops that second's count.
func (r *Rate) Run(ctx context.Context) error {
	tick := time.NewTicker(rateEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
			r.flush(ctx)
		}
	}
}

func (r *Rate) flush(ctx context.Context) {
	n := r.n.Swap(0)
	if err := r.store.add(ctx, rateKey(r.now().Unix()-1), n, rateKeep); err != nil && ctx.Err() == nil {
		r.log.Warn("queue: writing the request count", "dropped", n, "err", err)
	}
}

// PerSecond is the requests all ingress pods answered each second, the mean of the last ten complete seconds.
func (r *Rate) PerSecond(ctx context.Context) (float64, error) {
	last := r.now().Unix() - 1
	keys := make([]string, 0, rateWindow)
	for s := last - rateWindow + 1; s <= last; s++ {
		keys = append(keys, rateKey(s))
	}
	total, err := r.store.sum(ctx, keys)
	if err != nil {
		return 0, fmt.Errorf("queue: requests per second: %w", err)
	}
	return math.Round(float64(total)/rateWindow*10) / 10, nil
}
