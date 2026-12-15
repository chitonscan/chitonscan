package cache

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/redis/go-redis/v9"
	"github.com/sony/gobreaker/v2"

	"github.com/chitonscan/chitonscan/internal/obs"
)

func settings() Settings {
	return Settings{Enabled: true, CleanTTL: time.Hour, InfectedTTL: 2 * time.Hour}
}

// stalled is a Valkey that accepts connections and never answers, and how many it has been asked.
func stalled(t *testing.T) *redis.Client {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = conn.Close() })
		}
	}()
	rdb := redis.NewClient(&redis.Options{Addr: l.Addr().String(), Protocol: 2, DisableIdentity: true, MaxRetries: -1})
	t.Cleanup(func() { _ = rdb.Close() })
	return rdb
}

func count(result string) float64 {
	return testutil.ToFloat64(obs.CacheRequests.WithLabelValues(result))
}

// A stalled Valkey is a miss within the call's timeout; three failures in a row open the breaker, and after its
// timeout one call is tried.
func TestFailure(t *testing.T) {
	c := New(stalled(t), settings)
	c.timeout = 100 * time.Millisecond
	c.breaker = gobreaker.NewCircuitBreaker[any](gobreaker.Settings{Name: "test", MaxRequests: 1, Timeout: 300 * time.Millisecond,
		ReadyToTrip: func(c gobreaker.Counts) bool { return c.ConsecutiveFailures >= 3 }})

	errors0, bypassed0 := count("error"), count("bypassed")
	for range 3 {
		start := time.Now()
		if v, err := c.Get(t.Context(), "a", "p"); v != nil || err != nil || time.Since(start) > time.Second {
			t.Fatalf("%v, %v after %v", v, err, time.Since(start))
		}
	}
	if got := count("error") - errors0; got != 3 {
		t.Errorf("%v errors", got)
	}
	// Open: the next call does not wait at all.
	start := time.Now()
	if v, err := c.Get(t.Context(), "a", "p"); v != nil || err != nil || time.Since(start) > 50*time.Millisecond {
		t.Errorf("open: %v, %v after %v", v, err, time.Since(start))
	}
	if err := c.Put(t.Context(), "a", "p", Verdict{Outcome: OutcomeClean}); err != nil {
		t.Errorf("a put while open: %v", err)
	}
	if got := count("bypassed") - bypassed0; got != 2 {
		t.Errorf("%v bypassed", got)
	}
	// After its timeout, one call is tried: and fails, which opens it again.
	time.Sleep(400 * time.Millisecond)
	errors1 := count("error")
	_, _ = c.Get(t.Context(), "a", "p")
	if got := count("error") - errors1; got != 1 {
		t.Errorf("the trial call: %v errors", got)
	}
}

func TestNotCacheable(t *testing.T) {
	c := New(stalled(t), settings)
	for _, outcome := range []string{"rejected", "failed", ""} {
		if err := c.Put(t.Context(), "a", "p", Verdict{Outcome: outcome}); err == nil {
			t.Errorf("%q was put", outcome)
		}
	}
}

func TestDisabled(t *testing.T) {
	c := New(stalled(t), func() Settings { return Settings{CleanTTL: time.Hour, InfectedTTL: time.Hour} })
	before := count("error") + count("miss") + count("hit") + count("bypassed")
	if v, err := c.Get(context.Background(), "a", "p"); v != nil || err != nil {
		t.Errorf("%v, %v", v, err)
	}
	if err := c.Put(context.Background(), "a", "p", Verdict{Outcome: OutcomeClean}); err != nil {
		t.Error(err)
	}
	if after := count("error") + count("miss") + count("hit") + count("bypassed"); after != before {
		t.Error("a disabled cache counted a request")
	}
}

func TestMemoryFigures(t *testing.T) {
	used, max := memory("# Memory\r\nused_memory:1234\r\nused_memory_human:1.2K\r\nmaxmemory:5000\r\nmaxmemory_policy:noeviction\r\n")
	if used != 1234 || max != 5000 {
		t.Errorf("%d of %d", used, max)
	}
}
