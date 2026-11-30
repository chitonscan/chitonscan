package cache

import (
	"context"
	"errors"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/redis/go-redis/v9"
)

// The tests need a real Valkey (7.2 or later): set CHITOND_TEST_VALKEY to host:port.
// They use database 4 and empty it, so use an instance you do not mind emptying.

func adminClient(t *testing.T) *redis.Client {
	t.Helper()
	addr := os.Getenv("CHITOND_TEST_VALKEY")
	if addr == "" {
		t.Skip("CHITOND_TEST_VALKEY is not set")
	}
	a := redis.NewClient(&redis.Options{Addr: addr, DB: 4, Protocol: 2, DisableIdentity: true})
	t.Cleanup(func() { _ = a.Close() })
	if err := a.FlushDB(context.Background()).Err(); err != nil {
		t.Fatalf("cannot reach the test Valkey: %v", err)
	}
	return a
}

const sha = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"

// The cache's contract, in the queue's Valkey under chiton:cache:.
func TestContract(t *testing.T) {
	a := adminClient(t)
	ctx := context.Background()
	c := New(a, Options{Timeout: time.Second, MemoryCeiling: 0.6})
	e := Entry{Outcome: Infected, Sig: "Win.Test.Marker", SigVer: 28192, At: 1_700_000_000}

	if _, ok := c.Get(ctx, "alice", sha, ProfileOpen); ok {
		t.Fatal("an empty cache gave a hit")
	}
	c.Put(ctx, "alice", sha, ProfileOpen, e, 90*time.Minute)

	t.Run("round trip", func(t *testing.T) {
		got, ok := c.Get(ctx, "alice", sha, ProfileOpen)
		if !ok || got != e {
			t.Fatalf("got %+v, %v", got, ok)
		}
	})
	t.Run("one consumer never sees another's verdict", func(t *testing.T) {
		if _, ok := c.Get(ctx, "bob", sha, ProfileOpen); ok {
			t.Fatal("another consumer was served alice's verdict")
		}
	})
	t.Run("a verdict for one profile is not used for the other", func(t *testing.T) {
		if _, ok := c.Get(ctx, "alice", sha, ProfileSkip); ok {
			t.Fatal("the archives=skip profile was served an archives=open verdict")
		}
	})
	t.Run("the value and its lifetime are written together", func(t *testing.T) {
		ttl, err := a.TTL(ctx, Key("alice", sha, ProfileOpen)).Result()
		if err != nil || ttl < 89*time.Minute || ttl > 90*time.Minute {
			t.Fatalf("ttl = %v, %v", ttl, err)
		}
	})
	t.Run("a broken entry is a miss", func(t *testing.T) {
		for name, v := range map[string]string{"not json": "{{", "no outcome": `{"sig":"x"}`, "bad outcome": `{"outcome":"failed"}`, "infected without a signature": `{"outcome":"infected","sig":""}`} {
			if err := a.Set(ctx, Key("alice", "broken-"+name, ProfileOpen), v, time.Minute).Err(); err != nil {
				t.Fatal(err)
			}
			if _, ok := c.Get(ctx, "alice", "broken-"+name, ProfileOpen); ok {
				t.Errorf("%s: a broken entry was used", name)
			}
		}
		if !c.Up() {
			t.Error("a broken entry opened the breaker")
		}
	})
	t.Run("an entry too short-lived to represent is kept for a second at least", func(t *testing.T) {
		c.Put(ctx, "alice", "short", ProfileOpen, e, time.Millisecond)
		if ttl, _ := a.PTTL(ctx, Key("alice", "short", ProfileOpen)).Result(); ttl <= 0 {
			t.Fatalf("pttl = %v", ttl)
		}
	})
}

func TestKeyPrefix(t *testing.T) {
	if k := Key("alice", sha, ProfileOpen); k != "chiton:cache:alice:"+sha+":o" {
		t.Fatalf("key %q", k)
	}
}

// Above the memory ceiling no entry is written, and the memory in use is read at most every 15 seconds.
// A maxmemory of 0 is no ceiling.
func TestMemoryCeiling(t *testing.T) {
	a := adminClient(t)
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)
	used, maxmemory := int64(70), int64(100)
	var reads int
	c := New(a, Options{
		Timeout: time.Second, MemoryCeiling: 0.6, Now: func() time.Time { return now },
		MemoryUse: func(context.Context) (int64, int64, error) { reads++; return used, maxmemory, nil },
	})
	e := Entry{Outcome: Clean, SigVer: 1, At: 1_700_000_000}
	c.Put(ctx, "alice", sha, ProfileOpen, e, time.Hour)
	if n, _ := a.Exists(ctx, Key("alice", sha, ProfileOpen)).Result(); n != 0 || reads != 1 {
		t.Fatalf("written above the ceiling: exists %d, reads %d", n, reads)
	}
	if !c.Up() {
		t.Fatal("a skipped write opened the breaker")
	}
	used = 50 // below now, but the last reading stands for 15 seconds
	c.Put(ctx, "alice", sha, ProfileOpen, e, time.Hour)
	if n, _ := a.Exists(ctx, Key("alice", sha, ProfileOpen)).Result(); n != 0 || reads != 1 {
		t.Fatalf("read again within 15 seconds: exists %d, reads %d", n, reads)
	}
	now = now.Add(MemoryEvery)
	c.Put(ctx, "alice", sha, ProfileOpen, e, time.Hour)
	if n, _ := a.Exists(ctx, Key("alice", sha, ProfileOpen)).Result(); n != 1 || reads != 2 {
		t.Fatalf("not written below the ceiling: exists %d, reads %d", n, reads)
	}
	used, maxmemory = 1<<40, 0
	now = now.Add(MemoryEvery)
	c.Put(ctx, "bob", sha, ProfileOpen, e, time.Hour)
	if n, _ := a.Exists(ctx, Key("bob", sha, ProfileOpen)).Result(); n != 1 {
		t.Fatal("a maxmemory of 0 stopped writes")
	}
}

// The default reading uses INFO memory on the same connection.
func TestMemoryUseReadsInfo(t *testing.T) {
	a := adminClient(t)
	c := New(a, Options{Timeout: time.Second})
	used, _, err := c.memoryUse(context.Background())
	if err != nil || used <= 0 {
		t.Fatalf("used %d, %v", used, err)
	}
}

// blackHole accepts connections and never answers.
func blackHole(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
		}
	}()
	return ln.Addr().String()
}

// A cache that accepts connections and never answers delays a call by no more than the timeout,
// three failures in a row open the breaker, and it closes again after 30 seconds on a good call.
func TestBoundsAndBreaker(t *testing.T) {
	rdb, err := Dial(config.Valkey{Addr: blackHole(t), User: "default"}, 150*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rdb.Close() })
	now := time.Unix(1_700_000_000, 0)
	var errs atomic.Int32
	var states []bool
	c := New(rdb, Options{
		Timeout: 150 * time.Millisecond,
		Now:     func() time.Time { return now },
		Hooks: Hooks{
			Error: func(string, error) { errs.Add(1) },
			State: func(up bool, _ error) { states = append(states, up) },
		},
	})
	ctx := context.Background()
	for i := 1; i <= 3; i++ {
		start := time.Now()
		if _, ok := c.Get(ctx, "alice", sha, ProfileOpen); ok {
			t.Fatal("a hit from a cache that never answers")
		}
		if d := time.Since(start); d > time.Second {
			t.Fatalf("call %d took %v with a 150ms timeout", i, d)
		}
	}
	if errs.Load() != 3 || c.Up() || len(states) != 1 || states[0] {
		t.Fatalf("errors %d, up %v, states %v", errs.Load(), c.Up(), states)
	}
	// While the breaker is open the cache is not called at all.
	start := time.Now()
	c.Get(ctx, "alice", sha, ProfileOpen)
	c.Put(ctx, "alice", sha, ProfileOpen, Entry{Outcome: Clean}, time.Hour)
	if time.Since(start) > 50*time.Millisecond || errs.Load() != 3 {
		t.Fatalf("an open breaker still called the cache: %v, %d errors", time.Since(start), errs.Load())
	}
	// After 30 seconds one call is tried again; failing, it keeps the breaker open without a new event.
	now = now.Add(31 * time.Second)
	if !c.Up() {
		t.Fatal("the breaker did not allow a trial after 30 seconds")
	}
	c.Get(ctx, "alice", sha, ProfileOpen)
	if c.Up() || len(states) != 1 {
		t.Fatalf("after a failed trial: up %v, states %v", c.Up(), states)
	}
}

// The breaker closes when a call after the pause succeeds.
func TestBreakerCloses(t *testing.T) {
	a := adminClient(t)
	now := time.Unix(1_700_000_000, 0)
	var states []bool
	c := New(a, Options{Timeout: time.Second, Now: func() time.Time { return now }, Hooks: Hooks{State: func(up bool, _ error) { states = append(states, up) }}})
	c.fail, c.open, c.gen = breakAfter, now.Add(breakFor), 1 // as if three calls had just failed
	if c.Up() {
		t.Fatal("up while open")
	}
	now = now.Add(31 * time.Second)
	c.Get(context.Background(), "alice", sha, ProfileOpen) // a miss, but the cache answered
	if !c.Up() || len(states) != 1 || !states[0] {
		t.Fatalf("up %v, states %v", c.Up(), states)
	}
}

// A call that began before the breaker opened and then succeeds must not close it.
func TestLateSuccessDoesNotCloseTheBreaker(t *testing.T) {
	a := adminClient(t)
	now := time.Unix(1_700_000_000, 0)
	var states []bool
	c := New(a, Options{Timeout: time.Second, Now: func() time.Time { return now }, Hooks: Hooks{State: func(up bool, _ error) { states = append(states, up) }}})
	early := c.begin()                // a slow call starts
	for i := 0; i < breakAfter; i++ { // three others fail: the breaker opens
		c.note("get", errTest, c.begin())
	}
	if c.Up() || len(states) != 1 || states[0] {
		t.Fatalf("up %v, states %v", c.Up(), states)
	}
	c.note("get", nil, early) // the slow call succeeds late
	if c.Up() || len(states) != 1 {
		t.Fatalf("a late success closed the breaker: up %v, states %v", c.Up(), states)
	}
}

var errTest = errors.New("test")
