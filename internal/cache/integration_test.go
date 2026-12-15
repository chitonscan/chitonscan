//go:build integration

package cache

import (
	"context"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

// valkey is a client of CHITOND_TEST_VALKEY on database 14, which is its own (queue has 1 to 13, frontdoor 0, worker 15),
// emptied of its cache keys before and after.
func valkey(t *testing.T) *redis.Client {
	t.Helper()
	addr := os.Getenv("CHITOND_TEST_VALKEY")
	if addr == "" {
		t.Skip("CHITOND_TEST_VALKEY is not set")
	}
	c := redis.NewClient(&redis.Options{Addr: addr, Password: "valkey", DB: 14})
	clear := func() {
		keys, _ := c.Keys(context.Background(), "chiton:cache:*").Result()
		if len(keys) > 0 {
			c.Del(context.Background(), keys...)
		}
	}
	clear()
	t.Cleanup(func() { clear(); _ = c.Close() })
	return c
}

func TestRoundTrip(t *testing.T) {
	rdb := valkey(t)
	c := New(rdb, settings)
	findings := []Finding{{Signature: "Win.Test.EICAR", Kind: "malware", Severity: "high", Location: []string{"a", "b"}}}
	for outcome, ttl := range map[string]time.Duration{OutcomeClean: time.Hour, OutcomeInfected: 2 * time.Hour, OutcomePUA: 2 * time.Hour} {
		v := Verdict{Outcome: outcome, Findings: findings, Size: 68, Mode: "whole", Coverage: "full", DetectedType: "txt",
			SignatureVersion: "daily-1", CreatedAt: time.Now().UTC().Truncate(time.Second)}
		if err := c.Put(t.Context(), outcome, "p", v); err != nil {
			t.Fatal(err)
		}
		got, err := c.Get(t.Context(), outcome, "p")
		if err != nil || got == nil || got.Outcome != outcome || got.Size != 68 || len(got.Findings) != 1 ||
			got.Findings[0].Location[1] != "b" || !got.CreatedAt.Equal(v.CreatedAt) {
			t.Errorf("%s: %+v, %v", outcome, got, err)
		}
		if left := rdb.TTL(t.Context(), key(outcome, "p")).Val(); left <= 0 || left > ttl {
			t.Errorf("%s: expires in %v, want up to %v", outcome, left, ttl)
		}
	}
	// A clean hit has its lifetime extended; an infected one does not.
	rdb.Expire(t.Context(), key(OutcomeClean, "p"), 10*time.Second)
	rdb.Expire(t.Context(), key(OutcomeInfected, "p"), 10*time.Second)
	_, _ = c.Get(t.Context(), OutcomeClean, "p")
	_, _ = c.Get(t.Context(), OutcomeInfected, "p")
	if left := rdb.TTL(t.Context(), key(OutcomeClean, "p")).Val(); left < 30*time.Minute {
		t.Errorf("clean: %v", left)
	}
	if left := rdb.TTL(t.Context(), key(OutcomeInfected, "p")).Val(); left > 10*time.Second {
		t.Errorf("infected: %v", left)
	}
}

func TestProfiles(t *testing.T) {
	c := New(valkey(t), settings)
	if err := c.Put(t.Context(), "same", "one", Verdict{Outcome: OutcomeClean}); err != nil {
		t.Fatal(err)
	}
	if v, err := c.Get(t.Context(), "same", "two"); v != nil || err != nil {
		t.Errorf("another profile: %v, %v", v, err)
	}
	if v, _ := c.Get(t.Context(), "same", "one"); v == nil {
		t.Error("the same profile missed")
	}
	if v, _ := c.Get(t.Context(), "other", "one"); v != nil {
		t.Error("another hash hit")
	}
}

// Above the ceiling, a put writes nothing; with no maxmemory there is no ceiling.
func TestMemoryCeiling(t *testing.T) {
	rdb := valkey(t)
	c := New(rdb, settings)
	c.every = 0 // read the figures at each put
	if err := c.Put(t.Context(), "free", "p", Verdict{Outcome: OutcomeClean}); err != nil {
		t.Fatal(err)
	}
	if v, _ := c.Get(t.Context(), "free", "p"); v == nil {
		t.Fatal("a Valkey with no maxmemory refused a put")
	}
	used, _ := memory(rdb.Info(t.Context(), "memory").Val())
	was := rdb.ConfigGet(t.Context(), "maxmemory").Val()["maxmemory"]
	t.Cleanup(func() { rdb.ConfigSet(context.Background(), "maxmemory", was) })
	// A limit that the used memory is already above 60% of.
	if err := rdb.ConfigSet(t.Context(), "maxmemory", itoa(used+used/2)).Err(); err != nil {
		t.Skipf("maxmemory cannot be set here: %v", err)
	}
	if err := c.Put(t.Context(), "full", "p", Verdict{Outcome: OutcomeClean}); err != nil {
		t.Fatal(err)
	}
	if v, _ := c.Get(t.Context(), "full", "p"); v != nil {
		t.Error("a put was written above the ceiling")
	}
	// Room again.
	rdb.ConfigSet(t.Context(), "maxmemory", itoa(used*100))
	if err := c.Put(t.Context(), "room", "p", Verdict{Outcome: OutcomeClean}); err != nil {
		t.Fatal(err)
	}
	if v, _ := c.Get(t.Context(), "room", "p"); v == nil {
		t.Error("a put below the ceiling was not written")
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }
