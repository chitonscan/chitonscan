package app

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/cache"
	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/redis/go-redis/v9"
)

// FR-24: the second job with the same content from the same consumer is served from the cache:
// no scan, a normal callback, the verdict under the consumer's name with its lifetime.
func TestVerdictCacheServesTheSecondJob(t *testing.T) {
	e := newEnv(t)
	ing := e.start("ingress", nil)
	wk := e.start("worker", e.cacheVars())
	eventually(t, "ready", 10*time.Second, func() bool { c, _ := wk.get("/readyz"); return c == 200 })

	send := func(id, path string, want int) {
		t.Helper()
		if resp, err := post(ing.addr, e.job(id, path)); err != nil || resp.StatusCode != 202 {
			t.Fatalf("post %s: %v %v", id, resp, err)
		}
		eventually(t, "callback of "+id, 15*time.Second, func() bool { return len(e.callbacks()) >= want })
	}
	send("c1", "/clean", 1)
	send("c2", "/clean", 2)
	send("b1", "/bad", 3)
	send("b2", "/bad", 4)

	by := map[string]string{}
	for _, c := range e.callbacks() {
		by[c.path] = c.body
	}
	if by["/cb/c1"] != by["/cb/c2"] || !strings.Contains(by["/cb/b1"], e.sig) || by["/cb/b1"] != by["/cb/b2"] {
		t.Fatalf("a served verdict differs from the scan:\n%v", by)
	}
	_, m := wk.get("/metrics")
	for _, want := range []string{
		`chitond_cache_lookups_total{result="hit"} 2`,
		`chitond_cache_lookups_total{result="miss"} 2`,
		`chitond_jobs_finished_total{format="npm",mode="cached",outcome="clean",repository="repo"} 1`,
		`chitond_jobs_finished_total{format="npm",mode="cached",outcome="infected",repository="repo"} 1`,
		`chitond_cache_up 1`,
	} {
		if !strings.Contains(m, want) {
			t.Errorf("metrics lack %q", want)
		}
	}
	ctx := context.Background()
	keys, err := e.admin.Keys(ctx, "chiton:cache:*").Result()
	if err != nil || len(keys) != 2 {
		t.Fatalf("keys %v, %v", keys, err)
	}
	for _, k := range keys {
		if !strings.HasPrefix(k, "chiton:cache:entrepot:") || !strings.HasSuffix(k, ":o") {
			t.Errorf("key %q", k)
		}
		ttl, _ := e.admin.TTL(ctx, k).Result()
		if ttl < 23*time.Hour && ttl < 160*time.Hour {
			t.Errorf("%s ttl %v", k, ttl)
		}
	}
	var st map[string]any
	_, body := wk.get("/status")
	if !strings.Contains(body, `"cache":{"state":"up"}`) {
		t.Errorf("status: %s %v", body, st)
	}
}

// A cache that is off is never called: every repeat is scanned.
func TestVerdictCacheOff(t *testing.T) {
	e := newEnv(t)
	ing := e.start("ingress", nil)
	wk := e.start("worker", nil)
	eventually(t, "ready", 10*time.Second, func() bool { c, _ := wk.get("/readyz"); return c == 200 })
	for i, id := range []string{"o1", "o2"} {
		if resp, err := post(ing.addr, e.job(id, "/clean")); err != nil || resp.StatusCode != 202 {
			t.Fatalf("post %s: %v %v", id, resp, err)
		}
		eventually(t, "callback of "+id, 15*time.Second, func() bool { return len(e.callbacks()) >= i+1 })
	}
	if keys, _ := e.admin.Keys(context.Background(), "chiton:cache:*").Result(); len(keys) != 0 {
		t.Errorf("a cache that is off was written: %v", keys)
	}
	if _, m := wk.get("/metrics"); strings.Contains(m, "chitond_cache_up") {
		t.Errorf("cache metrics with the cache off:\n%s", m)
	}
}

// A cache that cannot be reached is a miss and a skipped write, never a failed job; the
// breaker opens after three failures and shows in the metrics and in /status.
func TestVerdictCacheDownNeverFailsAJob(t *testing.T) {
	e := newEnv(t)
	ing := e.start("ingress", nil)
	e.cacheDial = func(c config.Valkey, timeout time.Duration) (*redis.Client, error) {
		c.Addr = "127.0.0.1:1" // nothing listens: the queue is reachable, the cache's connection is not
		return cache.Dial(c, timeout)
	}
	wk := e.start("worker", e.cacheVars())
	eventually(t, "ready", 10*time.Second, func() bool { c, _ := wk.get("/readyz"); return c == 200 })

	for i, id := range []string{"d1", "d2", "d3", "d4"} {
		if resp, err := post(ing.addr, e.job(id, "/clean")); err != nil || resp.StatusCode != 202 {
			t.Fatalf("post %s: %v %v", id, resp, err)
		}
		eventually(t, "callback of "+id, 15*time.Second, func() bool { return len(e.callbacks()) >= i+1 })
	}
	for _, c := range e.callbacks() {
		if strings.Contains(c.body, "error") {
			t.Fatalf("a job failed because of the cache: %+v", c)
		}
	}
	eventually(t, "the breaker to open", 5*time.Second, func() bool { _, m := wk.get("/metrics"); return strings.Contains(m, "chitond_cache_up 0") })
	_, m := wk.get("/metrics")
	// Failed reads and failed writes both count towards the three in a row.
	if !strings.Contains(m, `chitond_cache_errors_total{op="get"} 3`) && !strings.Contains(m, `chitond_cache_errors_total{op="get"} 2`) {
		t.Errorf("errors:\n%s", m)
	}
	if code, _ := wk.get("/readyz"); code != 200 {
		t.Errorf("a down cache made the worker not ready: %d", code)
	}
	if _, body := wk.get("/status"); !strings.Contains(body, `"cache":{"state":"down"}`) {
		t.Errorf("status: %s", body)
	}
	if !strings.Contains(wk.logs.String(), `"event":"cache.down"`) {
		t.Errorf("no cache.down event:\n%s", wk.logs)
	}
}
