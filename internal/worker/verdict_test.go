package worker

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/cache"
	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/pipeline"
	"github.com/chitonscan/chitonscan/internal/queue"
)

// recorder is a verdict cache that remembers what it was given.
type recorder struct {
	mu   sync.Mutex
	puts []put
	down bool
}

type put struct {
	scope, sha, profile string
	e                   cache.Entry
	ttl                 time.Duration
}

func (c *recorder) Get(context.Context, string, string, string) (cache.Entry, bool) {
	return cache.Entry{}, false
}
func (c *recorder) Put(_ context.Context, scope, sha, profile string, e cache.Entry, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.puts = append(c.puts, put{scope, sha, profile, e, ttl})
}
func (c *recorder) Up() bool { return !c.down }
func (c *recorder) got() []put {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]put(nil), c.puts...)
}

func cached(r *rig) *recorder {
	c := &recorder{}
	r.w.Cache = c
	return c
}

func withTTLs(c *config.Worker) {
	c.Cache.CleanTTL, c.Cache.InfectedTTL = 24*time.Hour, 168*time.Hour
}

// FR-24: after the report, a clean verdict is stored for 24 hours and an infected one for 7 days,
// under the consumer's name.
func TestVerdictStoredAfterReport(t *testing.T) {
	r := newRig(t, withTTLs, func(_ context.Context, j pipeline.Job) (pipeline.Result, error) {
		res := clean("")
		res.Verdict = &pipeline.Verdict{SHA256: "aa", Outcome: pipeline.Clean, SigVersion: 7, At: time.Unix(1_700_000_000, 0), Scope: j.Scope, Profile: cache.ProfileOpen}
		if strings.HasSuffix(j.Key, "bad") || j.Name == "bad" {
			res.Outcome, res.Signature = pipeline.Infected, "Win.Test"
			res.Verdict.Outcome, res.Verdict.Signature = pipeline.Infected, "Win.Test"
		}
		return res, nil
	})
	c := cached(r)
	r.start()
	r.admit("good", nil)
	r.admit("bad", func(j *queue.NewJob) { j.Name = "bad" })
	eventually(t, "both stored", 10*time.Second, func() bool { return len(c.got()) == 2 })
	for _, p := range c.got() {
		switch p.e.Outcome {
		case cache.Clean:
			if p.ttl != 24*time.Hour || p.e.Sig != "" {
				t.Errorf("clean: %+v", p)
			}
		case cache.Infected:
			if p.ttl != 168*time.Hour || p.e.Sig != "Win.Test" {
				t.Errorf("infected: %+v", p)
			}
		default:
			t.Errorf("outcome %q", p.e.Outcome)
		}
		if p.scope != "c" || p.sha != "aa" || p.profile != cache.ProfileOpen || p.e.SigVer != 7 || p.e.At != 1_700_000_000 {
			t.Errorf("%+v", p)
		}
	}
}

// Nothing is stored for a result with no verdict: a failure, a limit hit, an unsupported
// artefact, or a hit that was itself served from the cache.
func TestNoVerdictNothingStored(t *testing.T) {
	r := newRig(t, withTTLs, func(_ context.Context, j pipeline.Job) (pipeline.Result, error) {
		switch j.Name {
		case "failed":
			return pipeline.Result{Outcome: pipeline.Failed, Body: pipeline.FailedBody("scan failed"), Stage: pipeline.StageScan}, nil
		case "unsupported":
			return pipeline.Result{Outcome: pipeline.Unsupported, Body: pipeline.UnsupportedBody()}, nil
		}
		res := clean("")
		res.CacheHit = true // a hit has no verdict of its own
		return res, nil
	})
	c := cached(r)
	r.start()
	for _, n := range []string{"failed", "unsupported", "hit"} {
		n := n
		r.admit(n, func(j *queue.NewJob) { j.Name = n })
	}
	eventually(t, "three callbacks", 10*time.Second, func() bool { return len(r.notif.calls()) == 3 })
	time.Sleep(200 * time.Millisecond)
	if got := c.got(); len(got) != 0 {
		t.Fatalf("stored %+v", got)
	}
	if !strings.Contains(r.logs.String(), `"cache":"hit"`) {
		t.Errorf("the job log does not say it was a cache hit:\n%s", r.logs.String())
	}
}

// A cache whose breaker is open shows in /status as down, and one that is not configured as off.
func TestStatusShowsTheCache(t *testing.T) {
	r := newRig(t, nil, nil)
	if got := r.w.cacheState(); got != "off" {
		t.Fatalf("no cache: %q", got)
	}
	c := cached(r)
	if got := r.w.cacheState(); got != "up" {
		t.Fatalf("cache: %q", got)
	}
	c.down = true
	if got := r.w.cacheState(); got != "down" {
		t.Fatalf("breaker open: %q", got)
	}
}
