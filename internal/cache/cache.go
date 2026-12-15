// Package cache is the verdict cache: a clean, infected or PUA verdict for content with the SHA-256 it was found for,
// under the scan profile it was made with. It never blocks scanning: an error, a timeout or an open breaker is a miss.
// See docs/lld/cache.md in chitonscan-design.
package cache

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/sony/gobreaker/v2"

	"github.com/chitonscan/chitonscan/internal/obs"
)

// The system design's constants for the cache.
const (
	// memoryCeiling is the share, in per cent, of Valkey's maxmemory above which nothing is written.
	memoryCeiling = 60
	// callTimeout bounds each call.
	callTimeout = 200 * time.Millisecond
	// breakFor is how long three failures in a row bypass the cache.
	breakFor = 30 * time.Second
	// memoryEvery is how often Valkey's memory figures are read.
	memoryEvery = 10 * time.Second
)

// The outcomes that are cached.
const (
	OutcomeClean    = "clean"
	OutcomeInfected = "infected"
	OutcomePUA      = "pua"
)

// ErrNotCacheable is a verdict that is not clean, infected or PUA.
var ErrNotCacheable = errors.New("cache: only a clean, infected or PUA verdict is cached")

// Finding is what a scan found, and where, relative to the artefact.
type Finding struct {
	Signature string   `json:"signature"`
	Kind      string   `json:"kind"`
	Severity  string   `json:"severity"`
	Location  []string `json:"location,omitempty"`
}

// Verdict is the cached value, as JSON.
type Verdict struct {
	Outcome          string    `json:"outcome"`
	Findings         []Finding `json:"findings,omitempty"`
	Size             int64     `json:"size"`
	Mode             string    `json:"mode"`
	Coverage         string    `json:"coverage"`
	DetectedType     string    `json:"detectedType"`
	SignatureVersion string    `json:"signatureVersion"`
	CreatedAt        time.Time `json:"createdAt"`
}

// Settings are the application settings the cache follows: cache.enabled, cache.clean_ttl and cache.infected_ttl.
type Settings struct {
	Enabled               bool
	CleanTTL, InfectedTTL time.Duration
}

// Cache is the verdict cache in Valkey.
type Cache struct {
	rdb     *redis.Client
	current func() Settings
	breaker *gobreaker.CircuitBreaker[any]

	timeout time.Duration // callTimeout, which tests lower
	every   time.Duration // memoryEvery, likewise

	mu        sync.Mutex
	read      time.Time
	used, max int64
}

// New returns a cache over rdb, with the settings in force when each call is made.
func New(rdb *redis.Client, current func() Settings) *Cache {
	return &Cache{
		rdb: rdb, current: current, timeout: callTimeout, every: memoryEvery,
		breaker: gobreaker.NewCircuitBreaker[any](gobreaker.Settings{
			Name: "verdict cache", MaxRequests: 1, Timeout: breakFor,
			ReadyToTrip: func(c gobreaker.Counts) bool { return c.ConsecutiveFailures >= 3 },
		}),
	}
}

func key(sha256, profile string) string { return "chiton:cache:" + sha256 + ":" + profile }

// call runs f under the call's timeout, inside the breaker. bypassed is true when the breaker did not let it run.
func (c *Cache) call(ctx context.Context, f func(context.Context) error) (bypassed bool, err error) {
	_, err = c.breaker.Execute(func() (any, error) {
		ctx, cancel := context.WithTimeout(ctx, c.timeout)
		defer cancel()
		// The caller is let go at the timeout whatever the client does: it waits on a connection by its own read
		// timeout unless it was made to follow the context, and the call is then left to end on its own.
		done := make(chan error, 1)
		go func() { done <- f(ctx) }()
		select {
		case err := <-done:
			return nil, err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	if errors.Is(err, gobreaker.ErrOpenState) || errors.Is(err, gobreaker.ErrTooManyRequests) {
		return true, err
	}
	return false, err
}

// Get is the verdict cached for the content under the profile; nil, nil on a miss, which an error, a timeout and a
// breaker that is open are too. A clean hit has its lifetime extended; an infected or PUA one keeps its own.
func (c *Cache) Get(ctx context.Context, sha256, profile string) (*Verdict, error) {
	s := c.current()
	if !s.Enabled {
		return nil, nil
	}
	var v *Verdict
	bypassed, err := c.call(ctx, func(ctx context.Context) error {
		b, err := c.rdb.Get(ctx, key(sha256, profile)).Bytes()
		if errors.Is(err, redis.Nil) {
			return nil
		}
		if err != nil {
			return err
		}
		var got Verdict
		if err := json.Unmarshal(b, &got); err != nil {
			return nil // what is there is not a verdict: a miss, and the next put replaces it
		}
		v = &got
		if got.Outcome == OutcomeClean {
			return c.rdb.Expire(ctx, key(sha256, profile), s.CleanTTL).Err()
		}
		return nil
	})
	switch {
	case bypassed:
		obs.CacheRequests.WithLabelValues("bypassed").Inc()
		return nil, nil
	case err != nil:
		obs.CacheRequests.WithLabelValues("error").Inc()
		return nil, nil
	case v == nil:
		obs.CacheRequests.WithLabelValues("miss").Inc()
	default:
		obs.CacheRequests.WithLabelValues("hit").Inc()
	}
	return v, nil
}

// Put caches the verdict under the profile, for the outcome's lifetime. It writes nothing, and says nothing, when
// Valkey's memory is at the ceiling, or the cache is off or failing. Only a clean, infected or PUA verdict is put.
func (c *Cache) Put(ctx context.Context, sha256, profile string, v Verdict) error {
	var ttl time.Duration
	s := c.current()
	switch v.Outcome {
	case OutcomeClean:
		ttl = s.CleanTTL
	case OutcomeInfected, OutcomePUA:
		ttl = s.InfectedTTL
	default:
		return fmt.Errorf("%w: %q", ErrNotCacheable, v.Outcome)
	}
	if !s.Enabled {
		return nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("cache: %w", err)
	}
	bypassed, err := c.call(ctx, func(ctx context.Context) error {
		full, err := c.full(ctx)
		if err != nil || full {
			return err
		}
		return c.rdb.Set(ctx, key(sha256, profile), b, ttl).Err()
	})
	switch {
	case bypassed:
		obs.CacheRequests.WithLabelValues("bypassed").Inc()
	case err != nil:
		obs.CacheRequests.WithLabelValues("error").Inc()
	}
	return nil
}

// full reports Valkey's memory at or above the ceiling. The figures are read at most every ten seconds. A Valkey with
// no maxmemory has no ceiling.
func (c *Cache) full(ctx context.Context) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if time.Since(c.read) >= c.every {
		info, err := c.rdb.Info(ctx, "memory").Result()
		if err != nil {
			return false, err
		}
		c.used, c.max = memory(info)
		c.read = time.Now()
	}
	return c.max > 0 && c.used*100 >= c.max*memoryCeiling, nil
}

// memory reads used_memory and maxmemory from INFO's memory section.
func memory(info string) (used, max int64) {
	for _, line := range strings.Split(info, "\n") {
		name, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		switch name {
		case "used_memory":
			used, _ = strconv.ParseInt(value, 10, 64)
		case "maxmemory":
			max, _ = strconv.ParseInt(value, 10, 64)
		}
	}
	return used, max
}
