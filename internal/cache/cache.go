// Package cache is the verdict cache: keys in the queue's Valkey, under chiton:cache:, that
// remember what a scan found, so identical content from the same consumer is not scanned twice.
//
// Nothing in it is needed to finish a job. A cache that is down, slow, full or
// holding a broken entry is a miss on a read and a skipped write, never a failure,
// and after three failures in a row the cache is left alone for 30 seconds.
//
// The instance runs with noeviction, so the cache can never crowd out the queue: every entry
// has a lifetime, and no entry is written while the memory in use is above the cache's
// ceiling, which is below the 80% at which ingress refuses jobs.
package cache

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/redis/go-redis/v9"
)

// Prefix is the start of every verdict key.
const Prefix = "chiton:cache:"

// Outcomes a cache keeps. Failures, limit hits and unsupported results are never stored.
const (
	Clean    = "clean"
	Infected = "infected"
)

// Profiles: the part of a job's options that changes what is looked for.
const (
	ProfileOpen = "o" // archives are opened
	ProfileSkip = "s" // archives are skipped
)

// Breaker settings.
const (
	breakAfter = 3
	breakFor   = 30 * time.Second
)

// MemoryEvery is how often a write reads the instance's memory in use, with INFO memory.
const MemoryEvery = 15 * time.Second

// Entry is one verdict.
type Entry struct {
	Outcome string `json:"outcome"`
	Sig     string `json:"sig"`
	SigVer  int64  `json:"sigver"`
	At      int64  `json:"at"` // Unix seconds
}

// Scanned is when the verdict was made.
func (e Entry) Scanned() time.Time { return time.Unix(e.At, 0) }

// Cache is the verdict cache. Every method treats a problem as a miss or a skipped write.
type Cache interface {
	// Get returns the entry for the key, if there is a usable one.
	Get(ctx context.Context, scope, sha256, profile string) (Entry, bool)
	// Put stores a verdict for ttl.
	Put(ctx context.Context, scope, sha256, profile string, e Entry, ttl time.Duration)
	// Up is false while the breaker is open.
	Up() bool
}

// Key is the key of a verdict. The scope is the consumer's name, so one consumer is
// only ever served verdicts for content that it sent itself.
func Key(scope, sha256, profile string) string {
	return Prefix + scope + ":" + sha256 + ":" + profile
}

// Hooks let the caller count and log what happens. Any may be nil.
type Hooks struct {
	// Error is called for every call that failed or timed out; op is "get" or "put".
	Error func(op string, err error)
	// State is called when the breaker opens (false) and closes (true).
	State func(up bool, err error)
}

// Options configure a Valkey cache.
type Options struct {
	Timeout time.Duration // CHITOND_CACHE_TIMEOUT: the most any call may take
	// MemoryCeiling is the share of maxmemory (CHITOND_CACHE_MEMORY_CEILING / 100) above which no
	// entry is written. 0 means no ceiling.
	MemoryCeiling float64
	// MemoryUse reads the instance's memory in use and its maxmemory. Nil means INFO memory.
	MemoryUse func(ctx context.Context) (used, maxmemory int64, err error)
	Hooks     Hooks
	// Now is the clock the breaker uses. Nil means time.Now.
	Now func() time.Time
}

// Valkey is the Cache stored in a Valkey instance.
type Valkey struct {
	rdb    *redis.Client
	opt    Options
	mu     sync.Mutex
	hookMu sync.Mutex // orders the events the hooks are told
	fail   int        // failures in a row
	open   time.Time  // the breaker is open until this time
	gen    int        // changes each time the breaker opens

	memAt   time.Time // when the memory in use was last read
	memOver bool      // whether it was above the ceiling then
}

// Dial connects to the queue's Valkey for the cache, with its own bounds. Every call is bounded by the timeout: the client is told
// to honour a context's deadline, which it does not by default, and its own dial and I/O limits
// are the same, so a cache that accepts a connection and never answers costs at most the timeout.
// With TLS the first call includes the handshake: set CHITOND_CACHE_TIMEOUT to allow for it.
func Dial(c config.Valkey, timeout time.Duration) (*redis.Client, error) {
	o, err := queue.ClientOptions(c)
	if err != nil {
		return nil, err
	}
	o.ContextTimeoutEnabled = true
	o.DialTimeout, o.ReadTimeout, o.WriteTimeout = timeout, timeout, timeout
	o.MaxRetries = -1 // a retry would double the bound
	return redis.NewClient(o), nil
}

// New returns a cache on a connection.
func New(rdb *redis.Client, opt Options) *Valkey {
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Timeout <= 0 {
		opt.Timeout = 200 * time.Millisecond
	}
	return &Valkey{rdb: rdb, opt: opt}
}

// allowed reports whether a call may be made now.
func (v *Valkey) allowed() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return !v.opt.Now().Before(v.open)
}

// Up implements Cache.
func (v *Valkey) Up() bool { return v.allowed() }

// begin is called as a call starts: it names the breaker's generation, which changes each time the
// breaker opens, so the answer of a call that began before it opened can be told from a later one.
func (v *Valkey) begin() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.gen
}

// note records the outcome of a call and reports a change of the breaker. A success from a call that
// began before the breaker opened says nothing about the cache now and is ignored. The events are
// delivered in the order the changes happened.
func (v *Valkey) note(op string, err error, started int) {
	v.mu.Lock()
	wasUp := !v.opt.Now().Before(v.open) && v.fail < breakAfter
	if err == nil {
		if started != v.gen {
			v.mu.Unlock()
			return
		}
		v.fail, v.open = 0, time.Time{}
		if wasUp || v.opt.Hooks.State == nil {
			v.mu.Unlock()
			return
		}
		v.hookMu.Lock()
		v.mu.Unlock()
		v.opt.Hooks.State(true, nil)
		v.hookMu.Unlock()
		return
	}
	v.fail++
	opened := false
	if v.fail >= breakAfter {
		opened = wasUp // a trial call that fails keeps it open without a new event
		v.open = v.opt.Now().Add(breakFor)
		if opened {
			v.gen++
		}
	}
	v.hookMu.Lock()
	v.mu.Unlock()
	if v.opt.Hooks.Error != nil {
		v.opt.Hooks.Error(op, err)
	}
	if opened && v.opt.Hooks.State != nil {
		v.opt.Hooks.State(false, err)
	}
	v.hookMu.Unlock()
}

// Get implements Cache.
func (v *Valkey) Get(ctx context.Context, scope, sha256, profile string) (Entry, bool) {
	if !v.allowed() {
		return Entry{}, false
	}
	g := v.begin()
	ctx, cancel := context.WithTimeout(ctx, v.opt.Timeout)
	defer cancel()
	s, err := v.rdb.Get(ctx, Key(scope, sha256, profile)).Result()
	if errors.Is(err, redis.Nil) {
		v.note("get", nil, g)
		return Entry{}, false
	}
	if err != nil {
		if ctx.Err() == nil || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			v.note("get", err, g)
		}
		return Entry{}, false
	}
	v.note("get", nil, g)
	var e Entry
	if json.Unmarshal([]byte(s), &e) != nil || (e.Outcome != Clean && e.Outcome != Infected) || (e.Outcome == Infected && e.Sig == "") {
		return Entry{}, false // a broken entry is a miss
	}
	return e, true
}

// Put implements Cache.
func (v *Valkey) Put(ctx context.Context, scope, sha256, profile string, e Entry, ttl time.Duration) {
	if !v.allowed() {
		return
	}
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	secs := max(1, int64(ttl/time.Second))
	g := v.begin()
	ctx, cancel := context.WithTimeout(ctx, v.opt.Timeout)
	defer cancel()
	over, err := v.full(ctx)
	if err != nil {
		if ctx.Err() == nil || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			v.note("put", err, g)
		}
		return
	}
	if over {
		return // above the ceiling: the room is the queue's
	}
	// One SET with EX: the value and its lifetime are written together or not at all.
	err = v.rdb.Set(ctx, Key(scope, sha256, profile), string(b), time.Duration(secs)*time.Second).Err()
	if err != nil && ctx.Err() != nil && !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return // the caller's own cancellation is not the cache's fault
	}
	v.note("put", err, g)
}

// full reports whether the instance's memory in use is above the ceiling. It reads INFO memory at
// most once every MemoryEvery and otherwise answers from the last reading. A maxmemory of 0 means
// there is no ceiling.
func (v *Valkey) full(ctx context.Context) (bool, error) {
	if v.opt.MemoryCeiling <= 0 {
		return false, nil
	}
	v.mu.Lock()
	if !v.memAt.IsZero() && v.opt.Now().Sub(v.memAt) < MemoryEvery {
		over := v.memOver
		v.mu.Unlock()
		return over, nil
	}
	v.mu.Unlock()
	read := v.opt.MemoryUse
	if read == nil {
		read = v.memoryUse
	}
	used, maxmemory, err := read(ctx)
	if err != nil {
		return false, err
	}
	over := maxmemory > 0 && float64(used) > v.opt.MemoryCeiling*float64(maxmemory)
	v.mu.Lock()
	v.memAt, v.memOver = v.opt.Now(), over
	v.mu.Unlock()
	return over, nil
}

// memoryUse reads used_memory and maxmemory with INFO memory.
func (v *Valkey) memoryUse(ctx context.Context) (used, maxmemory int64, err error) {
	info, err := v.rdb.Info(ctx, "memory").Result()
	if err != nil {
		return 0, 0, err
	}
	for _, line := range strings.Split(info, "\n") {
		k, val, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		switch k {
		case "used_memory":
			used, _ = strconv.ParseInt(val, 10, 64)
		case "maxmemory":
			maxmemory, _ = strconv.ParseInt(val, 10, 64)
		}
	}
	return used, maxmemory, nil
}
