package config

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// Source reads the application configuration for one role. Implemented by db.
type Source interface {
	Load(ctx context.Context, role Role) (Raw, error)
}

// Notifier reports when the configuration may have changed. Implemented by db.
type Notifier interface {
	// Next returns when a chitond_config notification arrives, or when the listening
	// connection has just been (re)made, in which case notifications may have been missed.
	Next(ctx context.Context) error
}

// retryEvery is how long Start waits between attempts, and Run after Next fails.
const retryEvery = 5 * time.Second

// Status is the configuration's state, for /status.
type Status struct {
	LoadedAt   time.Time   `json:"loadedAt"`             // of the snapshot in use
	Error      string      `json:"error,omitempty"`      // last load's error, if it failed
	Violations []Violation `json:"violations,omitempty"` // last load's broken rules, if any
	Pending    []string    `json:"pending,omitempty"`    // restart settings not in use yet
}

// Reloader keeps the pod's application configuration: the first good snapshot at start, then a new one each time the
// Notifier reports a change, keeping the last good one when a reload fails or breaks a rule.
type Reloader struct {
	role Role
	dep  *Deployment
	src  Source
	n    Notifier
	log  *slog.Logger

	current  atomic.Pointer[Snapshot]
	started  *Snapshot // the first snapshot: its restart settings are the ones in use
	onChange []func(old, new *Snapshot)

	mu     sync.Mutex
	status Status
}

// NewReloader returns a Reloader for role.
func NewReloader(role Role, dep *Deployment, src Source, n Notifier, log *slog.Logger) *Reloader {
	return &Reloader{role: role, dep: dep, src: src, n: n, log: log}
}

// OnChange registers fn, called on the reload goroutine after each successful reload, in the order registered. It
// must not block for long. Register before Start.
func (r *Reloader) OnChange(fn func(old, new *Snapshot)) {
	r.onChange = append(r.onChange, fn)
}

// Start loads the first snapshot that builds and keeps every rule, retrying every 5 s. It returns only when it has
// one, or with ctx's error when ctx ends first. OnChange functions are not called for it.
func (r *Reloader) Start(ctx context.Context) error {
	for {
		s, err := r.load(ctx)
		if err == nil {
			r.started = s
			r.current.Store(s)
			r.setStatus(Status{LoadedAt: s.LoadedAt})
			return nil
		}
		r.log.Warn("the configuration cannot be used yet", "err", err)
		r.setStatus(failed(Status{}, err))
		select {
		case <-ctx.Done():
			return fmt.Errorf("config: no usable configuration: %w", ctx.Err())
		case <-time.After(retryEvery):
		}
	}
}

// Run reloads each time the Notifier reports, until ctx ends. Reports that arrive during a reload are merged into one
// more reload. Call it after Start has returned nil. It returns only once its call to Next has returned, so the caller
// may then close the Notifier.
func (r *Reloader) Run(ctx context.Context) {
	kick := make(chan struct{}, 1)
	var wg sync.WaitGroup
	defer wg.Wait()
	wg.Go(func() {
		for {
			if err := r.n.Next(ctx); err != nil {
				if ctx.Err() != nil {
					return
				}
				r.log.Warn("waiting for configuration changes", "err", err)
				select {
				case <-ctx.Done():
					return
				case <-time.After(retryEvery):
				}
			}
			select {
			case kick <- struct{}{}:
			default: // a reload is already due
			}
		}
	})
	for {
		select {
		case <-ctx.Done():
			return
		case <-kick:
			r.reload(ctx)
		}
	}
}

// Current returns the snapshot in use; never nil after Start.
func (r *Reloader) Current() *Snapshot { return r.current.Load() }

// Status returns the configuration's state.
func (r *Reloader) Status() Status {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.status
	s.Violations = slices.Clone(s.Violations)
	s.Pending = slices.Clone(s.Pending)
	return s
}

func (r *Reloader) reload(ctx context.Context) {
	next, err := r.load(ctx)
	old := r.current.Load()
	if err != nil {
		r.log.Warn("configuration reload failed; keeping the last good one", "err", err)
		r.setStatus(failed(Status{LoadedAt: old.LoadedAt, Pending: old.Pending}, err))
		return
	}
	pending, err := keepRestartSettings(next, r.started)
	if err != nil { // cannot happen: both sides are Settings
		r.log.Error("configuration reload failed; keeping the last good one", "err", err)
		r.setStatus(Status{LoadedAt: old.LoadedAt, Pending: old.Pending, Error: err.Error()})
		return
	}
	next.Pending = pending
	r.current.Store(next)
	r.setStatus(Status{LoadedAt: next.LoadedAt, Pending: pending})
	r.log.Info("configuration reloaded", "pending", pending)
	for _, fn := range r.onChange {
		fn(old, next)
	}
}

// rulesError carries the violations of a configuration that decoded but broke a rule.
type rulesError struct{ violations []Violation }

func (e *rulesError) Error() string {
	return fmt.Sprintf("config: %d rule(s) broken, first %s: %s", len(e.violations), e.violations[0].Rule, e.violations[0].Message)
}

// failed adds err to st: the violations of a broken rule, or the error.
func failed(st Status, err error) Status {
	var bad *rulesError
	if errors.As(err, &bad) {
		st.Violations = bad.violations
	} else {
		st.Error = err.Error()
	}
	return st
}

// load reads and builds a snapshot; a broken rule is a *rulesError.
func (r *Reloader) load(ctx context.Context) (*Snapshot, error) {
	raw, err := r.src.Load(ctx, r.role)
	if err != nil {
		return nil, fmt.Errorf("config: loading: %w", err)
	}
	s, v, err := Build(raw, r.dep, r.log)
	if err != nil {
		return nil, err
	}
	if len(v) > 0 {
		return nil, &rulesError{violations: v}
	}
	s.LoadedAt = time.Now()
	return s, nil
}

// keepRestartSettings sets next's restart settings to those of started, the ones in use, and returns the keys whose
// stored value differs.
func keepRestartSettings(next, started *Snapshot) ([]string, error) {
	stored, err := settingsByKey(next.Settings)
	if err != nil {
		return nil, err
	}
	inUse, err := settingsByKey(started.Settings)
	if err != nil {
		return nil, err
	}
	var pending []string
	keep := map[string]json.RawMessage{}
	for _, key := range RestartSettings {
		keep[key] = inUse[key]
		if !bytes.Equal(stored[key], inUse[key]) {
			pending = append(pending, key)
		}
	}
	b, err := json.Marshal(keep)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &next.Settings); err != nil {
		return nil, err
	}
	return pending, nil
}

func settingsByKey(s Settings) (map[string]json.RawMessage, error) {
	b, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	var m map[string]json.RawMessage
	return m, json.Unmarshal(b, &m)
}

func (r *Reloader) setStatus(s Status) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.status = s
}
