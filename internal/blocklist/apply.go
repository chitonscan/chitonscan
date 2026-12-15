package blocklist

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/chitonscan/chitonscan/internal/engine"
	"github.com/chitonscan/chitonscan/internal/obs"
)

// What the design fixes for applying a set.
const (
	// Window is the least time between two applications once clamd has one: each reload loads every signature.
	Window = 15 * time.Minute
	// confirmFor is how long a reload is waited for, and confirmEvery how often the marker is sent meanwhile.
	confirmFor   = 5 * time.Minute
	confirmEvery = 2 * time.Second
)

// Clamd is clamd as the Applier uses it.
type Clamd interface {
	Scan(ctx context.Context, r io.Reader) (engine.Reply, error)
	Reload(ctx context.Context) error
}

// Applier writes the newest set as clamd's hash database, reloads clamd and confirms which version it has.
type Applier struct {
	dir   string
	clamd Clamd
	log   *slog.Logger
	now   func() time.Time

	confirmFor, confirmEvery time.Duration

	mu       sync.Mutex
	set      *Set      // the newest set offered
	written  int64     // the version last written to the file, Unknown before any
	loaded   int64     // what clamd last answered, Unknown if nothing
	last     time.Time // when the last apply began
	lost     bool      // clamd did not name the version that was written
	failure  string    // the latest failed apply, for /status
	applying sync.Mutex
}

// NewApplier returns an Applier for the databases in dir. It has no set, and nothing is known of what clamd holds.
func NewApplier(dir string, clamd Clamd, log *slog.Logger) *Applier {
	return &Applier{dir: dir, clamd: clamd, log: log, now: time.Now, confirmFor: confirmFor, confirmEvery: confirmEvery,
		written: Unknown, loaded: Unknown}
}

// Offer makes s the set to apply, if it is newer than the one held. Nothing is written.
func (a *Applier) Offer(s *Set) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.set = s
	obs.BlocklistVersion.WithLabelValues("set").Set(float64(s.Version()))
}

// Lookup is the newest set's, whether or not clamd has it, so that whole artefacts are checked at once.
func (a *Applier) Lookup(size int64, sha256 string) (string, bool) {
	a.mu.Lock()
	s := a.set
	a.mu.Unlock()
	if s == nil {
		return "", false
	}
	return s.Lookup(size, sha256)
}

// Ready is false until a set has been offered.
func (a *Applier) Ready() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.set != nil
}

// Loaded is the version clamd last named, or Unknown.
func (a *Applier) Loaded() int64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.loaded
}

// Failure is the latest failed apply, or "" if the last one worked.
func (a *Applier) Failure() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.failure
}

// Due reports that the set should be applied now: at start, since nothing is known of what an earlier pod left;
// when clamd lost what was written; or when it has another version and the window has passed.
func (a *Applier) Due() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	switch {
	case a.set == nil:
		return false
	case a.last.IsZero(), a.lost:
		return true
	}
	return a.set.Version() != a.loaded && a.now().Sub(a.last) >= Window
}

// Apply writes the set, reloads clamd and waits for it to name the version. On failure the previous file is put
// back, clamd is told to reload again, and the error is returned and kept for Failure.
func (a *Applier) Apply(ctx context.Context) error {
	a.applying.Lock()
	defer a.applying.Unlock()
	a.mu.Lock()
	s := a.set
	a.last = a.now()
	a.mu.Unlock()
	if s == nil {
		return nil
	}
	err := a.apply(ctx, s)
	a.mu.Lock()
	defer a.mu.Unlock()
	if err != nil {
		if ctx.Err() == nil {
			obs.BlocklistApplyFails.Inc()
		}
		a.failure = err.Error()
		return err
	}
	a.failure, a.lost = "", false
	return nil
}

func (a *Applier) apply(ctx context.Context, s *Set) error {
	data, err := s.Bytes()
	if err != nil {
		return err
	}
	file, prev := filepath.Join(a.dir, File), filepath.Join(a.dir, Previous)
	a.mu.Lock()
	was := a.loaded // what clamd had before, which the previous file holds
	a.mu.Unlock()
	had := true
	if err := copyFile(file, prev); errors.Is(err, os.ErrNotExist) {
		had = false
		_ = os.Remove(prev)
	} else if err != nil {
		return fmt.Errorf("blocklist: keeping the previous file: %w", err)
	}
	if err := writeAtomically(a.dir, file, data); err != nil {
		return err
	}
	a.mu.Lock()
	a.written = s.Version()
	a.mu.Unlock()
	if err := a.clamd.Reload(ctx); err != nil {
		a.restore(ctx, file, prev, had, was)
		return fmt.Errorf("blocklist: reload: %w", err)
	}
	if a.wait(ctx, s.Version()) {
		return nil
	}
	err = fmt.Errorf("blocklist: clamd did not name version %d within %v", s.Version(), a.confirmFor)
	if ctx.Err() != nil {
		err = fmt.Errorf("blocklist: version %d not confirmed: %w", s.Version(), ctx.Err())
	}
	a.restore(ctx, file, prev, had, was)
	return err
}

// wait sends the marker until clamd names version, for up to confirmFor.
func (a *Applier) wait(ctx context.Context, version int64) bool {
	deadline := time.NewTimer(a.confirmFor)
	defer deadline.Stop()
	tick := time.NewTicker(a.confirmEvery)
	defer tick.Stop()
	for {
		if a.Confirm(ctx) == nil && a.Loaded() == version {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-deadline.C:
			return false
		case <-tick.C:
		}
	}
}

// restore puts the previous file back, or takes the file away if there was none, and reloads clamd, which is not
// waited for: the next Confirm says what it loaded.
func (a *Applier) restore(ctx context.Context, file, prev string, had bool, was int64) {
	var err error
	if had {
		err = os.Rename(prev, file)
	} else {
		err = os.Remove(file)
	}
	if err != nil {
		a.log.Error("blocklist: putting the previous file back", "err", err)
	}
	a.mu.Lock()
	a.written = Unknown
	if had {
		a.written = was // the next Confirm asks clamd for it
	}
	a.mu.Unlock()
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if err := a.clamd.Reload(rctx); err != nil {
		a.log.Error("blocklist: reloading after putting the file back", "err", err)
	}
}

// Every is how often Run confirms what clamd has, as the signature watch asks it for its version; Check is how often
// it looks for a set that is due, so that the first apply need not wait for a turn of the watch.
const (
	Every = 60 * time.Second
	Check = 5 * time.Second
)

// Run confirms what clamd has every Every, and applies the set when it is due, until ctx ends. An apply that fails is
// kept for Failure and tried again when it is next due.
func (a *Applier) Run(ctx context.Context) error {
	t := time.NewTicker(Check)
	defer t.Stop()
	var confirmed time.Time
	for {
		if a.now().Sub(confirmed) >= Every {
			confirmed = a.now()
			if err := a.Confirm(ctx); err != nil && ctx.Err() == nil {
				a.log.Warn("blocklist: asking clamd for the version", "err", err)
			}
		}
		if a.Due() {
			if err := a.Apply(ctx); err != nil && ctx.Err() == nil {
				a.log.Warn("blocklist: applying", "err", err)
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// Confirm sends the marker of the version last written, and records what clamd answers: that version, or Unknown. A
// clamd that is busy, reloading or unreachable leaves what was known as it was.
func (a *Applier) Confirm(ctx context.Context) error {
	a.mu.Lock()
	written := a.written
	a.mu.Unlock()
	if written == Unknown {
		a.mu.Lock()
		a.loaded = Unknown
		a.mu.Unlock()
		obs.BlocklistVersion.WithLabelValues("clamd").Set(float64(Unknown))
		return nil
	}
	text, name := Marker(written)
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	reply, err := a.clamd.Scan(cctx, strings.NewReader(text))
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	got := Unknown
	if strings.TrimSuffix(reply.Signature, ".UNOFFICIAL") == name {
		got = written
	}
	// clamd had the version, and no longer names it: the file was replaced or taken away.
	a.lost = got == Unknown && a.loaded == written
	a.loaded = got
	obs.BlocklistVersion.WithLabelValues("clamd").Set(float64(got))
	return nil
}

func copyFile(from, to string) error {
	data, err := os.ReadFile(from) //nolint:gosec // the database directory, which is not given by a caller of the service
	if err != nil {
		return err
	}
	return writeAtomically(filepath.Dir(to), to, data)
}

// writeAtomically makes a temporary file in dir, whose name clamd does not load, and renames it to name.
func writeAtomically(dir, name string, data []byte) error {
	f, err := os.CreateTemp(dir, "chitonscan-blocklist-*.tmp")
	if err != nil {
		return fmt.Errorf("blocklist: %w", err)
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("blocklist: %w", err)
	}
	if err := f.Chmod(0o644); err != nil { //nolint:gosec // clamd reads it, as it reads freshclam's databases
		_ = f.Close()
		return fmt.Errorf("blocklist: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("blocklist: %w", err)
	}
	if err := os.Rename(tmp, name); err != nil {
		return fmt.Errorf("blocklist: %w", err)
	}
	return nil
}
