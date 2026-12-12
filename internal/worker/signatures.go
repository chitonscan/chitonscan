package worker

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/chitonscan/chitonscan/internal/engine"
	"github.com/chitonscan/chitonscan/internal/obs"
)

// watchEvery is how often the signature watch asks clamd for its version (system design: Background tasks).
const watchEvery = 60 * time.Second

// Versioner is clamd's VERSION.
type Versioner interface {
	Version(ctx context.Context) (engine.Version, error)
}

// Signatures is the signature watch: the outcome of the latest VERSION, which the pod's readiness, the tasks that
// need clamd and what is recorded with a finding read, so that none of them calls clamd itself.
type Signatures struct {
	clamd Versioner
	every time.Duration
	now   func() time.Time

	mu      sync.Mutex
	version engine.Version
	err     error
}

// errNotChecked is the state before the first VERSION.
var errNotChecked = errors.New("clamd: not asked for its version yet")

// NewSignatures returns a watch that has not asked clamd yet, and so is not ready.
func NewSignatures(clamd Versioner) *Signatures {
	return &Signatures{clamd: clamd, every: watchEvery, now: time.Now, err: errNotChecked}
}

// Run asks clamd at once and then every 60 s, until ctx ends.
func (s *Signatures) Run(ctx context.Context) error {
	t := time.NewTicker(s.every)
	defer t.Stop()
	for {
		s.check(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// check asks clamd for its version. Signatures are loaded when clamd answers, since clamd does not start without a
// database; the version may be empty (the compose stack's test signatures). No free slot leaves the state as it was:
// a slot held by a long scan is not clamd being down.
func (s *Signatures) check(ctx context.Context) {
	cctx, cancel := context.WithTimeout(ctx, s.every)
	defer cancel()
	v, err := s.clamd.Version(cctx)
	if errors.Is(err, engine.ErrNoSlot) || ctx.Err() != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		s.err = fmt.Errorf("clamd: %w", err)
		return
	}
	s.version, s.err = v, nil
	if !v.BuiltAt.IsZero() {
		obs.SignatureAge.Set(s.now().Sub(v.BuiltAt).Seconds())
	}
}

// Ready is nil once clamd's latest VERSION was answered.
func (s *Signatures) Ready() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

// Version is the latest version clamd gave.
func (s *Signatures) Version() engine.Version {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.version
}
