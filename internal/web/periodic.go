package web

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/chitonscan/chitonscan/internal/audit"
	"github.com/chitonscan/chitonscan/internal/db"
	"github.com/chitonscan/chitonscan/internal/identity"
)

// The advisory locks of web's periodic work, one for each task that must run in one pod at a time. The grant refresh
// needs none: it shares its work by SKIP LOCKED.
const (
	lockRecheck int64 = 0x636869746f6e0010
	lockPurge   int64 = 0x636869746f6e0011
)

// Start runs what a new web pod does once: the default administrator, and removing the provider's memberships that
// the group map no longer gives.
func (s *Server) Start(ctx context.Context, adminPasswordFile string) error {
	if err := s.Identity.Bootstrap(ctx, adminPasswordFile); err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		n, err := s.Identity.RemoveUnmapped(ctx, tx, identity.Actor{})
		if err == nil && n > 0 {
			s.Log.Info("web: memberships the group map no longer gives were removed", "count", n)
		}
		return err
	})
}

// Work is what a web pod does in the background: the start-up work, tried until it succeeds (the database may not be
// up yet), and then the periodic work, until ctx ends.
func (s *Server) Work(ctx context.Context, adminPasswordFile string, refresh time.Duration) error {
	for {
		err := s.Start(ctx, adminPasswordFile)
		if err == nil {
			break
		}
		if ctx.Err() != nil {
			return nil
		}
		s.Log.Warn("web: start-up work failed; trying again", "error", err)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(5 * time.Second):
		}
	}
	return s.Periodic(ctx, refresh)
}

// Periodic runs the web role's periodic work until ctx ends.
func (s *Server) Periodic(ctx context.Context, refresh time.Duration) error {
	every := func(d time.Duration, name string, locked int64, fn func(context.Context) error) {
		go func() {
			t := time.NewTicker(d)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					s.runLocked(ctx, name, locked, fn)
				}
			}
		}()
	}
	every(refresh, "oidc grant refresh", 0, s.Identity.RefreshGrants)
	every(refresh, "scan recheck", lockRecheck, s.Identity.RecheckScans)
	every(24*time.Hour, "audit purge", lockPurge, func(ctx context.Context) error { return audit.Purge(ctx, s.Pool) })
	<-ctx.Done()
	return nil
}

// runLocked runs fn under the advisory lock, if no other pod holds it; a lock of 0 means none is needed. A failure is
// logged and tried again at the next turn.
func (s *Server) runLocked(ctx context.Context, name string, lock int64, fn func(context.Context) error) {
	if lock != 0 {
		release, ok, err := db.TryLock(ctx, s.Pool, lock)
		if err != nil {
			s.Log.Warn("web: periodic work not started", "task", name, "error", err)
			return
		}
		if !ok {
			return
		}
		defer release()
	}
	if err := fn(ctx); err != nil && ctx.Err() == nil {
		s.Log.Warn("web: periodic work failed", "task", name, "error", err)
	}
}
