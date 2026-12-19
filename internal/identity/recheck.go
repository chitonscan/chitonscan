package identity

import (
	"context"
	"errors"
	"fmt"
)

// ReasonPermissionRevoked is the reason a scan is cancelled with when its submitter may no longer run it. It is
// queue's reason of the same name; a test at the root holds the two together, since identity does not import queue.
const ReasonPermissionRevoked = "permission_revoked"

// RunningScan is what the recheck needs to know of a scan that is running: each id empty for none.
type RunningScan struct{ ID, UserID, GroupID string }

// Scans lists the running interactive scans. main builds it from records.
type Scans interface {
	RunningInteractive(ctx context.Context) ([]RunningScan, error) // via = ui, state received or running
}

// Canceller stops a scan. main builds it over the cancel path that frontdoor uses.
type Canceller interface {
	Cancel(ctx context.Context, scanID, reason string) error // decides the scan Failed and queues its finish
}

// RecheckScans checks the submitter of each running interactive scan (web, every oidc_refresh) and cancels the scans
// whose submitter may no longer run them: disabled, an OIDC user with no grant, or, for a scan with a group, a level
// there below submit. A submitter that no longer exists fails too, since it cannot be verified. A scan started with an
// API key was authorised when it started and is not listed.
func (s *Service) RecheckScans(ctx context.Context) error { return s.recheck(ctx, "") }

// recheckUser is RecheckScans for one user's scans: RefreshGrants runs it when a refresh has narrowed the user's
// access.
func (s *Service) recheckUser(ctx context.Context, userID string) error {
	return s.recheck(ctx, userID)
}

// recheck checks the running interactive scans, those of one user when userID is not empty.
func (s *Service) recheck(ctx context.Context, userID string) error {
	if s.scans == nil || s.cancel == nil {
		return errors.New("identity: RecheckScans has no Scans or Canceller")
	}
	list, err := s.scans.RunningInteractive(ctx)
	if err != nil {
		return fmt.Errorf("identity: listing running scans: %w", err)
	}
	submit, err := s.rankOf(ctx, "submit")
	if err != nil {
		return err
	}
	var errs []error
	for _, sc := range list {
		if userID != "" && sc.UserID != userID {
			continue
		}
		ok, err := s.mayRun(ctx, sc, submit)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if ok {
			continue
		}
		s.log.Info("scan cancelled: its submitter may no longer run it", "scan", sc.ID, "user", sc.UserID)
		if err := s.cancel.Cancel(ctx, sc.ID, ReasonPermissionRevoked); err != nil {
			errs = append(errs, fmt.Errorf("identity: cancelling scan %s: %w", sc.ID, err))
		}
	}
	return errors.Join(errs...)
}

func (s *Service) mayRun(ctx context.Context, sc RunningScan, submit int) (bool, error) {
	if sc.UserID == "" {
		return false, nil
	}
	var disabled, oidcUser, grant bool
	err := s.pool.QueryRow(ctx, `SELECT disabled_at IS NOT NULL, oidc_issuer IS NOT NULL,
		EXISTS (SELECT 1 FROM oidc_grants g WHERE g.user_id = u.id) FROM users u WHERE id = $1`, sc.UserID).
		Scan(&disabled, &oidcUser, &grant)
	switch {
	case pgNoRows(err):
		return false, nil
	case err != nil:
		return false, unavailable(err)
	}
	if disabled || (oidcUser && !grant) {
		return false, nil
	}
	if sc.GroupID == "" {
		return true, nil
	}
	rank, err := s.Level(ctx, Principal{Kind: KindSession, UserID: sc.UserID}, sc.GroupID)
	if err != nil {
		return false, err
	}
	return rank >= submit && rank > 0, nil
}
