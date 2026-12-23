package identity

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/chitonscan/chitonscan/internal/audit"
)

// Failures of the admin actions, each a value the caller recognises with errors.Is. ErrForbidden is the actor's lack of
// authority.
var (
	ErrNotFound         = errors.New("identity: no such user, group, token or membership")
	ErrExists           = errors.New("identity: that name is already used")
	ErrBadName          = errors.New("identity: a name is 1 to 64 of A-Za-z0-9._:-")
	ErrBadLevel         = errors.New("identity: the permission is not one the creator may give")
	ErrLocalAccountsOff = errors.New("identity: local accounts are off")
	ErrNotLocal         = errors.New("identity: an OIDC user has no local password or second factor")
	ErrProviderOwned    = errors.New("identity: the provider gave this membership or flag")
	// ErrMapped is a group that the OIDC group map names. The error is a *MappedError, which has the claim values.
	ErrMapped = errors.New("identity: the group is in the OIDC group map")
)

// MappedError is ErrMapped with the mapping it names.
type MappedError struct{ Claims []string }

func (e *MappedError) Error() string {
	return fmt.Sprintf("%v (claim values: %s)", ErrMapped, strings.Join(e.Claims, ", "))
}

func (e *MappedError) Is(target error) bool { return target == ErrMapped }

// domainErrors are the refusals that pass through unchanged; any other failure is PostgreSQL's.
var domainErrors = []error{ErrForbidden, ErrNotFound, ErrExists, ErrBadName, ErrBadLevel, ErrLocalAccountsOff,
	ErrNotLocal, ErrProviderOwned, ErrMapped, ErrBadLabel, ErrBadExpiry, ErrGroupForbidden, ErrMFAEnforced, ErrUnavailable}

func classify(err error) error {
	if err == nil || slices.ContainsFunc(domainErrors, func(d error) bool { return errors.Is(err, d) }) {
		return err
	}
	return unavailable(err)
}

// Actor is who takes an admin action: the session principal, and the address the request came from.
type Actor struct {
	Principal Principal
	Source    netip.Addr
}

// What an action needs of its actor.
const (
	needSession      = iota // a user with a session, whatever their flags
	needAccountAdmin        // is_account_admin
)

// querier is a pool or a transaction.
type querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// who is the actor as the database knows them now.
type who struct {
	id, name                string
	isAdmin, isAccountAdmin bool
	by                      Actor
}

func (w who) entry(action, target string, detail any) audit.Entry {
	id := w.id
	return audit.Entry{ActorID: &id, ActorName: w.name, Action: action, Target: target, Detail: detail,
		SourceIP: w.by.Source}
}

// authorise checks the actor against the users table, not against the flags the session was read with, so that a flag
// removed a moment ago is not honoured. Only a session that is complete counts: not one that still owes a second factor
// or a password change, and not a token.
func (s *Service) authorise(ctx context.Context, q querier, by Actor, need int) (who, error) {
	p := by.Principal
	if p.Kind != KindSession || p.UserID == "" || p.MFAPending || p.PasswordChange {
		return who{}, ErrForbidden
	}
	w := who{id: p.UserID, by: by}
	var disabled bool
	err := q.QueryRow(ctx, `SELECT username, is_admin, is_account_admin, disabled_at IS NOT NULL FROM users WHERE id = $1`,
		p.UserID).Scan(&w.name, &w.isAdmin, &w.isAccountAdmin, &disabled)
	switch {
	case pgNoRows(err):
		return who{}, ErrForbidden
	case err != nil:
		return who{}, err
	case disabled, need == needAccountAdmin && !w.isAccountAdmin:
		return who{}, ErrForbidden
	}
	return w, nil
}

// do runs fn in a transaction, after authorising the actor in it.
func (s *Service) do(ctx context.Context, by Actor, need int, fn func(tx pgx.Tx, w who) error) error {
	return classify(pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		w, err := s.authorise(ctx, tx, by, need)
		if err != nil {
			return err
		}
		return fn(tx, w)
	}))
}

// validName is a group name or a local username: 1 to 64 of A-Za-z0-9._:-. It holds no @, so a local username is never
// an OIDC user's label.
func validName(n string) bool {
	if n == "" || len(n) > 64 {
		return false
	}
	for _, c := range n {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '_', c == ':', c == '-':
		default:
			return false
		}
	}
	return true
}

// uniqueViolation is PostgreSQL's refusal of a duplicate key.
func uniqueViolation(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "23505"
}

// rankByName is the rank of a permission level, 0 when there is no such level.
func rankByName(ctx context.Context, q querier, name string) (int, error) {
	var r int
	err := q.QueryRow(ctx, `SELECT rank FROM permission_levels WHERE name = $1`, name).Scan(&r)
	if pgNoRows(err) {
		return 0, nil
	}
	return r, err
}

// rankIn is the rank of the user's membership in the group, 0 for none.
func rankIn(ctx context.Context, q querier, userID, groupID string) (int, error) {
	var r int
	err := q.QueryRow(ctx, `SELECT l.rank FROM memberships m JOIN permission_levels l ON l.name = m.permission
		WHERE m.user_id = $1 AND m.group_id = $2`, userID, groupID).Scan(&r)
	if pgNoRows(err) {
		return 0, nil
	}
	return r, err
}

// revokeSessions ends the user's sessions and, when any ended, records it.
func (s *Service) revokeSessions(ctx context.Context, tx pgx.Tx, w who, userID string) error {
	tag, err := tx.Exec(ctx, `UPDATE sessions SET revoked_at = $2 WHERE user_id = $1 AND revoked_at IS NULL`,
		userID, s.now())
	if err != nil || tag.RowsAffected() == 0 {
		return err
	}
	return audit.Write(ctx, tx, w.entry(audit.SessionRevokeAll, "user:"+userID, nil))
}

// removeMemberships deletes memberships (all the user's, or all of a group's) with a row for each.
func (s *Service) removeMemberships(ctx context.Context, tx pgx.Tx, w who, column, id, reason string) error {
	rows, err := tx.Query(ctx, `DELETE FROM memberships WHERE `+column+` = $1 RETURNING user_id, group_id, permission`, id)
	if err != nil {
		return err
	}
	type gone struct{ UserID, GroupID, Permission string }
	removed, err := pgx.CollectRows(rows, pgx.RowToStructByPos[gone])
	if err != nil {
		return err
	}
	for _, m := range removed {
		if err := audit.Write(ctx, tx, w.entry(audit.MembershipRemove, "user:"+m.UserID,
			map[string]any{"group": m.GroupID, "permission": m.Permission, "reason": reason})); err != nil {
			return err
		}
	}
	return nil
}
