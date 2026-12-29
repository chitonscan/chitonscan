package identity

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/chitonscan/chitonscan/internal/audit"
)

// ErrMFAEnforced is a second factor that may not be removed: sign-in policy (auth.require_mfa) requires one.
var ErrMFAEnforced = errors.New("identity: a second factor is required for this user")

// UserRow is a user as the admin console lists them.
type UserRow struct {
	ID, Username, DisplayName string
	Email, Issuer             *string
	IsAdmin, IsAccountAdmin   bool
	// Whether the provider gave the flag; then it cannot be changed by hand.
	AdminOIDC, AccountAdminOIDC bool
	Disabled                    bool
	DefaultGroupID              *string
	MFAEnrolled                 bool
	CreatedAt                   time.Time
}

// GroupRow is a live group with its member count.
type GroupRow struct {
	ID, Name          string
	MembersMustAssign bool
	Members           int
}

// MemberRow is one membership of a group.
type MemberRow struct{ UserID, Username, Permission, Source string }

// TokenRow is a token as a list shows it: never its secret or its hash.
type TokenRow struct {
	ID, Kind, Ident, Label       string
	OwnerID, GroupID, Permission *string
	GroupName, OwnerName         *string
	ExpiresAt                    time.Time
	RevokedAt, LastUsedAt        *time.Time
	CreatedAt                    time.Time
}

// SessionRow is a session of the user. ID names it without the value that authenticates it: the first 16 bytes of the
// stored hash, in hex.
type SessionRow struct {
	ID                  string
	CreatedAt, LastSeen time.Time
	Current             bool
}

// Membership is a user's level in a group.
type Membership struct {
	GroupID, Group, Permission string
	MembersMustAssign          bool
}

// Me is the signed-in user as the account page and the dashboard need them.
type Me struct {
	ID, Username, DisplayName string
	Email                     *string
	IsAdmin, IsAccountAdmin   bool
	DefaultGroupID            *string
	Groups                    []Membership
	MFAEnrolled, MFARequired  bool
	PasswordChange            bool
	Local                     bool // a local account: it has a password
}

const (
	defaultPage = 50
	maxPage     = 200
)

func page(limit int) int {
	if limit < 1 {
		return defaultPage
	}
	return min(limit, maxPage)
}

// listActor is a read by an account administrator.
func (s *Service) listActor(ctx context.Context, p Principal) error {
	_, err := s.authorise(ctx, s.pool, Actor{Principal: p}, needAccountAdmin)
	return classify(err)
}

// likePrefix escapes the characters LIKE treats specially, and adds the wildcard.
func likePrefix(p string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(p) + "%"
}

// ListUsers pages the users by username: those that start with prefix, after the username after.
func (s *Service) ListUsers(ctx context.Context, p Principal, prefix, after string, limit int) ([]UserRow, error) {
	if err := s.listActor(ctx, p); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT id, username, display_name, email, oidc_issuer, is_admin, is_account_admin,
			is_admin_oidc, is_account_admin_oidc, disabled_at IS NOT NULL, default_group_id, totp_secret IS NOT NULL,
			created_at
		FROM users WHERE username LIKE $1 AND username > $2 ORDER BY username LIMIT $3`,
		likePrefix(prefix), after, page(limit))
	if err != nil {
		return nil, unavailable(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByPos[UserRow])
	if err != nil {
		return nil, unavailable(err)
	}
	return out, nil
}

// GetUser is one user; ErrNotFound for none.
func (s *Service) GetUser(ctx context.Context, p Principal, id string) (UserRow, error) {
	if err := s.listActor(ctx, p); err != nil {
		return UserRow{}, err
	}
	rows, err := s.pool.Query(ctx, `SELECT id, username, display_name, email, oidc_issuer, is_admin, is_account_admin,
			is_admin_oidc, is_account_admin_oidc, disabled_at IS NOT NULL, default_group_id, totp_secret IS NOT NULL,
			created_at
		FROM users WHERE id::text = $1`, id)
	if err != nil {
		return UserRow{}, unavailable(err)
	}
	u, err := pgx.CollectOneRow(rows, pgx.RowToStructByPos[UserRow])
	switch {
	case pgNoRows(err):
		return UserRow{}, ErrNotFound
	case err != nil:
		return UserRow{}, unavailable(err)
	}
	return u, nil
}

// ListGroups lists the live groups by name.
func (s *Service) ListGroups(ctx context.Context, p Principal) ([]GroupRow, error) {
	if err := s.listActor(ctx, p); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT g.id, g.name, g.members_must_assign,
			(SELECT count(*) FROM memberships m WHERE m.group_id = g.id)
		FROM groups g WHERE g.deleted_at IS NULL ORDER BY g.name`)
	if err != nil {
		return nil, unavailable(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByPos[GroupRow])
	if err != nil {
		return nil, unavailable(err)
	}
	return out, nil
}

// ListMembers lists a live group's members by username; ErrNotFound for a group that is retired or unknown.
func (s *Service) ListMembers(ctx context.Context, p Principal, groupID string) ([]MemberRow, error) {
	if err := s.listActor(ctx, p); err != nil {
		return nil, err
	}
	var one int
	err := s.pool.QueryRow(ctx, `SELECT 1 FROM groups WHERE id::text = $1 AND deleted_at IS NULL`, groupID).Scan(&one)
	if err != nil {
		if pgNoRows(err) {
			return nil, ErrNotFound
		}
		return nil, unavailable(err)
	}
	rows, err := s.pool.Query(ctx, `SELECT m.user_id, u.username, m.permission, m.source
		FROM memberships m JOIN users u ON u.id = m.user_id WHERE m.group_id = $1 ORDER BY u.username`, groupID)
	if err != nil {
		return nil, unavailable(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByPos[MemberRow])
	if err != nil {
		return nil, unavailable(err)
	}
	return out, nil
}

//nolint:gosec // column names, not credentials
const tokenColumns = `t.id, t.kind, t.ident, t.label, t.owner_id, t.group_id, t.permission, g.name, o.username,
	t.expires_at, t.revoked_at, t.last_used_at, t.created_at`

//nolint:gosec // table names, not credentials
const tokenJoins = ` FROM api_tokens t LEFT JOIN groups g ON g.id = t.group_id LEFT JOIN users o ON o.id = t.owner_id`

// ListAllTokens pages every token, newest first, by creation time and id: those of the group or the user, when given.
// after is the id of the last token of the previous page.
func (s *Service) ListAllTokens(ctx context.Context, p Principal, groupID, userID, after string,
	limit int) ([]TokenRow, error) {
	if err := s.listActor(ctx, p); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT `+tokenColumns+tokenJoins+`
		WHERE ($1 = '' OR t.group_id::text = $1) AND ($2 = '' OR t.owner_id::text = $2)
		  AND ($3 = '' OR (t.created_at, t.id) < (SELECT created_at, id FROM api_tokens WHERE id::text = $3))
		ORDER BY t.created_at DESC, t.id DESC LIMIT $4`, groupID, userID, after, page(limit))
	if err != nil {
		return nil, unavailable(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByPos[TokenRow])
	if err != nil {
		return nil, unavailable(err)
	}
	return out, nil
}

// ListTokens is the user's own tokens that are not revoked, and those of the live groups they belong to.
func (s *Service) ListTokens(ctx context.Context, p Principal) ([]TokenRow, error) {
	if p.Kind != KindSession || p.UserID == "" {
		return nil, ErrForbidden
	}
	rows, err := s.pool.Query(ctx, `SELECT `+tokenColumns+tokenJoins+`
		WHERE t.revoked_at IS NULL AND (t.owner_id = $1 OR
			(g.deleted_at IS NULL AND t.group_id IN (SELECT group_id FROM memberships WHERE user_id = $1)))
		ORDER BY t.created_at DESC, t.id DESC`, p.UserID)
	if err != nil {
		return nil, unavailable(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByPos[TokenRow])
	if err != nil {
		return nil, unavailable(err)
	}
	return out, nil
}

// ViewableGroups is the ids of the live groups where the principal may view: the scan list's filter, and the groups
// whose events a page receives. It is read when asked, so a removed membership is gone from the next call.
func (s *Service) ViewableGroups(ctx context.Context, p Principal) ([]string, error) {
	switch p.Kind {
	case KindGroup:
		return []string{p.GroupID}, nil
	case KindSession, KindPersonal:
	default:
		return nil, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT m.group_id FROM memberships m
		JOIN permission_levels l ON l.name = m.permission JOIN groups g ON g.id = m.group_id
		WHERE m.user_id = $1 AND g.deleted_at IS NULL AND l.rank >= (SELECT rank FROM permission_levels WHERE name = 'view')
		ORDER BY m.group_id`, p.UserID)
	if err != nil {
		return nil, unavailable(err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, unavailable(err)
	}
	return ids, nil
}

// Offering is who a storage location is offered to, for the principal: a user's username and the ids of the live
// groups in which they can submit; a group token's group. A token of a user is offered what the user is.
// It is read when asked, so a removed membership is gone from the next call.
func (s *Service) Offering(ctx context.Context, p Principal) (username string, groupIDs []string, err error) {
	switch p.Kind {
	case KindGroup:
		return "", []string{p.GroupID}, nil
	case KindSession, KindPersonal:
	default:
		return "", nil, nil
	}
	if err := s.pool.QueryRow(ctx, `SELECT username FROM users WHERE id = $1 AND disabled_at IS NULL`, p.UserID).
		Scan(&username); err != nil {
		if pgNoRows(err) {
			return "", nil, ErrInvalidCredentials
		}
		return "", nil, unavailable(err)
	}
	if groupIDs, err = s.submitsIn(ctx, p.UserID); err != nil {
		return "", nil, err
	}
	return username, groupIDs, nil
}

// OfferingOf is what the user is offered, whether or not the account is disabled: who an administrator moving their
// held upload chooses a location for. It is nothing for "" or for a user who no longer exists.
func (s *Service) OfferingOf(ctx context.Context, userID string) (username string, groupIDs []string, err error) {
	if userID == "" {
		return "", nil, nil
	}
	if err := s.pool.QueryRow(ctx, `SELECT username FROM users WHERE id = $1`, userID).Scan(&username); err != nil {
		if pgNoRows(err) {
			return "", nil, nil
		}
		return "", nil, unavailable(err)
	}
	if groupIDs, err = s.submitsIn(ctx, userID); err != nil {
		return "", nil, err
	}
	return username, groupIDs, nil
}

// submitsIn is the ids of the live groups in which the user can submit.
func (s *Service) submitsIn(ctx context.Context, userID string) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT m.group_id FROM memberships m
		JOIN permission_levels l ON l.name = m.permission JOIN groups g ON g.id = m.group_id
		WHERE m.user_id = $1 AND g.deleted_at IS NULL
		  AND l.rank >= (SELECT rank FROM permission_levels WHERE name = 'submit')
		ORDER BY m.group_id`, userID)
	if err != nil {
		return nil, unavailable(err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, unavailable(err)
	}
	return ids, nil
}

// ScanGroup is a group as an administrator's scan list names it.
type ScanGroup struct {
	ID, Name string
	Retired  bool
}

// ScanGroups is every group that has a row, retired ones included, since their scans are still listed. It is for an
// administrator.
func (s *Service) ScanGroups(ctx context.Context, p Principal) ([]ScanGroup, error) {
	if !p.IsAdmin {
		return nil, ErrForbidden
	}
	rows, err := s.pool.Query(ctx, `SELECT id, name, deleted_at IS NOT NULL FROM groups ORDER BY name`)
	if err != nil {
		return nil, unavailable(err)
	}
	groups, err := pgx.CollectRows(rows, pgx.RowToStructByPos[ScanGroup])
	if err != nil {
		return nil, unavailable(err)
	}
	return groups, nil
}

// Me reads the session's user.
func (s *Service) Me(ctx context.Context, p Principal) (Me, error) {
	if p.Kind != KindSession || p.UserID == "" {
		return Me{}, ErrForbidden
	}
	m := Me{PasswordChange: p.PasswordChange, MFARequired: s.settings().AuthRequireMFA}
	var issuer *string
	err := s.pool.QueryRow(ctx, `SELECT id, username, display_name, email, is_admin, is_account_admin, default_group_id,
			totp_secret IS NOT NULL, oidc_issuer, password_hash IS NOT NULL
		FROM users WHERE id = $1 AND disabled_at IS NULL`, p.UserID).
		Scan(&m.ID, &m.Username, &m.DisplayName, &m.Email, &m.IsAdmin, &m.IsAccountAdmin, &m.DefaultGroupID,
			&m.MFAEnrolled, &issuer, &m.Local)
	switch {
	case pgNoRows(err):
		return Me{}, ErrInvalidCredentials
	case err != nil:
		return Me{}, unavailable(err)
	}
	rows, err := s.pool.Query(ctx, `SELECT g.id, g.name, m.permission, g.members_must_assign
		FROM memberships m JOIN groups g ON g.id = m.group_id
		WHERE m.user_id = $1 AND g.deleted_at IS NULL ORDER BY g.name`, p.UserID)
	if err != nil {
		return Me{}, unavailable(err)
	}
	if m.Groups, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Membership]); err != nil {
		return Me{}, unavailable(err)
	}
	return m, nil
}

// ListSessions is the user's sessions that are live, newest first; cookie is the caller's own.
func (s *Service) ListSessions(ctx context.Context, p Principal, cookie string) ([]SessionRow, error) {
	if p.Kind != KindSession || p.UserID == "" {
		return nil, ErrForbidden
	}
	cur := sessionHandle(hashOf([]byte(cookie)))
	rows, err := s.pool.Query(ctx, `SELECT encode(substring(id_hash from 1 for 16), 'hex'), created_at, last_seen
		FROM sessions WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > $2 ORDER BY created_at DESC`,
		p.UserID, s.now())
	if err != nil {
		return nil, unavailable(err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (SessionRow, error) {
		var x SessionRow
		err := r.Scan(&x.ID, &x.CreatedAt, &x.LastSeen)
		x.Current = x.ID == cur
		return x, err
	})
	if err != nil {
		return nil, unavailable(err)
	}
	return out, nil
}

// sessionHandle is what names a session in a list: the first 16 bytes of its stored hash, in hex. The hash cannot
// give the cookie back, so the handle cannot be used to sign in.
func sessionHandle(idHash []byte) string {
	const hex = "0123456789abcdef"
	out := make([]byte, 0, 32)
	for _, b := range idHash[:16] {
		out = append(out, hex[b>>4], hex[b&15])
	}
	return string(out)
}

// RevokeSession ends one of the user's own sessions: ErrNotFound for any other.
func (s *Service) RevokeSession(ctx context.Context, p Principal, id string) error {
	if p.Kind != KindSession || p.UserID == "" {
		return ErrForbidden
	}
	tag, err := s.pool.Exec(ctx, `UPDATE sessions SET revoked_at = $3
		WHERE user_id = $1 AND encode(substring(id_hash from 1 for 16), 'hex') = $2 AND revoked_at IS NULL`,
		p.UserID, id, s.now())
	switch {
	case err != nil:
		return unavailable(err)
	case tag.RowsAffected() == 0:
		return ErrNotFound
	}
	return nil
}

// RevokeOtherSessions ends every session of the user but the caller's, and records it when any ended.
func (s *Service) RevokeOtherSessions(ctx context.Context, p Principal, cookie string, source Actor) error {
	if p.Kind != KindSession || p.UserID == "" {
		return ErrForbidden
	}
	return classify(pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE sessions SET revoked_at = $3
			WHERE user_id = $1 AND id_hash <> $2 AND revoked_at IS NULL`, p.UserID, hashOf([]byte(cookie)), s.now())
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		w := who{id: p.UserID, name: p.Name, by: Actor{Principal: p, Source: source.Source}}
		return audit.Write(ctx, tx, w.entry(audit.SessionRevokeAll, "user:"+p.UserID, nil))
	}))
}

// RemoveTOTP removes the caller's second factor and recovery codes. It is refused with ErrMFAEnforced when
// auth.require_mfa is on, for every user, the default administrator included.
func (s *Service) RemoveTOTP(ctx context.Context, p Principal) error {
	if p.Kind != KindSession || p.UserID == "" || p.MFAPending || p.PasswordChange {
		return ErrForbidden
	}
	return classify(pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var enrolled bool
		err := tx.QueryRow(ctx, `SELECT totp_secret IS NOT NULL
			FROM users WHERE id = $1 AND disabled_at IS NULL FOR UPDATE`, p.UserID).Scan(&enrolled)
		switch {
		case pgNoRows(err):
			return ErrForbidden
		case err != nil:
			return err
		case !enrolled:
			return ErrNotFound
		case s.settings().AuthRequireMFA:
			return ErrMFAEnforced
		}
		if _, err := tx.Exec(ctx, `UPDATE users SET totp_secret = NULL WHERE id = $1`, p.UserID); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM recovery_codes WHERE user_id = $1`, p.UserID)
		return err
	}))
}

// RemoveUnmapped deletes the provider's memberships that the group map no longer gives: a source of oidc whose group
// and permission have no row in oidc_group_map. Each is recorded as a membership.remove whose actor is by, or the
// system when by has no user. It runs in the caller's transaction, so a map change and the memberships it takes go
// together.
func (s *Service) RemoveUnmapped(ctx context.Context, tx pgx.Tx, by Actor) (int, error) {
	rows, err := tx.Query(ctx, `DELETE FROM memberships m WHERE m.source = 'oidc' AND NOT EXISTS (
			SELECT 1 FROM oidc_group_map g WHERE g.group_id = m.group_id AND g.permission = m.permission)
		RETURNING m.user_id, m.group_id, m.permission`)
	if err != nil {
		return 0, classify(err)
	}
	type gone struct{ UserID, GroupID, Permission string }
	removed, err := pgx.CollectRows(rows, pgx.RowToStructByPos[gone])
	if err != nil {
		return 0, classify(err)
	}
	for _, m := range removed {
		e := audit.Entry{ActorName: "system", Action: audit.MembershipRemove, Target: "user:" + m.UserID,
			Detail: map[string]any{"group": m.GroupID, "permission": m.Permission, "reason": "unmapped"}, SourceIP: by.Source}
		if by.Principal.UserID != "" {
			id := by.Principal.UserID
			e.ActorID, e.ActorName = &id, by.Principal.Name
			if e.ActorName == "" { // the name an audit row needs, when the principal was made without one
				if err := tx.QueryRow(ctx, "SELECT username FROM users WHERE id = $1", id).Scan(&e.ActorName); err != nil {
					return 0, classify(err)
				}
			}
		}
		if err := audit.Write(ctx, tx, e); err != nil {
			return 0, classify(err)
		}
	}
	return len(removed), nil
}
