package identity

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/token"
)

// CookieName is the session cookie.
const CookieName = "__Host-chiton_session"

// The kinds of principal.
const (
	KindSession  = "session"
	KindPersonal = "personal"
	KindGroup    = "group"
)

// Principal is who a request is.
type Principal struct {
	Kind           string // session, personal, group
	UserID         string // session and personal
	TokenID        string // personal and group
	GroupID        string // group token
	TokenLevel     string // group token: its permission
	IsAdmin        bool   // session only; set only where the role may read it (web), false on ingress
	IsAccountAdmin bool   // session only; as IsAdmin
	PasswordChange bool   // session must change its password first
	MFAPending     bool   // session has not completed its second factor (or must enrol one)
	// Name is recorded as a scan's submitter: a session's username, a token's identifier.
	Name string
}

// Owner is the owner of a scan about to be admitted and the group it is assigned to. ID is the owning user, empty
// for a group token, whose owner is its group; Group is a group id, empty for none.
type Owner struct{ ID, Group string }

// ScanRef is what the checks need to know of a scan: its owner and its assigned group, each empty for none.
// The caller builds it from its own record; identity does not import records.
type ScanRef struct{ UserID, GroupID string }

// Authenticate resolves the request's Bearer token, or failing that its session cookie. Every refusal is
// ErrInvalidCredentials, so the body does not say why. A session that has not finished its second factor or must
// change its password is returned with MFAPending or PasswordChange set, not refused: the caller allows it only the
// routes that finish those steps.
func (s *Service) Authenticate(r *http.Request) (Principal, error) {
	ctx := r.Context()
	if h := r.Header.Get("Authorization"); h != "" {
		scheme, value, _ := strings.Cut(h, " ")
		if !strings.EqualFold(scheme, "Bearer") {
			return Principal{}, ErrInvalidCredentials
		}
		return s.authToken(ctx, strings.TrimSpace(value))
	}
	if c, err := r.Cookie(CookieName); err == nil && c.Value != "" {
		return s.authSession(ctx, c.Value)
	}
	return Principal{}, ErrInvalidCredentials
}

func (s *Service) authToken(ctx context.Context, value string) (Principal, error) {
	_, hash, ok := token.Parse(value)
	if !ok {
		return Principal{}, ErrInvalidCredentials
	}
	now := s.now()
	var id, kind, ident string
	var owner, group, perm *string
	var disabled, noGrant bool
	err := s.pool.QueryRow(ctx, `
		SELECT t.id, t.kind, t.ident, t.owner_id, t.group_id, t.permission,
		       u.disabled_at IS NOT NULL,
		       u.oidc_issuer IS NOT NULL AND NOT EXISTS (SELECT 1 FROM oidc_grants g WHERE g.user_id = u.id)
		FROM api_tokens t LEFT JOIN users u ON u.id = t.owner_id
		WHERE t.token_hash = $1 AND t.revoked_at IS NULL AND t.expires_at > $2`, hash[:], now).
		Scan(&id, &kind, &ident, &owner, &group, &perm, &disabled, &noGrant)
	switch {
	case pgNoRows(err):
		return Principal{}, ErrInvalidCredentials
	case err != nil:
		return Principal{}, unavailable(err)
	case disabled || noGrant:
		return Principal{}, ErrInvalidCredentials
	}
	// At most once a minute: the statement does nothing when the stored time is recent.
	if _, err := s.pool.Exec(ctx, `UPDATE api_tokens SET last_used_at = $2
		WHERE id = $1 AND (last_used_at IS NULL OR last_used_at < $3)`, id, now, now.Add(-time.Minute)); err != nil {
		s.log.Debug("identity: last_used_at not written", "error", err)
	}
	p := Principal{TokenID: id, Name: ident}
	if kind == "group" && group != nil && perm != nil {
		p.Kind, p.GroupID, p.TokenLevel = KindGroup, *group, *perm
	} else if owner != nil {
		p.Kind, p.UserID = KindPersonal, *owner
	} else {
		return Principal{}, ErrInvalidCredentials
	}
	return p, nil
}

func (s *Service) authSession(ctx context.Context, cookie string) (Principal, error) {
	p, err := s.readSession(ctx, cookie)
	if err != nil {
		return Principal{}, err
	}
	now := s.now()
	if _, err := s.pool.Exec(ctx, `UPDATE sessions SET last_seen = $2 WHERE id_hash = $1 AND last_seen < $3`,
		hashOf([]byte(cookie)), now, now.Add(-time.Minute)); err != nil {
		s.log.Debug("identity: last_seen not written", "error", err)
	}
	return p, nil
}

// SessionValid is the principal of the request's session cookie as it is now, if it still names a live session: one
// that exists, is not revoked, expired or idle, and whose user is not disabled. Unlike Authenticate it does not count
// as use: last_seen is not written, so a caller that checks on a timer, such as an open event stream, does not keep the
// session alive.
func (s *Service) SessionValid(r *http.Request) (Principal, error) {
	c, err := r.Cookie(CookieName)
	if err != nil || c.Value == "" {
		return Principal{}, ErrInvalidCredentials
	}
	return s.readSession(r.Context(), c.Value)
}

// readSession resolves a session cookie without writing anything.
func (s *Service) readSession(ctx context.Context, cookie string) (Principal, error) {
	now := s.now()
	idHash := hashOf([]byte(cookie))
	var userID, username string
	var lastSeen time.Time
	var mfaDone, passwordChange, isAdmin, isAccountAdmin bool
	query := `SELECT s.user_id, u.username, s.last_seen, s.mfa_done, u.password_change_required`
	dest := []any{&userID, &username, &lastSeen, &mfaDone, &passwordChange}
	if s.role == config.RoleWeb {
		query += `, u.is_admin, u.is_account_admin`
		dest = append(dest, &isAdmin, &isAccountAdmin)
	}
	query += ` FROM sessions s JOIN users u ON u.id = s.user_id
		WHERE s.id_hash = $1 AND s.revoked_at IS NULL AND s.expires_at > $2 AND u.disabled_at IS NULL`
	err := s.pool.QueryRow(ctx, query, idHash, now).Scan(dest...)
	switch {
	case pgNoRows(err):
		return Principal{}, ErrInvalidCredentials
	case err != nil:
		return Principal{}, unavailable(err)
	case now.Sub(lastSeen) > time.Duration(s.settings().AuthSessionIdle):
		return Principal{}, ErrInvalidCredentials
	}
	return Principal{Kind: KindSession, UserID: userID, IsAdmin: isAdmin, IsAccountAdmin: isAccountAdmin,
		PasswordChange: passwordChange, MFAPending: !mfaDone, Name: username}, nil
}

// rankOf is the rank of a permission level by name, 0 if there is none.
func (s *Service) rankOf(ctx context.Context, name string) (int, error) {
	var rank int
	err := s.pool.QueryRow(ctx, `SELECT rank FROM permission_levels WHERE name = $1`, name).Scan(&rank)
	switch {
	case pgNoRows(err):
		return 0, nil
	case err != nil:
		return 0, unavailable(err)
	}
	return rank, nil
}

// Level is the rank of the principal's permission in the group: a session or personal token has its user's membership,
// a group token its own level in its own group and none anywhere else. 0 is none.
func (s *Service) Level(ctx context.Context, p Principal, groupID string) (int, error) {
	if groupID == "" {
		return 0, nil
	}
	if p.Kind == KindGroup {
		if p.GroupID != groupID {
			return 0, nil
		}
		return s.rankOf(ctx, p.TokenLevel)
	}
	var rank int
	err := s.pool.QueryRow(ctx, `SELECT l.rank FROM memberships m JOIN permission_levels l ON l.name = m.permission
		WHERE m.user_id = $1 AND m.group_id = $2`, p.UserID, groupID).Scan(&rank)
	switch {
	case pgNoRows(err):
		return 0, nil
	case err != nil:
		return 0, unavailable(err)
	}
	return rank, nil
}

// Administers is whether the principal has the admin level in the group.
func (s *Service) Administers(ctx context.Context, p Principal, groupID string) (bool, error) {
	admin, err := s.rankOf(ctx, "admin")
	if err != nil {
		return false, err
	}
	rank, err := s.Level(ctx, p, groupID)
	if err != nil {
		return false, err
	}
	return rank > 0 && rank >= admin, nil
}

// CanSubmit applies Scan ownership: it returns the owner and group a scan is admitted with, for the group named (empty
// for none).
func (s *Service) CanSubmit(ctx context.Context, p Principal, group string) (Owner, error) {
	submit, err := s.rankOf(ctx, "submit")
	if err != nil {
		return Owner{}, err
	}
	var id string
	if group != "" {
		err := s.pool.QueryRow(ctx, `SELECT id FROM groups WHERE name = $1 AND deleted_at IS NULL`, group).Scan(&id)
		switch {
		case pgNoRows(err):
			return Owner{}, ErrGroupForbidden
		case err != nil:
			return Owner{}, unavailable(err)
		}
	}
	if p.Kind == KindGroup {
		if id != "" && id != p.GroupID {
			return Owner{}, ErrGroupForbidden
		}
		rank, err := s.Level(ctx, p, p.GroupID)
		if err != nil {
			return Owner{}, err
		}
		if rank < submit {
			return Owner{}, ErrPermissionInsufficient
		}
		return Owner{Group: p.GroupID}, nil
	}

	// A user in any group that makes its members assign must give one of those groups.
	rows, err := s.pool.Query(ctx, `SELECT g.id FROM memberships m JOIN groups g ON g.id = m.group_id
		WHERE m.user_id = $1 AND g.members_must_assign AND g.deleted_at IS NULL`, p.UserID)
	if err != nil {
		return Owner{}, unavailable(err)
	}
	var must []string
	for rows.Next() {
		var g string
		if err := rows.Scan(&g); err != nil {
			rows.Close()
			return Owner{}, unavailable(err)
		}
		must = append(must, g)
	}
	if err := rows.Err(); err != nil {
		return Owner{}, unavailable(err)
	}
	if id == "" {
		if len(must) > 0 {
			return Owner{}, ErrGroupRequired
		}
		return Owner{ID: p.UserID}, nil
	}
	rank, err := s.Level(ctx, p, id)
	if err != nil {
		return Owner{}, err
	}
	switch {
	case rank == 0, len(must) > 0 && !slices.Contains(must, id):
		return Owner{}, ErrGroupForbidden
	case rank < submit:
		return Owner{}, ErrPermissionInsufficient
	}
	return Owner{ID: p.UserID, Group: id}, nil
}

// CanView is nil when the principal may see the scan: it is an administrator's session, which sees every scan, or the
// scan is the user's own, or the principal has at least the rank of view in the scan's group. Otherwise ErrForbidden,
// which the caller answers as not found.
func (s *Service) CanView(ctx context.Context, p Principal, scan ScanRef) error {
	if p.IsAdmin {
		return nil
	}
	if p.Kind != KindGroup && scan.UserID != "" && scan.UserID == p.UserID {
		return nil
	}
	if scan.GroupID == "" {
		return ErrForbidden
	}
	view, err := s.rankOf(ctx, "view")
	if err != nil {
		return err
	}
	rank, err := s.Level(ctx, p, scan.GroupID)
	if err != nil {
		return err
	}
	if rank == 0 || rank < view {
		return ErrForbidden
	}
	return nil
}

// IsSubmitter reports whether the principal is the one who submitted the scan: the user, or for a group token, any
// token of the group the scan belongs to when it has no user.
func (s *Service) IsSubmitter(p Principal, scan ScanRef) bool {
	if p.Kind == KindGroup {
		return scan.UserID == "" && scan.GroupID != "" && scan.GroupID == p.GroupID
	}
	return scan.UserID != "" && scan.UserID == p.UserID
}

// CanAct reports whether the principal may cancel the scan, or move or discard its held upload: its submitter, or an
// administrator's session. IsAdmin is set only on a session, and only on web.
func (s *Service) CanAct(p Principal, scan ScanRef) bool {
	return p.IsAdmin || s.IsSubmitter(p, scan)
}
