package identity

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/jackc/pgx/v5"
	"golang.org/x/oauth2"

	"github.com/chitonscan/chitonscan/internal/audit"
	"github.com/chitonscan/chitonscan/internal/config"
)

// RefreshGrants asks the provider about every grant that is due (web, every oidc_refresh). Each grant is taken with
// FOR UPDATE SKIP LOCKED in a transaction of its own, so pods share the work and each grant is refreshed once per
// interval however many pods run. A grant the provider cannot answer for now is left as it is, to be tried at the next
// interval: only an answer from the provider changes anyone's access. Before that, an administrator flag the provider
// gave that is no longer configured is taken back, even with OIDC off.
func (s *Service) RefreshGrants(ctx context.Context) error {
	if err := s.takeUnconfigured(ctx); err != nil {
		return err
	}
	if !s.oidcOn() {
		return nil
	}
	ctx = oidc.ClientContext(ctx, s.http)
	// Grants tried in this call, so that one left due is not taken again at once.
	tried := []string{}
	for {
		id, found, err := s.refreshOne(ctx, tried)
		if err != nil {
			return err
		}
		if !found {
			return nil
		}
		tried = append(tried, id)
	}
}

// refreshOne takes one due grant that is not in tried and deals with it. Only a failure of PostgreSQL is an error.
func (s *Service) refreshOne(ctx context.Context, tried []string) (string, bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return "", false, unavailable(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	now := s.now()
	var userID, subject string
	var enc []byte
	err = tx.QueryRow(ctx, `SELECT g.user_id, g.refresh, u.oidc_subject FROM oidc_grants g JOIN users u ON u.id = g.user_id
		WHERE g.due_at <= $1 AND g.user_id <> ALL($2::uuid[]) AND u.oidc_subject IS NOT NULL
		ORDER BY g.due_at LIMIT 1 FOR UPDATE OF g SKIP LOCKED`, now, tried).Scan(&userID, &enc, &subject)
	switch {
	case pgNoRows(err):
		return "", false, nil
	case err != nil:
		return "", false, unavailable(err)
	}
	narrowed, err := s.refreshGrant(ctx, tx, userID, subject, enc)
	if err != nil {
		if errors.Is(err, ErrUnavailable) || errors.Is(err, context.Canceled) {
			return "", false, err
		}
		s.log.Warn("OIDC refresh failed; the grant is left as it is", "user", userID, "error", err)
		return userID, true, nil // the rollback leaves everything as it was
	}
	if err := tx.Commit(ctx); err != nil {
		return "", false, unavailable(err)
	}
	if narrowed {
		// The user's running scans are checked now, not at the next turn of RecheckScans, which runs on a timer of its own:
		// a removal would otherwise take up to a refresh and a recheck interval to end them.
		if err := s.recheckUser(ctx, userID); err != nil {
			s.log.Warn("scan recheck after a refresh failed; the periodic recheck follows", "user", userID, "error", err)
		}
	}
	return userID, true, nil
}

// refreshGrant does one grant in its transaction. An error other than ErrUnavailable means the provider could not be
// asked, and the transaction is rolled back. narrowed is whether the user's access to groups was reduced: the grant
// revoked, a membership removed, or a permission lowered.
func (s *Service) refreshGrant(ctx context.Context, tx pgx.Tx, userID, subject string,
	enc []byte) (narrowed bool, err error) {
	now := s.now()
	keep, err := s.needsGrant(ctx, tx, userID, now)
	if err != nil {
		return false, err
	}
	if !keep {
		_, err := tx.Exec(ctx, `DELETE FROM oidc_grants WHERE user_id = $1`, userID)
		return false, unavailable(err)
	}
	refresh, err := s.crypt.Decrypt(enc)
	if err != nil {
		return false, fmt.Errorf("identity: decrypting the refresh token: %w", err)
	}
	prov, err := s.provider(ctx)
	if err != nil {
		return false, err
	}
	cfg, err := s.oauthConfig(prov)
	if err != nil {
		return false, err
	}
	tok, err := cfg.TokenSource(ctx, &oauth2.Token{RefreshToken: string(refresh)}).Token()
	if err != nil {
		var re *oauth2.RetrieveError
		if errors.As(err, &re) && re.ErrorCode == "invalid_grant" {
			return true, s.revokeGrant(ctx, tx, userID)
		}
		return false, fmt.Errorf("token refresh: %w", err)
	}
	p, err := s.userinfo(ctx, prov, tok, nil)
	if err != nil {
		return false, err
	}
	if p.Subject != subject {
		return false, errors.New("userinfo: the subject is not the grant's user")
	}
	if narrowed, err = s.applyGroups(ctx, tx, userID, p.Groups, p.HasGroups); err != nil {
		return false, err
	}
	if err := s.applyAdminFlags(ctx, tx, userID, p.Groups, p.HasGroups); err != nil {
		return false, err
	}
	if tok.RefreshToken != "" && tok.RefreshToken != string(refresh) {
		if enc, err = s.crypt.Encrypt([]byte(tok.RefreshToken)); err != nil {
			return false, fmt.Errorf("identity: encrypting the refresh token: %w", err)
		}
	}
	_, err = tx.Exec(ctx, `UPDATE oidc_grants SET refresh = $2, due_at = $3 WHERE user_id = $1`,
		userID, enc, now.Add(config.OIDCRefresh))
	return narrowed, unavailable(err)
}

// needsGrant is whether anything still needs the user's grant: a live session, a personal token that is neither
// expired nor revoked, or a running interactive scan.
func (s *Service) needsGrant(ctx context.Context, tx pgx.Tx, userID string, now time.Time) (bool, error) {
	var keep bool
	err := tx.QueryRow(ctx, `SELECT
		EXISTS (SELECT 1 FROM sessions WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > $2
		        AND last_seen > $2 - make_interval(secs => $3))
		OR EXISTS (SELECT 1 FROM api_tokens WHERE owner_id = $1 AND kind = 'personal' AND revoked_at IS NULL
		           AND expires_at > $2)
		OR EXISTS (SELECT 1 FROM scans WHERE user_id = $1 AND via = 'ui' AND state <> 'completed')`,
		userID, now, time.Duration(s.settings().AuthSessionIdle).Seconds()).Scan(&keep)
	return keep, unavailable(err)
}

// revokeGrant is the provider's answer that the grant is no longer valid: the user's sessions end, and the grant and
// the memberships and administrator flags the provider gave are deleted. Their personal tokens are refused from now
// on, since an OIDC user's token needs a grant. The user is not disabled, since the provider may reinstate them.
func (s *Service) revokeGrant(ctx context.Context, tx pgx.Tx, userID string) error {
	target := "user:" + userID
	tag, err := tx.Exec(ctx, `UPDATE sessions SET revoked_at = $2 WHERE user_id = $1 AND revoked_at IS NULL`,
		userID, s.now())
	if err != nil {
		return unavailable(err)
	}
	if tag.RowsAffected() > 0 {
		if err := audit.Write(ctx, tx, audit.Entry{ActorName: "oidc", Action: audit.SessionRevokeAll, Target: target,
			Detail: map[string]any{"reason": "invalid_grant"}}); err != nil {
			return unavailable(err)
		}
	}
	if _, err := tx.Exec(ctx, `DELETE FROM oidc_grants WHERE user_id = $1`, userID); err != nil {
		return unavailable(err)
	}
	rows, err := tx.Query(ctx, `DELETE FROM memberships WHERE user_id = $1 AND source = 'oidc'
		RETURNING group_id, permission`, userID)
	if err != nil {
		return unavailable(err)
	}
	type gone struct{ Group, Permission string }
	removed, err := pgx.CollectRows(rows, pgx.RowToStructByPos[gone])
	if err != nil {
		return unavailable(err)
	}
	for _, g := range removed {
		if err := audit.Write(ctx, tx, audit.Entry{ActorName: "oidc", Action: audit.MembershipRemove, Target: target,
			Detail: map[string]any{"group": g.Group, "permission": g.Permission}}); err != nil {
			return unavailable(err)
		}
	}
	for _, f := range s.adminFlags() {
		if err := takeFlag(ctx, tx, userID, f, "invalid_grant"); err != nil {
			return err
		}
	}
	return nil
}
