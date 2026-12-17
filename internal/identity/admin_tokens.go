package identity

import (
	"context"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/chitonscan/chitonscan/internal/audit"
	"github.com/chitonscan/chitonscan/internal/token"
)

// CreateGroupToken makes a group token with its callback signing secret, returned once with the token. A member may
// give a level no higher than their own in the group; an account administrator, who need not belong to it, any level.
// The group must not be retired.
func (s *Service) CreateGroupToken(ctx context.Context, by Actor, groupID, label string, expires time.Time,
	permission string) (value, secret string, err error) {
	label = strings.TrimSpace(label)
	now := s.now()
	if _, err := s.authorise(ctx, s.pool, by, needSession); err != nil {
		return "", "", classify(err)
	}
	switch {
	case label == "" || len(label) > 200:
		return "", "", ErrBadLabel
	case !expires.After(now) || expires.After(now.Add(time.Duration(s.settings().AuthTokenMaxTTL))):
		return "", "", ErrBadExpiry
	}
	tok, err := token.New(token.Group)
	if err != nil {
		return "", "", err
	}
	whsec, err := token.NewWebhookSecret()
	if err != nil {
		return "", "", err
	}
	enc, err := s.crypt.Encrypt([]byte(whsec))
	if err != nil {
		return "", "", err
	}
	err = s.do(ctx, by, needSession, func(tx pgx.Tx, w who) error {
		want, err := rankByName(ctx, tx, permission)
		if err != nil {
			return err
		}
		if want == 0 {
			return ErrBadLevel
		}
		if _, _, err := liveGroup(ctx, tx, groupID, false); err != nil {
			if w.isAccountAdmin {
				return err
			}
			return ErrGroupForbidden // a member is not told whether the group exists
		}
		if !w.isAccountAdmin {
			have, err := rankIn(ctx, tx, w.id, groupID)
			if err != nil {
				return err
			}
			if have == 0 {
				return ErrGroupForbidden
			}
			if have < want {
				return ErrBadLevel
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO api_tokens (id, kind, ident, token_hash, label, group_id, permission,
			callback_secret, expires_at, created_by, created_at) VALUES (gen_random_uuid(), 'group', $1, $2, $3, $4, $5,
			$6, $7, $8, $9)`, tok.Ident, tok.Hash[:], label, groupID, permission, enc, expires, w.id, now); err != nil {
			return err
		}
		return audit.Write(ctx, tx, w.entry(audit.TokenCreate, "token:"+tok.Ident, map[string]any{
			"kind": "group", "label": label, "group": groupID, "permission": permission, "expires_at": expires}))
	})
	if err != nil {
		return "", "", err
	}
	return tok.Value, whsec, nil
}

// RevokeToken revokes a token. An account administrator may revoke any; a user their own personal tokens, and a group
// token of a group where they hold at least the token's level. A token the actor may not revoke is ErrNotFound, so that
// it is not confirmed to exist. Revoking one already revoked writes nothing.
func (s *Service) RevokeToken(ctx context.Context, by Actor, tokenID string) error {
	return s.do(ctx, by, needSession, func(tx pgx.Tx, w who) error {
		var kind, ident, label string
		var owner, group, permission *string
		var revoked bool
		err := tx.QueryRow(ctx, `SELECT kind, ident, label, owner_id, group_id, permission, revoked_at IS NOT NULL
			FROM api_tokens WHERE id = $1 FOR UPDATE`, tokenID).
			Scan(&kind, &ident, &label, &owner, &group, &permission, &revoked)
		if pgNoRows(err) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		allowed := w.isAccountAdmin
		switch {
		case allowed:
		case kind == "personal":
			allowed = owner != nil && *owner == w.id
		case group != nil && permission != nil:
			have, err := rankIn(ctx, tx, w.id, *group)
			if err != nil {
				return err
			}
			need, err := rankByName(ctx, tx, *permission)
			if err != nil {
				return err
			}
			allowed = have > 0 && have >= need
		}
		if !allowed {
			return ErrNotFound
		}
		if revoked {
			return nil
		}
		if _, err := tx.Exec(ctx, `UPDATE api_tokens SET revoked_at = $2 WHERE id = $1`, tokenID, s.now()); err != nil {
			return err
		}
		return audit.Write(ctx, tx, w.entry(audit.TokenRevoke, "token:"+ident, map[string]any{"kind": kind, "label": label}))
	})
}
