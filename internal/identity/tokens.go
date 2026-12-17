package identity

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/chitonscan/chitonscan/internal/audit"
	"github.com/chitonscan/chitonscan/internal/token"
)

// CallbackSecret returns the secret the token's callbacks are signed with, or that the token is revoked. An expired
// token still signs; a token that no longer exists counts as revoked. The worker runs it.
func (s *Service) CallbackSecret(ctx context.Context, tokenID string) (secret string, revoked bool, err error) {
	var enc []byte
	var revokedAt *time.Time
	err = s.pool.QueryRow(ctx, `SELECT callback_secret, revoked_at FROM api_tokens WHERE id = $1`, tokenID).
		Scan(&enc, &revokedAt)
	switch {
	case pgNoRows(err):
		return "", true, nil
	case err != nil:
		return "", false, unavailable(err)
	case revokedAt != nil:
		return "", true, nil
	}
	plain, err := s.crypt.Decrypt(enc)
	if err != nil {
		return "", false, fmt.Errorf("identity: the callback secret of a token: %w", err)
	}
	return string(plain), false, nil
}

// CreatePersonalToken makes a personal token for the user, with its callback signing secret, and records
// token.create in the same transaction. It returns both values, which are shown once. The expiry must be in the
// future and at most auth.token_max_ttl away. The web role runs it: only web may write api_tokens.
func (s *Service) CreatePersonalToken(
	ctx context.Context,
	userID, label string,
	expires time.Time,
) (value, secret string, err error) {
	label = strings.TrimSpace(label)
	now := s.now()
	if label == "" || len(label) > 200 {
		return "", "", ErrBadLabel
	}
	if !expires.After(now) || expires.After(now.Add(time.Duration(s.settings().AuthTokenMaxTTL))) {
		return "", "", ErrBadExpiry
	}
	tok, err := token.New(token.Personal)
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
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var username string
		if err := tx.QueryRow(ctx, `SELECT username FROM users WHERE id = $1 AND disabled_at IS NULL`, userID).
			Scan(&username); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO api_tokens (id, kind, ident, token_hash, label, owner_id, callback_secret,
			expires_at, created_by, created_at) VALUES (gen_random_uuid(), 'personal', $1, $2, $3, $4, $5, $6, $4, $7)`,
			tok.Ident, tok.Hash[:], label, userID, enc, expires, now); err != nil {
			return err
		}
		return audit.Write(ctx, tx, audit.Entry{ActorID: &userID, ActorName: username, Action: audit.TokenCreate,
			Target: "token:" + tok.Ident, Detail: map[string]any{"kind": "personal", "label": label, "expires_at": expires}})
	})
	if pgNoRows(err) {
		return "", "", ErrInvalidCredentials
	}
	if err != nil {
		return "", "", unavailable(err)
	}
	return tok.Value, whsec, nil
}
