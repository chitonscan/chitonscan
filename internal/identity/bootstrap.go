package identity

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/chitonscan/chitonscan/internal/audit"
)

// lockBootstrap is the advisory lock that makes the web pods take turns creating or resetting the default
// administrator.
const lockBootstrap int64 = 0x63686974_00000001

// Bootstrap creates the default administrator if there is no user at all: the local user admin, with both flags and
// password_change_required, and the password in passwordFile. It does nothing once any user exists.
func (s *Service) Bootstrap(ctx context.Context, passwordFile string) error {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, lockBootstrap); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM users`).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return nil
		}
		b, err := os.ReadFile(passwordFile) //nolint:gosec // admin.password_file, from the deployment configuration
		if err != nil {
			return fmt.Errorf("identity: reading the initial password: %w", err)
		}
		password := strings.TrimRight(string(b), "\r\n")
		if err := checkPassword(password); err != nil {
			return fmt.Errorf("identity: the initial password: %w", err)
		}
		hash, err := s.hashPassword(ctx, password)
		if err != nil {
			return err
		}
		id, err := insertAdmin(ctx, tx, hash)
		if err != nil {
			return err
		}
		return audit.Write(ctx, tx, audit.Entry{ActorName: "system", Action: audit.UserBootstrap, Target: "user:" + id,
			Detail: map[string]any{"event": "create"}})
	})
	if err != nil {
		return fmt.Errorf("identity: bootstrap: %w", err)
	}
	return err
}

func insertAdmin(ctx context.Context, tx pgx.Tx, hash string) (string, error) {
	var id string
	err := tx.QueryRow(ctx, `INSERT INTO users (id, username, display_name, password_hash, password_change_required,
		is_admin, is_account_admin) VALUES (gen_random_uuid(), 'admin', 'Administrator', $1, true, true, true)
		RETURNING id`, hash).Scan(&id)
	return id, err
}

// AdminReset is chitond admin reset. It gives the user admin both flags, enables it, sets a new random password and
// returns it, removes its second factor and recovery codes, revokes its sessions and personal tokens and marks
// password_change_required. If there is no such user it creates one, as Bootstrap does.
func (s *Service) AdminReset(ctx context.Context) (password string, err error) {
	for {
		password, err = randomPassword(20)
		if err != nil {
			return "", err
		}
		if checkPassword(password) == nil {
			break
		}
	}
	hash, err := s.hashPassword(ctx, password)
	if err != nil {
		return "", err
	}
	now := s.now()
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, lockBootstrap); err != nil {
			return err
		}
		var id string
		err := tx.QueryRow(ctx, `SELECT id FROM users WHERE username = 'admin' AND oidc_issuer IS NULL FOR UPDATE`).Scan(&id)
		switch {
		case pgNoRows(err):
			if id, err = insertAdmin(ctx, tx, hash); err != nil {
				return err
			}
		case err != nil:
			return err
		default:
			if _, err := tx.Exec(ctx, `UPDATE users SET password_hash = $2, password_change_required = true, totp_secret = NULL,
				is_admin = true, is_account_admin = true, disabled_at = NULL WHERE id = $1`, id, hash); err != nil {
				return err
			}
			for _, q := range []string{
				`DELETE FROM recovery_codes WHERE user_id = $1`,
				`UPDATE sessions SET revoked_at = $2 WHERE user_id = $1 AND revoked_at IS NULL`,
				`UPDATE api_tokens SET revoked_at = $2 WHERE owner_id = $1 AND revoked_at IS NULL`,
			} {
				args := []any{id}
				if strings.Contains(q, "$2") {
					args = append(args, now)
				}
				if _, err := tx.Exec(ctx, q, args...); err != nil {
					return err
				}
			}
		}
		return audit.Write(ctx, tx, audit.Entry{ActorName: "system", Action: audit.UserBootstrap, Target: "user:" + id,
			Detail: map[string]any{"event": "reset"}})
	})
	if err != nil {
		return "", fmt.Errorf("identity: admin reset: %w", err)
	}
	return password, nil
}
