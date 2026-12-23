package identity

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/chitonscan/chitonscan/internal/audit"
)

// NewUser is what an administrator gives for a local user.
type NewUser struct{ Username, DisplayName, Email string }

// newPassword is a random password that passes the password rules, with its hash.
func (s *Service) newPassword(ctx context.Context) (password, hash string, err error) {
	for {
		if password, err = randomPassword(20); err != nil {
			return "", "", err
		}
		if checkPassword(password) == nil {
			break
		}
	}
	hash, err = s.hashPassword(ctx, password)
	return password, hash, err
}

// CreateUser makes a local user with a random initial password, returned once, that must be changed at first sign-in.
// It is refused when local accounts are off. An OIDC user exists only by signing in.
func (s *Service) CreateUser(ctx context.Context, by Actor, u NewUser) (id, password string, err error) {
	// Authority is checked before the hash is made, so that nobody without it can make the pod compute one.
	if _, err := s.authorise(ctx, s.pool, by, needAccountAdmin); err != nil {
		return "", "", classify(err)
	}
	u.Username, u.DisplayName, u.Email = strings.TrimSpace(u.Username), strings.TrimSpace(u.DisplayName),
		strings.TrimSpace(u.Email)
	switch {
	case !s.settings().AuthLocalAccounts:
		return "", "", ErrLocalAccountsOff
	case !validName(u.Username):
		return "", "", ErrBadName
	}
	if u.DisplayName == "" {
		u.DisplayName = u.Username
	}
	if len(u.DisplayName) > 200 || len(u.Email) > 254 {
		return "", "", ErrBadName
	}
	password, hash, err := s.newPassword(ctx)
	if err != nil {
		return "", "", err
	}
	err = s.do(ctx, by, needAccountAdmin, func(tx pgx.Tx, w who) error {
		err := tx.QueryRow(ctx, `INSERT INTO users (id, username, display_name, email, password_hash,
			password_change_required) VALUES (gen_random_uuid(), $1, $2, NULLIF($3, ''), $4, true) RETURNING id`,
			u.Username, u.DisplayName, u.Email, hash).Scan(&id)
		if uniqueViolation(err) {
			return ErrExists
		}
		if err != nil {
			return err
		}
		return audit.Write(ctx, tx, w.entry(audit.UserCreate, "user:"+id, map[string]any{"local": true}))
	})
	if err != nil {
		return "", "", err
	}
	return id, password, nil
}

// lockUser reads the user's row for update. oidc is true for a user with an OIDC issuer.
func lockUser(ctx context.Context, tx pgx.Tx, id string) (username string, oidc bool, err error) {
	err = tx.QueryRow(ctx, `SELECT username, oidc_issuer IS NOT NULL FROM users WHERE id = $1 FOR UPDATE`, id).
		Scan(&username, &oidc)
	if pgNoRows(err) {
		return "", false, ErrNotFound
	}
	return username, oidc, err
}

// holdsNoMore refuses the actor a reset of a user who holds an administrator flag that the actor does not: the reset
// would let the actor sign in as that user and so gain the flag, which SetFlags gives only to one who holds both.
func holdsNoMore(ctx context.Context, tx pgx.Tx, w who, userID string) error {
	var admin, account bool
	if err := tx.QueryRow(ctx, `SELECT is_admin, is_account_admin FROM users WHERE id = $1`, userID).
		Scan(&admin, &account); err != nil {
		return err
	}
	if (admin && !w.isAdmin) || (account && !w.isAccountAdmin) {
		return ErrForbidden
	}
	return nil
}

// SetDisabled disables or enables the user. Disabling ends their sessions; their tokens are refused from then on
// because Authenticate refuses a disabled user's. A change of nothing writes nothing.
func (s *Service) SetDisabled(ctx context.Context, by Actor, userID string, disabled bool) error {
	return s.do(ctx, by, needAccountAdmin, func(tx pgx.Tx, w who) error {
		if _, _, err := lockUser(ctx, tx, userID); err != nil {
			return err
		}
		var tag pgconn.CommandTag
		var err error
		action := audit.UserDisable
		if disabled {
			tag, err = tx.Exec(ctx, `UPDATE users SET disabled_at = $2 WHERE id = $1 AND disabled_at IS NULL`,
				userID, s.now())
		} else {
			action = audit.UserEnable
			tag, err = tx.Exec(ctx, `UPDATE users SET disabled_at = NULL WHERE id = $1 AND disabled_at IS NOT NULL`, userID)
		}
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return nil
		}
		if err := audit.Write(ctx, tx, w.entry(action, "user:"+userID, nil)); err != nil {
			return err
		}
		if disabled {
			return s.revokeSessions(ctx, tx, w, userID)
		}
		return nil
	})
}

// DeleteUser deletes the user. Their scans stay (user_id becomes null). Their live personal tokens and their
// memberships go with them, each with its own audit row, so the trail says what ended.
func (s *Service) DeleteUser(ctx context.Context, by Actor, userID string) error {
	return s.do(ctx, by, needAccountAdmin, func(tx pgx.Tx, w who) error {
		username, _, err := lockUser(ctx, tx, userID)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `UPDATE api_tokens SET revoked_at = $2 WHERE owner_id = $1 AND revoked_at IS NULL
			RETURNING ident`, userID, s.now())
		if err != nil {
			return err
		}
		idents, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		for _, ident := range idents {
			if err := audit.Write(ctx, tx, w.entry(audit.TokenRevoke, "token:"+ident,
				map[string]any{"reason": "user deleted"})); err != nil {
				return err
			}
		}
		if err := s.removeMemberships(ctx, tx, w, "user_id", userID, "user deleted"); err != nil {
			return err
		}
		if err := audit.Write(ctx, tx, w.entry(audit.UserDelete, "user:"+userID,
			map[string]any{"username": username})); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM users WHERE id = $1`, userID)
		return err
	})
}

// SetFlags sets the user's two administrator flags. is_account_admin is set by an account administrator, and is_admin
// only by one who holds both flags. A flag the provider gave is the provider's to take back, so changing it is refused
// (ErrProviderOwned). Each flag that changes is a user.role row. Nothing guards the last account administrator: chitond
// admin reset is the way back.
func (s *Service) SetFlags(ctx context.Context, by Actor, userID string, isAdmin, isAccountAdmin bool) error {
	return s.do(ctx, by, needAccountAdmin, func(tx pgx.Tx, w who) error {
		if _, _, err := lockUser(ctx, tx, userID); err != nil {
			return err
		}
		var curAdmin, curAccount, adminOIDC, accountOIDC bool
		if err := tx.QueryRow(ctx, `SELECT is_admin, is_account_admin, is_admin_oidc, is_account_admin_oidc
			FROM users WHERE id = $1`, userID).Scan(&curAdmin, &curAccount, &adminOIDC, &accountOIDC); err != nil {
			return err
		}
		if isAdmin != curAdmin && (!w.isAdmin || !w.isAccountAdmin) {
			return ErrForbidden
		}
		if (isAdmin != curAdmin && adminOIDC) || (isAccountAdmin != curAccount && accountOIDC) {
			return ErrProviderOwned
		}
		if _, err := tx.Exec(ctx, `UPDATE users SET is_admin = $2, is_account_admin = $3 WHERE id = $1`,
			userID, isAdmin, isAccountAdmin); err != nil {
			return err
		}
		for _, f := range []struct {
			name     string
			from, to bool
		}{{"is_admin", curAdmin, isAdmin}, {"is_account_admin", curAccount, isAccountAdmin}} {
			if f.from == f.to {
				continue
			}
			if err := audit.Write(ctx, tx, w.entry(audit.UserRole, "user:"+userID,
				map[string]any{"flag": f.name, "from": f.from, "to": f.to})); err != nil {
				return err
			}
		}
		return nil
	})
}

// ResetPassword gives a local user a new random password, returned once, makes them change it at next sign-in and ends
// their sessions. It is refused for a user who holds an administrator flag that the actor does not.
func (s *Service) ResetPassword(ctx context.Context, by Actor, userID string) (password string, err error) {
	if _, err := s.authorise(ctx, s.pool, by, needAccountAdmin); err != nil {
		return "", classify(err)
	}
	password, hash, err := s.newPassword(ctx)
	if err != nil {
		return "", err
	}
	err = s.do(ctx, by, needAccountAdmin, func(tx pgx.Tx, w who) error {
		_, oidc, err := lockUser(ctx, tx, userID)
		if err != nil {
			return err
		}
		if err := holdsNoMore(ctx, tx, w, userID); err != nil {
			return err
		}
		if oidc {
			return ErrNotLocal
		}
		if _, err := tx.Exec(ctx, `UPDATE users SET password_hash = $2, password_change_required = true WHERE id = $1`,
			userID, hash); err != nil {
			return err
		}
		if err := audit.Write(ctx, tx, w.entry(audit.UserPasswordReset, "user:"+userID, nil)); err != nil {
			return err
		}
		return s.revokeSessions(ctx, tx, w, userID)
	})
	if err != nil {
		return "", err
	}
	return password, nil
}

// ResetMFA removes a local user's second factor and recovery codes and ends their sessions, so that a session stolen
// before the reset cannot enrol a new factor. It is refused for a user who holds an administrator flag that the actor
// does not.
func (s *Service) ResetMFA(ctx context.Context, by Actor, userID string) error {
	return s.do(ctx, by, needAccountAdmin, func(tx pgx.Tx, w who) error {
		_, oidc, err := lockUser(ctx, tx, userID)
		if err != nil {
			return err
		}
		if err := holdsNoMore(ctx, tx, w, userID); err != nil {
			return err
		}
		if oidc {
			return ErrNotLocal
		}
		if _, err := tx.Exec(ctx, `UPDATE users SET totp_secret = NULL WHERE id = $1`, userID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM recovery_codes WHERE user_id = $1`, userID); err != nil {
			return err
		}
		if err := audit.Write(ctx, tx, w.entry(audit.UserMFAReset, "user:"+userID, nil)); err != nil {
			return err
		}
		return s.revokeSessions(ctx, tx, w, userID)
	})
}
