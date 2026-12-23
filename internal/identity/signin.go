package identity

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/redis/go-redis/v9"
)

// Session is a session just made: the cookie value, shown once, and what the user must do before it is usable.
type Session struct {
	Cookie         string    // the value for CookieName
	ExpiresAt      time.Time // absolute lifetime
	MFAPending     bool      // a second-factor code (or enrolment) is needed
	Enrol          bool      // the second factor must be set up first, not just checked
	PasswordChange bool
}

type localUser struct {
	id             string
	hash           *string
	disabled       bool
	hasTOTP        bool
	passwordChange bool
	issuer         *string
}

// SignInOptions is which sign-in methods are on, for the page shown before there is a session. Local sign-in is on when
// local accounts are, or when the default administrator can still sign in with a password, since it can when they are
// not.
func (s *Service) SignInOptions(ctx context.Context) (oidc, local bool, err error) {
	local = s.settings().AuthLocalAccounts
	if !local {
		err = s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE username = 'admin' AND oidc_issuer IS NULL
			AND password_hash IS NOT NULL AND disabled_at IS NULL)`).Scan(&local)
		if err != nil {
			return false, false, unavailable(err)
		}
	}
	return s.oidcOn(), local, nil
}

// SignInLocal checks a username and password and makes a session. The source address and the username are
// throttled; an unknown name is checked against a fixed hash so that it takes as long as a wrong password.
func (s *Service) SignInLocal(ctx context.Context, username, password, source string) (Session, error) {
	try := &attempt{s: s}
	defer try.end(ctx)
	if err := try.fromSource(ctx, source); err != nil {
		return Session{}, err
	}
	delay, err := try.forUser(ctx, username)
	if err != nil {
		return Session{}, err
	}
	var u localUser
	err = s.pool.QueryRow(ctx, `SELECT id, password_hash, disabled_at IS NOT NULL, totp_secret IS NOT NULL,
		password_change_required, oidc_issuer FROM users WHERE username = $1`, username).
		Scan(&u.id, &u.hash, &u.disabled, &u.hasTOTP, &u.passwordChange, &u.issuer)
	found := err == nil
	if err != nil && !pgNoRows(err) {
		return Session{}, unavailable(err)
	}
	eligible := found && u.hash != nil && !u.disabled && u.issuer == nil &&
		(s.settings().AuthLocalAccounts || isDefaultAdmin(username, u.issuer))
	stored := dummy()
	if eligible {
		stored = *u.hash
	}
	match, err := s.verifyPassword(ctx, password, stored)
	if err != nil {
		return Session{}, err
	}
	if !eligible || !match {
		if err := try.fail(ctx, username); err != nil {
			return Session{}, err
		}
		if err := s.wait(ctx, delay); err != nil {
			return Session{}, err
		}
		return Session{}, ErrInvalidCredentials
	}
	if err := s.wait(ctx, delay); err != nil {
		return Session{}, err
	}

	// A second factor is checked when there is one, and must be set up when the installation requires it. The default
	// administrator is no exception: it may enrol one, and may remove it, unless auth.require_mfa is on.
	enrol := !u.hasTOTP && s.settings().AuthRequireMFA
	pending := u.hasTOTP || enrol
	cookie, expires, err := s.newSession(ctx, s.pool, u.id, !pending)
	if err != nil {
		return Session{}, err
	}
	return Session{
		Cookie:         cookie,
		ExpiresAt:      expires,
		MFAPending:     pending,
		Enrol:          enrol,
		PasswordChange: u.passwordChange,
	}, nil
}

func (s *Service) newSession(ctx context.Context, q execer, userID string, mfaDone bool) (string, time.Time, error) {
	cookie, err := randomText(32)
	if err != nil {
		return "", time.Time{}, err
	}
	now := s.now()
	expires := now.Add(time.Duration(s.settings().AuthSessionTTL))
	if _, err := q.Exec(ctx, `INSERT INTO sessions (id_hash, user_id, created_at, last_seen, expires_at, mfa_done)
		VALUES ($1, $2, $3, $3, $4, $5)`, hashOf([]byte(cookie)), userID, now, expires, mfaDone); err != nil {
		return "", time.Time{}, unavailable(err)
	}
	return cookie, expires, nil
}

// SignOut ends the session; an unknown cookie is not an error.
func (s *Service) SignOut(ctx context.Context, cookie string) error {
	if _, err := s.pool.Exec(ctx, `UPDATE sessions SET revoked_at = $2 WHERE id_hash = $1 AND revoked_at IS NULL`,
		hashOf([]byte(cookie)), s.now()); err != nil {
		return unavailable(err)
	}
	return nil
}

// VerifyMFA checks a six-digit code or a recovery code for the session's user and, if it is right, finishes the
// session's second factor. A wrong code counts as a failed attempt for the source and the username.
func (s *Service) VerifyMFA(ctx context.Context, cookie, code, source string) error {
	try := &attempt{s: s}
	defer try.end(ctx)
	if err := try.fromSource(ctx, source); err != nil {
		return err
	}
	now := s.now()
	idHash := hashOf([]byte(cookie))
	var userID, username string
	var mfaDone bool
	var secret []byte
	err := s.pool.QueryRow(ctx, `SELECT u.id, u.username, s.mfa_done, u.totp_secret
		FROM sessions s JOIN users u ON u.id = s.user_id
		WHERE s.id_hash = $1 AND s.revoked_at IS NULL AND s.expires_at > $2 AND u.disabled_at IS NULL`, idHash, now).
		Scan(&userID, &username, &mfaDone, &secret)
	switch {
	case pgNoRows(err):
		return ErrInvalidCredentials
	case err != nil:
		return unavailable(err)
	case mfaDone:
		return nil
	}
	delay, err := try.forUser(ctx, username)
	if err != nil {
		return err
	}

	ok := false
	if secret != nil {
		seed, err := s.crypt.Decrypt(secret)
		if err != nil {
			return err
		}
		if step, matched := matchTOTP(seed, now.Unix(), code); matched {
			if ok, err = s.useStep(ctx, userID, step); err != nil {
				return err
			}
		} else if rc, isRC := normalRecovery(code); isRC {
			if ok, err = s.useRecovery(ctx, userID, rc); err != nil {
				return err
			}
		}
	}
	if !ok {
		if err := try.fail(ctx, username); err != nil {
			return err
		}
		if err := s.wait(ctx, delay); err != nil {
			return err
		}
		return ErrInvalidCredentials
	}
	if err := s.wait(ctx, delay); err != nil {
		return err
	}
	if _, err := s.pool.Exec(ctx, `UPDATE sessions SET mfa_done = true WHERE id_hash = $1`, idHash); err != nil {
		return unavailable(err)
	}
	return nil
}

// useRecovery marks a recovery code used; false if there is no such unused code.
func (s *Service) useRecovery(ctx context.Context, userID, code string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE recovery_codes SET used_at = $3
		WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL`, userID, hashOf([]byte(code)), s.now())
	if err != nil {
		return false, unavailable(err)
	}
	return tag.RowsAffected() == 1, nil
}

// SetPassword changes a local user's password, given the old one. It clears password_change_required. The source
// address and the username are throttled as at sign-in, so that a session does not allow the old password to be
// guessed.
func (s *Service) SetPassword(ctx context.Context, userID, old, newPassword, source string) error {
	try := &attempt{s: s}
	defer try.end(ctx)
	if err := try.fromSource(ctx, source); err != nil {
		return err
	}
	var username string
	var hash *string
	var disabled bool
	err := s.pool.QueryRow(ctx, `SELECT username, password_hash, disabled_at IS NOT NULL
		FROM users WHERE id = $1`, userID).
		Scan(&username, &hash, &disabled)
	switch {
	case pgNoRows(err):
		return ErrInvalidCredentials
	case err != nil:
		return unavailable(err)
	}
	delay, err := try.forUser(ctx, username)
	if err != nil {
		return err
	}
	stored := dummy()
	if hash != nil && !disabled {
		stored = *hash
	}
	match, err := s.verifyPassword(ctx, old, stored)
	if err != nil {
		return err
	}
	if !match || hash == nil || disabled {
		if err := try.fail(ctx, username); err != nil {
			return err
		}
		if err := s.wait(ctx, delay); err != nil {
			return err
		}
		return ErrInvalidCredentials
	}
	if err := s.wait(ctx, delay); err != nil {
		return err
	}
	if err := checkPassword(newPassword); err != nil {
		return err
	}
	newHash, err := s.hashPassword(ctx, newPassword)
	if err != nil {
		return err
	}
	if _, err := s.pool.Exec(ctx, `UPDATE users SET password_hash = $2, password_change_required = false WHERE id = $1`,
		userID, newHash); err != nil {
		return unavailable(err)
	}
	return nil
}

func enrolKey(userID string) string { return "chiton:auth:enrol:" + userID }

// EnrolTOTP starts setting up a second factor: it returns the seed (Base32) and the otpauth URI for it. The seed waits,
// encrypted, in Valkey for ten minutes; it is stored in PostgreSQL only when ConfirmTOTP has seen a right code.
func (s *Service) EnrolTOTP(ctx context.Context, userID string) (secret, uri string, err error) {
	var username string
	var enrolled bool
	err = s.pool.QueryRow(ctx, `SELECT username, totp_secret IS NOT NULL FROM users WHERE id = $1 AND disabled_at IS NULL`,
		userID).Scan(&username, &enrolled)
	switch {
	case pgNoRows(err):
		return "", "", ErrInvalidCredentials
	case err != nil:
		return "", "", unavailable(err)
	case enrolled:
		return "", "", ErrAlreadyEnrolled
	}
	seed, err := newSeed()
	if err != nil {
		return "", "", err
	}
	enc, err := s.crypt.Encrypt(seed)
	if err != nil {
		return "", "", err
	}
	if err := s.vk.Set(ctx, enrolKey(userID), enc, 10*time.Minute).Err(); err != nil {
		return "", "", unavailable(err)
	}
	return b32.EncodeToString(seed), otpauthURI(username, seed), nil
}

// ConfirmTOTP finishes setting up a second factor with a code made from the seed EnrolTOTP gave. It stores the seed,
// makes the ten recovery codes (returned once) and marks the session's second factor done, in one transaction.
func (s *Service) ConfirmTOTP(ctx context.Context, userID, cookie, code string) ([]string, error) {
	enc, err := s.vk.Get(ctx, enrolKey(userID)).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, ErrNoEnrolment
	}
	if err != nil {
		return nil, unavailable(err)
	}
	seed, err := s.crypt.Decrypt(enc)
	if err != nil {
		return nil, err
	}
	var username string
	if err := s.pool.QueryRow(ctx, `SELECT username FROM users WHERE id = $1`, userID).Scan(&username); err != nil {
		if pgNoRows(err) {
			return nil, ErrInvalidCredentials
		}
		return nil, unavailable(err)
	}
	step, matched := matchTOTP(seed, s.now().Unix(), code)
	if matched {
		if matched, err = s.useStep(ctx, userID, step); err != nil {
			return nil, err
		}
	}
	if !matched {
		if err := s.failed(ctx, username); err != nil {
			return nil, err
		}
		return nil, ErrInvalidCredentials
	}

	codes := make([]string, recoveryCount)
	hashes := make([][]byte, recoveryCount)
	for i := range codes {
		c, err := newRecoveryCode()
		if err != nil {
			return nil, err
		}
		codes[i], hashes[i] = formatRecovery(c), hashOf([]byte(c))
	}
	stored, err := s.crypt.Encrypt(seed)
	if err != nil {
		return nil, err
	}
	now := s.now()
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE users SET totp_secret = $2 WHERE id = $1 AND totp_secret IS NULL`, userID, stored)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrAlreadyEnrolled
		}
		if _, err := tx.Exec(ctx, `DELETE FROM recovery_codes WHERE user_id = $1`, userID); err != nil {
			return err
		}
		for _, h := range hashes {
			if _, err := tx.Exec(ctx, `INSERT INTO recovery_codes (user_id, code_hash) VALUES ($1, $2)`, userID, h); err != nil {
				return err
			}
		}
		tag, err = tx.Exec(ctx, `UPDATE sessions SET mfa_done = true
			WHERE id_hash = $1 AND user_id = $2 AND revoked_at IS NULL AND expires_at > $3`, hashOf([]byte(cookie)), userID, now)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrInvalidCredentials
		}
		return nil
	})
	switch {
	case errors.Is(err, ErrAlreadyEnrolled), errors.Is(err, ErrInvalidCredentials):
		return nil, err
	case err != nil:
		return nil, unavailable(err)
	}
	_ = s.vk.Del(ctx, enrolKey(userID)).Err() // it would expire anyway
	return codes, nil
}
