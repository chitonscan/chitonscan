// Package identity answers who a request is and what they may do, and keeps users, sessions, tokens and the default
// administrator (docs/lld/identity.md). It does not import records: where it needs a scan it is given a ScanRef.
package identity

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/crypt"
)

// Failures the caller answers by kind. ErrGroupForbidden and ErrPermissionInsufficient are kinds of ErrForbidden.
var (
	ErrInvalidCredentials     = errors.New("identity: invalid credentials")
	ErrThrottled              = errors.New("identity: too many failed attempts")
	ErrGroupRequired          = errors.New("identity: a group is required")
	ErrForbidden              = errors.New("identity: forbidden")
	ErrGroupForbidden         = fmt.Errorf("%w: the group is not one the caller may use", ErrForbidden)
	ErrPermissionInsufficient = fmt.Errorf("%w: the permission in the group is too low", ErrForbidden)
	ErrUnavailable            = errors.New("identity: PostgreSQL or Valkey is unavailable")
	ErrPasswordTooShort       = errors.New("identity: a password must be at least 8 characters")
	ErrAlreadyEnrolled        = errors.New("identity: a second factor is already set")
	ErrNoEnrolment            = errors.New("identity: no enrolment is waiting; start again")
	ErrBadExpiry              = errors.New("identity: the expiry is not in the allowed range")
	ErrBadLabel               = errors.New("identity: a token needs a label of 1 to 200 characters")
)

// execer is a pool or a transaction.
type execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// Deps is what New needs.
type Deps struct {
	Pool   *pgxpool.Pool
	Valkey *redis.Client
	Crypt  *crypt.Crypt
	Role   config.Role             // web may read the administrator flags; ingress has no grant on them
	Config func() *config.Snapshot // the current configuration, read on each use
	Log    *slog.Logger
	Now    func() time.Time // time.Now when nil; tests move it

	// Web only. Deployment gives the OIDC provider and the public URL; without an issuer, OIDC is off. Scans and
	// Canceller are what RecheckScans needs, built by main from records and queue. HTTP is the client for the
	// provider (a default with a timeout when nil).
	Deployment *config.Deployment
	Scans      Scans
	Canceller  Canceller
	HTTP       *http.Client
}

// Service is the identity module.
type Service struct {
	pool   *pgxpool.Pool
	vk     *redis.Client
	crypt  *crypt.Crypt
	role   config.Role
	cfg    func() *config.Snapshot
	log    *slog.Logger
	now    func() time.Time
	sleep  func(ctx context.Context, d time.Duration) error
	hashes chan struct{} // limits concurrent argon2id computations, each of which takes 64 MiB

	dep    *config.Deployment
	scans  Scans
	cancel Canceller
	http   *http.Client
	prov   providerCache
}

// maxHashes is the number of argon2id computations that may run at once in a pod.
const maxHashes = 4

// New returns a Service.
func New(d Deps) *Service {
	s := &Service{pool: d.Pool, vk: d.Valkey, crypt: d.Crypt, role: d.Role, cfg: d.Config, log: d.Log, now: d.Now,
		sleep: sleepCtx, hashes: make(chan struct{}, maxHashes),
		dep: d.Deployment, scans: d.Scans, cancel: d.Canceller, http: d.HTTP}
	if s.now == nil {
		s.now = time.Now
	}
	if s.http == nil {
		s.http = &http.Client{Timeout: 15 * time.Second}
	}
	if s.log == nil {
		s.log = slog.New(slog.DiscardHandler)
	}
	return s
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (s *Service) settings() config.Settings { return s.cfg().Settings }

// unavailable wraps a PostgreSQL or Valkey failure so that the caller answers 503, not 401. A cancelled context is
// returned as it is.
func unavailable(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return fmt.Errorf("%w: %w", ErrUnavailable, err)
}

func hashOf(b []byte) []byte { h := sha256.Sum256(b); return h[:] }

// randomText is n random bytes, Base64url without padding.
func randomText(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// isDefaultAdmin reports whether the user is the default administrator: the user admin with no OIDC issuer.
func isDefaultAdmin(username string, issuer *string) bool {
	return username == "admin" && issuer == nil
}

// pgNoRows reports whether err is the empty result of a single-row query.
func pgNoRows(err error) bool { return errors.Is(err, pgx.ErrNoRows) }

// normalUser is a username as it is kept in counters: lower-cased and at most 64 bytes.
func normalUser(name string) string {
	name = strings.ToLower(name)
	if len(name) > 64 {
		name = name[:64]
	}
	return name
}
