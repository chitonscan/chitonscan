package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/crypt"
	"github.com/chitonscan/chitonscan/internal/identity"
	"github.com/chitonscan/chitonscan/internal/obs"
	"github.com/chitonscan/chitonscan/internal/problem"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/records"
)

// Identity is identity.Service, as far as web calls it.
type Identity interface {
	Authenticate(r *http.Request) (identity.Principal, error)
	SessionValid(r *http.Request) (identity.Principal, error)
	CanView(ctx context.Context, p identity.Principal, scan identity.ScanRef) error
	IsSubmitter(p identity.Principal, scan identity.ScanRef) bool
	CanAct(p identity.Principal, scan identity.ScanRef) bool
	ScanGroups(ctx context.Context, p identity.Principal) ([]identity.ScanGroup, error)
	OfferingOf(ctx context.Context, userID string) (username string, groupIDs []string, err error)
	Administers(ctx context.Context, p identity.Principal, groupID string) (bool, error)

	SignInOptions(ctx context.Context) (oidc, local bool, err error)
	SignInLocal(ctx context.Context, username, password, source string) (identity.Session, error)
	VerifyMFA(ctx context.Context, cookie, code, source string) error
	SignOut(ctx context.Context, cookie string) error
	OIDCStart(w http.ResponseWriter, r *http.Request)
	OIDCCallback(w http.ResponseWriter, r *http.Request)

	Me(ctx context.Context, p identity.Principal) (identity.Me, error)
	SetPassword(ctx context.Context, userID, old, newPassword, source string) error
	EnrolTOTP(ctx context.Context, userID string) (secret, uri string, err error)
	ConfirmTOTP(ctx context.Context, userID, cookie, code string) ([]string, error)
	RemoveTOTP(ctx context.Context, p identity.Principal) error
	ListSessions(ctx context.Context, p identity.Principal, cookie string) ([]identity.SessionRow, error)
	RevokeSession(ctx context.Context, p identity.Principal, id string) error
	RevokeOtherSessions(ctx context.Context, p identity.Principal, cookie string, source identity.Actor) error
	ViewableGroups(ctx context.Context, p identity.Principal) ([]string, error)
	Offering(ctx context.Context, p identity.Principal) (username string, groupIDs []string, err error)

	ListTokens(ctx context.Context, p identity.Principal) ([]identity.TokenRow, error)
	CreatePersonalToken(ctx context.Context, userID, label string, expires time.Time) (value, secret string, err error)
	CreateGroupToken(ctx context.Context, by identity.Actor, groupID, label string, expires time.Time,
		permission string) (value, secret string, err error)
	RevokeToken(ctx context.Context, by identity.Actor, tokenID string) error

	ListUsers(ctx context.Context, p identity.Principal, prefix, after string, limit int) ([]identity.UserRow, error)
	GetUser(ctx context.Context, p identity.Principal, id string) (identity.UserRow, error)
	ListGroups(ctx context.Context, p identity.Principal) ([]identity.GroupRow, error)
	ListMembers(ctx context.Context, p identity.Principal, groupID string) ([]identity.MemberRow, error)
	ListAllTokens(ctx context.Context, p identity.Principal, groupID, userID, after string,
		limit int) ([]identity.TokenRow, error)
	CreateUser(ctx context.Context, by identity.Actor, u identity.NewUser) (id, password string, err error)
	SetDisabled(ctx context.Context, by identity.Actor, userID string, disabled bool) error
	DeleteUser(ctx context.Context, by identity.Actor, userID string) error
	SetFlags(ctx context.Context, by identity.Actor, userID string, isAdmin, isAccountAdmin bool) error
	ResetPassword(ctx context.Context, by identity.Actor, userID string) (password string, err error)
	ResetMFA(ctx context.Context, by identity.Actor, userID string) error
	CreateGroup(ctx context.Context, by identity.Actor, name string) (id string, err error)
	SetMembersMustAssign(ctx context.Context, by identity.Actor, groupID string, v bool) error
	RetireGroup(ctx context.Context, by identity.Actor, groupID string) error
	SetMembership(ctx context.Context, by identity.Actor, userID, groupID, permission string) error
	RemoveMembership(ctx context.Context, by identity.Actor, userID, groupID string) error
	SetDefaultGroup(ctx context.Context, by identity.Actor, userID, groupID string) error
	RemoveUnmapped(ctx context.Context, tx pgx.Tx, by identity.Actor) (int, error)

	Bootstrap(ctx context.Context, passwordFile string) error
	RefreshGrants(ctx context.Context) error
	RecheckScans(ctx context.Context) error
}

// Queue is queue.Client.
type Queue interface {
	Cancel(ctx context.Context, scanID, reason string) error
	Requeue(ctx context.Context, t queue.Task) error
	Progress(ctx context.Context, ids []string) (map[string]queue.Progress, error)
	Workers(ctx context.Context) ([]queue.Heartbeat, error)
	Stats(ctx context.Context) ([]queue.QueueStats, error)
}

// Records is records.Store, as far as web calls it.
type Records interface {
	Get(ctx context.Context, id string) (*records.Scan, error)
	List(ctx context.Context, q records.ListQuery) ([]records.Scan, error)
	Events(ctx context.Context, id string) ([]records.Event, error)
	ClaimHeld(ctx context.Context, id string, record func(pgx.Tx) error) (bool, error)
	Unclaim(ctx context.Context, id string) error
	Correct(ctx context.Context, id string, c records.Correction, record func(pgx.Tx) error) (claimed bool, err error)
	ClaimDelete(ctx context.Context, id string, record func(pgx.Tx) error) (claimed bool, err error)
	AbandonChange(ctx context.Context, id, reason string) error
	SharesFile(ctx context.Context, id, sha256 string, storedAt json.RawMessage) (bool, error)
	Corrections(ctx context.Context, sha256 string) (records.Corrected, error)
}

// Deps is what New needs.
type Deps struct {
	Identity   Identity
	Queue      Queue
	Records    Records
	Pool       *pgxpool.Pool
	Valkey     *redis.Client // the one subscription for live events
	Crypt      *crypt.Crypt
	Locations  Locations
	Deployment *config.Deployment
	Config     func() *config.Snapshot
	StatusHTTP *http.Client // reads the other pods' /status; nil when neither URL is set
	Log        *slog.Logger
	Now        func() time.Time // time.Now when nil; tests move it
}

// Server serves the sign-in and the UI API, and the single-page application.
type Server struct {
	Deps
	handler   http.Handler
	events    *hub
	status    *statusReader
	stopping  chan struct{}
	keepalive time.Duration // keepaliveEvery; tests make it short
}

// New returns a Server.
func New(d Deps) *Server {
	if d.Log == nil {
		d.Log = slog.New(slog.DiscardHandler)
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	s := &Server{Deps: d, stopping: make(chan struct{}), keepalive: keepaliveEvery}
	s.events = newHub(d.Valkey, d.Log)
	s.status = newStatusReader(d.StatusHTTP, d.Deployment, d.Now)
	s.handler = s.routes()
	return s
}

// Handler is the whole server, for the tests and for Run.
func (s *Server) Handler() http.Handler { return s.handler }

// Run serves on addr over TLS until ctx ends.
func (s *Server) Run(ctx context.Context, addr, certFile, keyFile string) error {
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("web: listening on %s: %w", addr, err)
	}
	srv := &http.Server{
		Handler:           s.handler,
		TLSConfig:         obs.TLSConfig(certFile, keyFile),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          slog.NewLogLogger(s.Log.Handler(), slog.LevelWarn),
	}
	done := make(chan error, 1)
	go func() { done <- srv.ServeTLS(ln, "", "") }()
	select {
	case err := <-done:
		return fmt.Errorf("web: serving: %w", err)
	case <-ctx.Done():
	}
	// Event streams and other open requests end now, so that Shutdown does not wait for them.
	close(s.stopping)
	shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdown); err != nil {
		return fmt.Errorf("web: shutting down: %w", err)
	}
	if err := <-done; !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("web: serving: %w", err)
	}
	return nil
}

// Subscribe keeps the one Valkey subscription the live events come from until ctx ends.
func (s *Server) Subscribe(ctx context.Context) error { return s.events.run(ctx) }

// Ready is nil unless the server is stopping.
func (s *Server) Ready() error {
	select {
	case <-s.stopping:
		return errors.New("stopping")
	default:
		return nil
	}
}

// handlerFunc answers a request, or returns why it is refused.
type handlerFunc func(w http.ResponseWriter, r *http.Request, p identity.Principal) error

// What a route needs of the caller.
type need int

const (
	needSession      need = iota // any complete session
	needAdmin                    // is_admin
	needAccountAdmin             // is_account_admin
	needEitherAdmin              // either flag
	needPending                  // a session that owes its second factor
	needPassword                 // a session that owes a password change, or a complete one
	needAnyone                   // no session: sign-in
)

func (s *Server) routes() http.Handler {
	protect := http.NewCrossOriginProtection()
	protect.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		problem.Write(w, problem.New(problem.CSRF), config.RetryAfter)
	}))
	mux := http.NewServeMux()
	handle := func(pattern string, n need, h handlerFunc) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			err := func() error {
				if n == needAnyone {
					return h(w, r, identity.Principal{})
				}
				p, err := s.authorise(r, n)
				if err != nil {
					return err
				}
				return h(w, r, p)
			}()
			if err != nil {
				code := problem.Write(w, err, config.RetryAfter)
				if code == problem.Internal || code == problem.DependencyUnavailable {
					s.Log.Warn("web: request failed", "path", r.URL.Path, "code", code, "error", err)
				}
			}
		})
	}
	s.signInRoutes(handle)
	s.selfRoutes(handle)
	s.scanRoutes(handle)
	s.storageRoutes(handle)
	s.tokenRoutes(handle)
	s.opsRoutes(handle)
	s.adminRoutes(handle)
	s.configRoutes(handle)
	mux.HandleFunc("/ui/api/", func(w http.ResponseWriter, _ *http.Request) {
		problem.Write(w, problem.New(problem.NotFound), config.RetryAfter)
	})
	mux.HandleFunc("/auth/", func(w http.ResponseWriter, _ *http.Request) {
		problem.Write(w, problem.New(problem.NotFound), config.RetryAfter)
	})
	mux.Handle("/", s.spa())
	// Every request: the client address, the headers, then the cross-site check for the API.
	return withClientAddr(s.Deployment, securityHeaders(protect.Handler(mux)))
}
