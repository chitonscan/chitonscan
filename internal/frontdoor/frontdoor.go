// Package frontdoor is the ingress role: the /v1 API, admission, and receiving and storing uploads.
package frontdoor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"sync/atomic"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/identity"
	"github.com/chitonscan/chitonscan/internal/obs"
	"github.com/chitonscan/chitonscan/internal/problem"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/records"
	"github.com/chitonscan/chitonscan/internal/storage"
	"github.com/chitonscan/chitonscan/internal/store"
)

// Auth is identity.
type Auth interface {
	Authenticate(r *http.Request) (identity.Principal, error)
	CanSubmit(ctx context.Context, p identity.Principal, group string) (identity.Owner, error)
	CanView(ctx context.Context, p identity.Principal, scan identity.ScanRef) error
	IsSubmitter(p identity.Principal, scan identity.ScanRef) bool
	// ViewableGroups is the ids of the live groups where p may view scans.
	ViewableGroups(ctx context.Context, p identity.Principal) ([]string, error)
	// Offering is who storage locations are offered to for p: a user's username and group ids, or a group token's group.
	Offering(ctx context.Context, p identity.Principal) (username string, groupIDs []string, err error)
}

// Locations is storage: whether a caller may use a location, and the uploads written to a tag location.
type Locations interface {
	Check(location, name string, who storage.Subject) (config.Location, error)
	Store(ctx context.Context, loc config.Location, name, scanID string, body io.Reader, max int64) (
		storage.At, store.Hashes, error)
	Delete(ctx context.Context, at storage.At) error
}

// Queue is queue.Client.
type Queue interface {
	Reserve(ctx context.Context, r queue.Reservation) error
	Release(ctx context.Context, scanID string) error
	SetPhase(ctx context.Context, scanID string, ch queue.PhaseChange) error
	Cancel(ctx context.Context, scanID, reason string) error // shared with web
	Enqueue(ctx context.Context, t queue.Task) error
	StorePasswords(ctx context.Context, scanID string, passwords []string) error
	Subscribe(ctx context.Context, scanID string) (queue.Waiter, error)
	Job(ctx context.Context, scanID string) (*queue.Job, error)
	Progress(ctx context.Context, ids []string) (map[string]queue.Progress, error)
	AdmittedCount(ctx context.Context) (int64, error)
}

// Records is records.
type Records interface {
	Insert(ctx context.Context, s *records.Scan) error
	Delete(ctx context.Context, scanID string) error
	SetResume(ctx context.Context, scanID, callbackURL string) error
	SetStored(ctx context.Context, scanID string, at json.RawMessage) error
	Get(ctx context.Context, scanID string) (*records.Scan, error)
	LatestBySHA256(ctx context.Context, sha256, userID string, groupIDs []string) (*records.Scan, error)
	Corrections(ctx context.Context, sha256 string) (records.Corrected, error)
	LatestSignatureVersion(ctx context.Context) (string, error)
}

// Store is the working bucket.
type Store interface {
	Put(ctx context.Context, key string, r io.Reader, max int64) (store.Hashes, error)
	DeleteScan(ctx context.Context, scanID string, keepOriginal bool) error
}

// Addresses is netguard: whether an address may be used, before anything is fetched or sent.
type Addresses interface {
	CheckURL(raw string) (*url.URL, error) // netguard.ErrBadAddress or netguard.ErrHostNotAllowed
}

// unreadTimeout is how long a client has to send a body that nothing is waiting for.
const unreadTimeout = 10 * time.Second

// Deps is what New needs.
type Deps struct {
	Auth       Auth
	Queue      Queue
	Records    Records
	Store      Store
	Locations  Locations
	Addresses  Addresses
	Config     func() *config.Snapshot
	UploadsMax int // ingress.uploads_max
	// Outermost, if set, wraps the whole API, so it sees every request before anything else does.
	Outermost func(http.Handler) http.Handler
	Log       *slog.Logger
}

// Server serves the /v1 API.
type Server struct {
	Deps
	uploads chan struct{} // a token for each upload being received
	mux     *http.ServeMux
	handler http.Handler

	uploadTimeout, unreadTimeout, stopDelay, drainTimeout time.Duration

	stopping atomic.Bool
	// stop ends when the server stops listening, and drained drain_timeout later.
	stop, drained         context.Context
	endWaits, endRequests context.CancelFunc
}

// New returns a Server.
func New(d Deps) *Server {
	if d.Log == nil {
		d.Log = slog.New(slog.DiscardHandler)
	}
	s := &Server{
		Deps:          d,
		uploads:       make(chan struct{}, max(d.UploadsMax, 1)),
		uploadTimeout: config.UploadTimeout,
		unreadTimeout: unreadTimeout,
		stopDelay:     config.StopDelay,
		drainTimeout:  config.DrainTimeout,
	}
	s.stop, s.endWaits = context.WithCancel(context.Background())       //nolint:gosec // G118: serve calls it
	s.drained, s.endRequests = context.WithCancel(context.Background()) //nolint:gosec // G118: serve calls it
	s.handler = s.routes()
	if d.Outermost != nil {
		s.handler = d.Outermost(s.handler)
	}
	return s
}

// Handler is the API, for the tests and for Run.
func (s *Server) Handler() http.Handler { return s.handler }

// Ready is nil until the server is told to stop.
func (s *Server) Ready() error {
	if s.stopping.Load() {
		return errors.New("stopping")
	}
	return nil
}

// handlerFunc answers a request, or returns why it is refused.
type handlerFunc func(w http.ResponseWriter, r *http.Request, p identity.Principal) error

func (s *Server) routes() http.Handler {
	protect := http.NewCrossOriginProtection()
	mux := http.NewServeMux()
	s.mux = mux
	// Every request: the cross-site check for a session's, then authentication, then the route's own handler.
	handle := func(pattern string, upload bool, h handlerFunc) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if !upload {
				// A stopping server gives such a request drain_timeout; an upload runs on until the pod is killed.
				ctx, cancel := context.WithCancel(r.Context())
				defer cancel()
				defer context.AfterFunc(s.drained, cancel)()
				r = r.WithContext(ctx)
				s.limitUnread(w)
			}
			via := viaOf(r)
			err := func() error {
				if byCookie(r) {
					if err := protect.Check(r); err != nil {
						return problem.New(problem.CSRF)
					}
				}
				p, err := s.authenticate(r)
				if err != nil {
					return err
				}
				return h(w, r, p)
			}()
			if err == nil {
				return
			}
			s.limitUnread(w)
			code := problem.Write(w, err, config.RetryAfter)
			if upload {
				obs.RequestsRefused.WithLabelValues(via, code).Inc()
			} else if pattern == "POST /v1/webhook" {
				obs.RequestsRefused.WithLabelValues(viaWebhook, code).Inc()
			}
			if code == problem.Internal || code == problem.DependencyUnavailable {
				s.Log.Error("frontdoor: request failed", "method", r.Method, "route", pattern, "code", code, "error", err)
			}
		})
	}
	handle("POST /v1/scans", true, s.submit)
	handle("POST /v1/webhook", false, s.webhook)
	handle("GET /v1/scans/{id}", false, s.get)
	handle("POST /v1/scans/{id}/password", false, s.password)
	handle("POST /v1/scans/{id}/cancel", false, s.cancelScan)
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		problem.Write(w, problem.New(problem.NotFound), config.RetryAfter)
	})
	return mux
}

// limitUnread bounds the reading of what is left of a body: the server reads it before it answers, and with no
// ReadTimeout a client could otherwise hold the connection, with no credentials, by not sending it.
func (s *Server) limitUnread(w http.ResponseWriter) {
	// A writer with no connection has no deadline to set.
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(s.unreadTimeout))
}

// byCookie reports a request that a browser would send by itself: one with the session cookie and no token.
func byCookie(r *http.Request) bool {
	if r.Header.Get("Authorization") != "" {
		return false
	}
	_, err := r.Cookie(identity.CookieName)
	return err == nil
}

// How a scan was requested.
const (
	viaAPI     = "api"
	viaUI      = "ui"
	viaWebhook = "webhook"
)

func viaOf(r *http.Request) string {
	if byCookie(r) {
		return viaUI
	}
	return viaAPI
}

// authenticate says who the request is, refusing a session that has a sign-in step still to finish.
func (s *Server) authenticate(r *http.Request) (identity.Principal, error) {
	p, err := s.Auth.Authenticate(r)
	switch {
	case errors.Is(err, identity.ErrInvalidCredentials):
		if r.Header.Get("Authorization") == "" && !byCookie(r) {
			return p, problem.New(problem.MissingCredentials)
		}
		return p, problem.New(problem.InvalidCredentials)
	case err != nil:
		return p, problem.Down(problem.DepDatabase, err)
	case p.PasswordChange:
		return p, problem.New(problem.PasswordChangeRequired)
	case p.MFAPending:
		return p, problem.New(problem.MFARequired)
	}
	return p, nil
}

// Run serves the API on addr over TLS until ctx ends, and then stops as the system design describes: unready for
// stop_delay, then taking no new requests, ending synchronous waits at once and other requests after drain_timeout,
// while uploads run on.
func (s *Server) Run(ctx context.Context, addr, certFile, keyFile string) error {
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("frontdoor: listening on %s: %w", addr, err)
	}
	srv := s.server()
	srv.TLSConfig = obs.TLSConfig(certFile, keyFile)
	return s.serve(ctx, srv, func() error { return srv.ServeTLS(ln, "", "") })
}

func (s *Server) server() *http.Server {
	return &http.Server{
		Handler: s.handler,
		// No ReadTimeout: an upload may take upload_timeout, which is set on each.
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          slog.NewLogLogger(s.Log.Handler(), slog.LevelWarn),
	}
}

func (s *Server) serve(ctx context.Context, srv *http.Server, listen func() error) error {
	done := make(chan error, 1)
	go func() { done <- listen() }()
	select {
	case err := <-done:
		return fmt.Errorf("frontdoor: serving: %w", err)
	case <-ctx.Done():
	}
	s.stopping.Store(true)
	time.Sleep(s.stopDelay)
	s.endWaits()
	timer := time.AfterFunc(s.drainTimeout, s.endRequests)
	defer timer.Stop()
	// No deadline: uploads have until the pod's grace ends, when the process is killed.
	if err := srv.Shutdown(context.WithoutCancel(ctx)); err != nil {
		return fmt.Errorf("frontdoor: shutting down: %w", err)
	}
	if err := <-done; !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("frontdoor: serving: %w", err)
	}
	return nil
}
