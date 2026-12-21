package obs

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Server is the health server on :9090: /healthz, /readyz, /status and /metrics, over TLS.
type Server struct {
	role, certFile, keyFile string
	log                     *slog.Logger
	addr                    string

	mu       sync.Mutex
	ready    func() error
	status   map[string]func() any
	stopping atomic.Bool
}

// NewServer returns the health server for role, with the certificate and key in certFile and keyFile.
func NewServer(role, certFile, keyFile string, log *slog.Logger) *Server {
	return &Server{
		role:     role,
		certFile: certFile,
		keyFile:  keyFile,
		log:      log,
		addr:     ":9090",
		status:   map[string]func() any{},
	}
}

// SetReady sets the function /readyz asks; a nil error means ready. Until it is set, /readyz answers 503.
func (s *Server) SetReady(fn func() error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ready = fn
}

// AddStatus adds a section to /status: the key name, whose value is the JSON of fn's result.
func (s *Server) AddStatus(name string, fn func() any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status[name] = fn
}

// Run serves on :9090 with TLS until ctx ends, then shuts the server down; /readyz answers 503 from then on.
func (s *Server) Run(ctx context.Context) error {
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", s.addr)
	if err != nil {
		return fmt.Errorf("obs: listening on %s: %w", s.addr, err)
	}
	srv := &http.Server{
		Handler:           s.handler(),
		TLSConfig:         TLSConfig(s.certFile, s.keyFile),
		ReadHeaderTimeout: 10 * time.Second,
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
	}
	done := make(chan error, 1)
	go func() { done <- srv.ServeTLS(ln, "", "") }()
	select {
	case err := <-done:
		return fmt.Errorf("obs: serving %s: %w", s.addr, err)
	case <-ctx.Done():
	}
	s.stopping.Store(true)
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("obs: shutting down: %w", err)
	}
	if err := <-done; !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("obs: serving %s: %w", s.addr, err)
	}
	return nil
}

func (s *Server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("GET /readyz", s.readyz)
	mux.HandleFunc("GET /status", s.statusz)
	mux.Handle("GET /metrics", promhttp.HandlerFor(Registry, promhttp.HandlerOpts{}))
	return mux
}

func (s *Server) readyz(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	fn := s.ready
	s.mu.Unlock()
	var err error
	switch {
	case s.stopping.Load():
		err = errors.New("stopping")
	case fn == nil:
		err = errors.New("no ready check set")
	default:
		err = fn()
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Server) statusz(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	sections := maps.Clone(s.status)
	s.mu.Unlock()
	body := map[string]any{"role": s.role, "version": Version(), "dependencies": dependencyStates()}
	for name, fn := range sections {
		body[name] = fn()
	}
	b, err := json.Marshal(body)
	if err != nil {
		s.log.Error("obs: encoding /status", "err", err)
		http.Error(w, "encoding the status failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(b)
}

// Version is the version of the running binary: the value the build gave the package variable version, with
// -ldflags "-X github.com/chitonscan/chitonscan/internal/obs.version=…", or "(devel)" when it gave none, or an empty
// one.
func Version() string {
	if version == "" {
		return "(devel)"
	}
	return version
}

// version is set at build time from the output of git describe; see deploy/version.sh.
var version string

// TLSConfig reads the certificate and key on each handshake, so a renewed certificate is used from the next connection.
// The role's own server uses it too.
func TLSConfig(certFile, keyFile string) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			c, err := tls.LoadX509KeyPair(certFile, keyFile)
			if err != nil {
				return nil, fmt.Errorf("obs: loading the TLS certificate: %w", err)
			}
			return &c, nil
		},
	}
}
