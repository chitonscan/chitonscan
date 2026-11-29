package obs

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Check is one readiness condition. It returns nil when the condition holds,
// otherwise an error whose text is one line saying what failed. It must not
// block: it reads state that a background task keeps up to date.
type Check struct {
	Name string
	Fn   func() error
}

// Health serves /healthz, /readyz, /status and /metrics. None needs
// authentication and none carries a secret.
type Health struct {
	Role      string
	Version   string
	StartedAt time.Time
	Registry  *prometheus.Registry

	mu     sync.RWMutex
	checks []Check
	status []func(map[string]any)
}

// NewHealth returns the endpoints for a process.
func NewHealth(role, version string, reg *prometheus.Registry) *Health {
	return &Health{Role: role, Version: version, StartedAt: time.Now().UTC(), Registry: reg}
}

// Ready adds a readiness condition.
func (h *Health) Ready(c Check) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.checks = append(h.checks, c)
}

// Status adds fields to the /status object. fill is called on each request.
func (h *Health) Status(fill func(map[string]any)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.status = append(h.status, fill)
}

// Routes are the endpoints every process serves, as the API document (api/openapi.yaml) lists them.
var Routes = []string{"GET /healthz", "GET /readyz", "GET /status", "GET /metrics"}

// Register adds the four endpoints to mux.
func (h *Health) Register(mux *http.ServeMux) {
	handlers := map[string]http.Handler{
		"GET /healthz": http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			fmt.Fprint(w, "ok")
		}),
		"GET /readyz":  http.HandlerFunc(h.ready),
		"GET /status":  http.HandlerFunc(h.statusHandler),
		"GET /metrics": promhttp.HandlerFor(h.Registry, promhttp.HandlerOpts{}),
	}
	for _, route := range Routes {
		mux.Handle(route, handlers[route])
	}
}

func (h *Health) ready(w http.ResponseWriter, _ *http.Request) {
	h.mu.RLock()
	checks := append([]Check(nil), h.checks...)
	h.mu.RUnlock()
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	for _, c := range checks {
		if err := c.Fn(); err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			fmt.Fprintf(w, "%s: %s", c.Name, firstLine(err.Error()))
			return
		}
	}
	fmt.Fprint(w, "ok")
}

func (h *Health) statusHandler(w http.ResponseWriter, _ *http.Request) {
	obj := map[string]any{"role": h.Role, "version": h.Version, "startedAt": h.StartedAt.Format(time.RFC3339)}
	h.mu.RLock()
	fills := append([]func(map[string]any){}, h.status...)
	h.mu.RUnlock()
	for _, f := range fills {
		f(obj)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(obj)
}

func firstLine(s string) string {
	for i, r := range s {
		if r == '\n' || r == '\r' {
			return s[:i]
		}
	}
	return s
}
