// Package mdcompat is the emulation of the MetaDefender Core REST API: a translation of its requests into the
// submissions the native API makes, and of the native results into its shapes. Nothing below it knows the dialect but
// the scan's via. It is mounted at /metadefender/ by frontdoor.Mount.
package mdcompat

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/identity"
	"github.com/chitonscan/chitonscan/internal/obs"
	"github.com/chitonscan/chitonscan/internal/problem"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/records"
)

// via is the label of what this package counts: the refusals of the emulation.
const via = "metadefender"

// unsupported is what MetaDefender answers an endpoint it does not have, and the emulation does not provide.
const unsupported404 = "Endpoint not supported by this server"

// Submission is what a POST /file asks for, as the native submission needs it: cmd/chitond turns it into one, with the
// via of the emulation, so that this package does not import frontdoor.
type Submission struct {
	// Name is the file's name, URL-decoded; Group the group asked for, or "".
	Name, Group string
	// Body is the upload, Length how long it is declared to be (-1 when it is not), and SetReadDeadline sets the
	// deadline for reading it. With DownloadFrom there is no Body.
	Body            io.Reader
	Length          int64
	SetReadDeadline func(time.Time) error
	// Passwords are the archive passwords, in the order they are tried.
	Passwords []string
	// CallbackURL is where the result is sent, or "".
	CallbackURL string
	// Metadata is the metadata header as it came, for cmd/chitond to have checked and kept, or "".
	Metadata string
	// Again is set on the second call for one upload (after a group that was hinted is refused): its metadata was
	// checked by the first, which has told of any drop.
	Again bool
	// DownloadFrom is the artefact's address, to be fetched by the end of ExpiresAt, or "".
	DownloadFrom string
	ExpiresAt    time.Time
}

// Status is what a status call has to say: whether the service is up, how many scans the queue has admitted (nil when
// that cannot be asked), and the signature version of the newest completed scan.
type Status struct {
	Up               bool
	Admitted         *int64
	SignatureVersion string
}

// Ingress is what the emulation asks of ingress, which cmd/chitond meets with frontdoor.
type Ingress interface {
	Submit(ctx context.Context, p identity.Principal, s Submission) (scanID string, err error)
	Result(ctx context.Context, p identity.Principal, scanID string) (*records.Scan, queue.Progress, error)
	Cancel(ctx context.Context, p identity.Principal, scanID string) error
	LatestBySHA256(ctx context.Context, p identity.Principal, sha256 string) (*records.Scan, error)
	Corrections(ctx context.Context, sha256 string) (records.Corrected, error)
	Authenticate(r *http.Request) (identity.Principal, error)
	Status(ctx context.Context) Status
}

type handler struct {
	in       Ingress
	settings func() config.Settings
}

// Handler serves the emulated endpoints, with their paths as MetaDefender Core has them: the caller mounts it under
// /metadefender/ with the prefix removed.
func Handler(in Ingress, settings func() config.Settings) http.Handler {
	h := &handler{in: in, settings: settings}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /file", h.route(true, h.upload))
	mux.HandleFunc("GET /file/{id}", h.route(false, h.result))
	mux.HandleFunc("POST /file/{id}/cancel", h.route(false, h.cancel))
	mux.HandleFunc("GET /hash/{hash}", h.route(false, h.hash))
	mux.HandleFunc("GET /version", h.route(false, h.version))
	mux.HandleFunc("GET /status", h.route(false, h.status))
	mux.HandleFunc("GET /stat/engines", h.route(false, h.engines))
	// Everything else, login and logout among it, is not provided, whatever its method.
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		h.refuse(w, problem.With(problem.NotFound, unsupported404), true)
	})
	return mux
}

type endpoint func(w http.ResponseWriter, r *http.Request, p identity.Principal) error

// route authenticates the request by its apikey, and answers what the endpoint returns. A refusal is counted when the
// request was a scan's (counted), and when it is a failed sign-in, whatever the endpoint.
func (h *handler) route(counted bool, fn endpoint) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, err := h.authenticate(r)
		if err == nil {
			err = fn(w, r, p)
		}
		if err != nil {
			h.refuse(w, err, counted || problem.Classify(err, 0).Status == http.StatusUnauthorized)
		}
	}
}

// authenticate is frontdoor's authentication of the key in the apikey header, as an Authorization: Bearer on a clone of
// the request that has no cookie: a session is never read, and a MetaDefender session id is no key.
func (h *handler) authenticate(r *http.Request) (identity.Principal, error) {
	c := r.Clone(r.Context())
	c.Header.Del("Cookie")
	c.Header.Del("Authorization")
	if key := r.Header.Get("apikey"); key != "" {
		c.Header.Set("Authorization", "Bearer "+key)
	}
	p, err := h.in.Authenticate(c)
	switch {
	case err != nil:
		return p, err
	case p.Kind == identity.KindSession:
		return p, problem.New(problem.InvalidCredentials)
	}
	return p, nil
}

// refuse writes an error as MetaDefender does, {"err": …}, with the native status, code and Retry-After, and counts it
// as frontdoor counts its own when it is counted.
func (h *handler) refuse(w http.ResponseWriter, err error, counted bool) {
	c := problem.Classify(err, config.RetryAfter)
	if c.Code == problem.Internal || c.Code == problem.DependencyUnavailable {
		slog.Error("mdcompat: request failed", "code", c.Code, "error", err)
	}
	if counted {
		obs.RequestsRefused.WithLabelValues(via, c.Code).Inc()
	}
	text := c.Detail
	if text == "" {
		text = strings.ReplaceAll(c.Code, "_", " ")
	}
	w.Header().Set("ChitonScan-Error", c.Code)
	if c.Retry {
		w.Header().Set("Retry-After", itoa(c.RetryAfter))
	}
	write(w, c.Status, map[string]string{"err": text})
}

func write(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// scanID is the scan a data_id names: the UUID with or without hyphens.
func scanID(r *http.Request) (string, error) {
	id, ok := parseID(r.PathValue("id"))
	if !ok {
		return "", problem.New(problem.NotFound)
	}
	return id, nil
}

var (
	plainID  = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)
	dashedID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

// parseID reads a scan id written without hyphens, as MetaDefender does, or with them, as the native API does, and
// returns it in the native form.
func parseID(s string) (string, bool) {
	switch {
	case dashedID.MatchString(s):
		return strings.ToLower(s), true
	case plainID.MatchString(s):
		s = strings.ToLower(s)
		return s[:8] + "-" + s[8:12] + "-" + s[12:16] + "-" + s[16:20] + "-" + s[20:], true
	}
	return "", false
}

func (h *handler) result(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	id, err := scanID(r)
	if err != nil {
		return err
	}
	row, progress, err := h.in.Result(r.Context(), p, id)
	if err != nil {
		return err
	}
	return h.send(w, row, progress)
}

func (h *handler) send(w http.ResponseWriter, row *records.Scan, progress queue.Progress) error {
	body, err := Render(row, progress, Options{PUAAllowed: h.settings().MetadefenderPUAAllowed})
	if err != nil {
		return err
	}
	write(w, http.StatusOK, json.RawMessage(body))
	return nil
}

func (h *handler) cancel(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	id, err := scanID(r)
	if err != nil {
		return err
	}
	if err := h.in.Cancel(r.Context(), p, id); err != nil {
		return err
	}
	write(w, http.StatusOK, map[string]string{dataID(id): "cancelled"})
	return nil
}

var sha256Pattern = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// hash answers a SHA-256 with the newest completed scan the caller can view. A hash that is not one, an MD5 or SHA-1
// among them, and one with no scan to view, is Not Found.
func (h *handler) hash(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	given := r.PathValue("hash")
	notFound := func() error {
		write(w, http.StatusNotFound, map[string]string{strings.ToUpper(given): "Not Found"})
		return nil
	}
	if !sha256Pattern.MatchString(given) {
		return notFound()
	}
	row, err := h.in.LatestBySHA256(r.Context(), p, strings.ToLower(given))
	if c := problem.Classify(err, 0); err != nil && c.Code == problem.NotFound {
		return notFound()
	} else if err != nil {
		return err
	}
	corrected, err := h.in.Corrections(r.Context(), strings.ToLower(given))
	if err != nil {
		return err
	}
	if row, err = recorded(row, corrected); err != nil {
		return err
	}
	return h.send(w, row, queue.Progress{})
}

func (h *handler) version(w http.ResponseWriter, _ *http.Request, _ identity.Principal) error {
	write(w, http.StatusOK, map[string]string{"product_id": "ChitonScan", "version": obs.Version()})
	return nil
}

func (h *handler) status(w http.ResponseWriter, r *http.Request, _ identity.Principal) error {
	s := h.in.Status(r.Context())
	out := map[string]any{"up": s.Up}
	if s.Admitted != nil {
		out["admitted"] = *s.Admitted
	}
	write(w, http.StatusOK, out)
	return nil
}

// engines is the one engine there is, ClamAV, at the signature version of the newest completed scan.
func (h *handler) engines(w http.ResponseWriter, r *http.Request, _ identity.Principal) error {
	s := h.in.Status(r.Context())
	write(w, http.StatusOK, []map[string]any{{
		"active": true, "eng_id": "clamav", "eng_name": engine, "eng_type": "Bundled engine", "engine_type": "av",
		"eng_ver": s.SignatureVersion, "state": "production",
	}})
	return nil
}
