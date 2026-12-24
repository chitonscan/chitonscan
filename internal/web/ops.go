package web

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/identity"
	"github.com/chitonscan/chitonscan/internal/problem"
	"github.com/chitonscan/chitonscan/internal/queue"
)

// statusCache is how long a read of another pod's /status is kept, and statusTimeout how long one may take.
const (
	statusCache   = 5 * time.Second
	statusTimeout = 3 * time.Second
	statusMax     = 1 << 20
)

// statusReader reads the other pods' /status, with one cache shared by every request. Its client trusts the cluster
// issuer's CA (tls.ca_file) and does not go through netguard: these are cluster addresses by design, which netguard
// always refuses, and the client is used for nothing else.
type statusReader struct {
	client *http.Client
	urls   map[string]string // "ingress", "worker"
	now    func() time.Time

	mu    sync.Mutex
	cache map[string]cachedSample
}

type cachedSample struct {
	at     time.Time
	sample StatusSample
}

func newStatusReader(client *http.Client, dep *config.Deployment, now func() time.Time) *statusReader {
	r := &statusReader{client: client, urls: map[string]string{}, now: now, cache: map[string]cachedSample{}}
	if dep != nil {
		r.urls["ingress"], r.urls["worker"] = dep.Web.IngressStatusURL, dep.Web.WorkerStatusURL
	}
	return r
}

// sample is the named part's /status: not configured when its URL is unset, and an error shown as one.
func (r *statusReader) sample(ctx context.Context, name string) StatusSample {
	raw := r.urls[name]
	if raw == "" || r.client == nil {
		return StatusSample{Configured: false}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if c, ok := r.cache[name]; ok && r.now().Sub(c.at) < statusCache {
		return c.sample
	}
	out := StatusSample{Configured: true}
	status, err := r.fetch(ctx, raw)
	if err != nil {
		reachable, msg := false, err.Error()
		out.Reachable, out.Error = &reachable, &msg
	} else {
		reachable := true
		out.Reachable, out.Status = &reachable, &status
	}
	r.cache[name] = cachedSample{at: r.now(), sample: out}
	return out
}

func (r *statusReader) fetch(ctx context.Context, raw string) (map[string]any, error) {
	ctx, cancel := context.WithTimeout(ctx, statusTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, errors.New("the status URL is not valid")
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, errors.New("the status could not be read")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("the status answered " + resp.Status)
	}
	var m map[string]any
	if err := json.NewDecoder(io.LimitReader(resp.Body, statusMax)).Decode(&m); err != nil {
		return nil, errors.New("the status is not JSON")
	}
	return m, nil
}

// opsGroups is every group, for the names and the filter of an administrator's scan list.
func (s *Server) opsGroups(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	groups, err := s.Identity.ScanGroups(r.Context(), p)
	if err != nil {
		return fromIdentity(err)
	}
	out := make([]ScanGroup, 0, len(groups))
	for _, g := range groups {
		out = append(out, ScanGroup{Id: g.ID, Name: g.Name, Retired: g.Retired})
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

func (s *Server) opsRoutes(handle routeFunc) {
	handle("GET /ui/api/ops/groups", needAdmin, s.opsGroups)
	handle("GET /ui/api/ops/queue", needAdmin, s.opsQueue)
	handle("GET /ui/api/ops/workers", needAdmin, s.opsWorkers)
	handle("GET /ui/api/ops/signatures", needAdmin, s.opsSignatures)
}

func (s *Server) opsQueue(w http.ResponseWriter, r *http.Request, _ identity.Principal) error {
	stats, err := s.Queue.Stats(r.Context())
	if err != nil {
		return problem.Down(problem.DepValkey, err)
	}
	out := OpsQueue{Queues: make([]QueueFigures, 0, len(stats)), Ingress: s.status.sample(r.Context(), "ingress")}
	for _, q := range stats {
		out.Queues = append(out.Queues, QueueFigures{Queue: q.Queue, Pending: q.Pending, Active: q.Active,
			Scheduled: q.Scheduled, Retry: q.Retry, Archived: q.Archived, LatencySeconds: float32(q.Latency.Seconds())})
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

func (s *Server) opsWorkers(w http.ResponseWriter, r *http.Request, _ identity.Principal) error {
	beats, err := s.Queue.Workers(r.Context())
	if err != nil {
		return problem.Down(problem.DepValkey, err)
	}
	slices.SortFunc(beats, func(a, b queue.Heartbeat) int { return strings.Compare(a.Pod, b.Pod) })
	out := OpsWorkers{Workers: make([]Worker, 0, len(beats)), Sample: s.status.sample(r.Context(), "worker")}
	for _, b := range beats {
		out.Workers = append(out.Workers, Worker{Pod: b.Pod, Slots: b.Slots, Busy: b.Busy,
			SignatureVersion: b.SignatureVersion,
			Profile:          b.Profile, LoadedAt: b.LoadedAt, Seen: b.Seen})
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

// opsSignatures is each signature version in use, how many pods run it and when the oldest of them loaded it.
func (s *Server) opsSignatures(w http.ResponseWriter, r *http.Request, _ identity.Principal) error {
	beats, err := s.Queue.Workers(r.Context())
	if err != nil {
		return problem.Down(problem.DepValkey, err)
	}
	byVersion := map[string]*SignatureVersion{}
	for _, b := range beats {
		v := byVersion[b.SignatureVersion]
		if v == nil {
			v = &SignatureVersion{Version: b.SignatureVersion, OldestLoadedAt: b.LoadedAt}
			byVersion[b.SignatureVersion] = v
		}
		v.Pods++
		if b.LoadedAt.Before(v.OldestLoadedAt) {
			v.OldestLoadedAt = b.LoadedAt
		}
	}
	out := make([]SignatureVersion, 0, len(byVersion))
	for _, v := range byVersion {
		out = append(out, *v)
	}
	slices.SortFunc(out, func(a, b SignatureVersion) int { return strings.Compare(a.Version, b.Version) })
	writeJSON(w, http.StatusOK, out)
	return nil
}
