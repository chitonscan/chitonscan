// Package frontdoor is the webhook endpoint of ingress: body cap,
// authentication, parsing, validation, options, sealing, admission and the
// replies. The behaviour is specified in the low-level pages "Wire formats" and
// "Ingress and worker processes".
package frontdoor

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/netguard"
	"github.com/chitonscan/chitonscan/internal/obs"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/seal"
)

// WebhookPath is where jobs are posted.
const WebhookPath = "/v1/webhook"

// WebhookRoute is the webhook as the mux and the API document name it.
const WebhookRoute = "POST " + WebhookPath

// SignatureHeader carries the authentication of the body. The name is the
// existing protocol's.
const SignatureHeader = "X-Entrepot-Signature"

// The replies' texts. A 400 reason is also the value of the rejection metric's
// reason label, with the spaces made underscores, except that "incomplete scan job" is `incomplete`.
const (
	reasonBadJSON    = "bad json"
	reasonIncomplete = "incomplete scan job"
	reasonBadAddress = "bad address"
	reasonHost       = "host not allowed"
	reasonExpired    = "expired"
	reasonBadExpiry  = "bad expiry"
	reasonBadOption  = "bad option"
)

var metricReason = map[string]string{
	reasonBadJSON: "bad_json", reasonIncomplete: "incomplete", reasonBadAddress: "bad_address", reasonHost: "host_not_allowed",
	reasonExpired: "expired", reasonBadExpiry: "bad_expiry", reasonBadOption: "bad_option",
	"bad signature": "bad_signature", "too large": "too_large",
}

// Queue is the queue as ingress uses it.
type Queue interface {
	queue.Queue
	Ping(ctx context.Context) error
	Depths(ctx context.Context) ([]queue.LaneDepth, error)
	BundleDepths(ctx context.Context) ([]queue.LaneDepth, error)
	Running(ctx context.Context) (int, error)
	ConsumerUnfinished(ctx context.Context, consumer string) (int64, error)
	MemoryUse(ctx context.Context) (used, maxmemory int64, err error)
	// WorkerScratch counts the workers that report and those of them that are scratch-low.
	WorkerScratch(ctx context.Context) (reporting, low int, err error)
	WaitReplica(ctx context.Context, n int, timeout time.Duration) (int64, error)
}

// Deps is what the front door needs.
type Deps struct {
	Cfg     *config.Config
	Queue   Queue
	Sealer  seal.Sealer
	Metrics *obs.Metrics
	Log     *slog.Logger
	// Now is the process clock, used for the credential's expiry. Nil means time.Now.
	Now func() time.Time
	// Pod is this replica's name, under which it records its request rate.
	Pod string
}

// RateStore records each ingress replica's request rate and adds them up, so that any replica can report the total.
type RateStore interface {
	SetIngressRate(ctx context.Context, pod string, perSecond float64) error
	IngressRates(ctx context.Context) (perSecond float64, replicas int, err error)
}

// Front is the webhook endpoint.
type Front struct {
	Deps
	in      config.Ingress
	lanes   map[string]bool
	memOver atomic.Bool
	// scratchOver is set when every worker that reports was scratch-low in two samples in a row; scratchLast is
	// whether the sample before was such a one.
	scratchOver atomic.Bool
	scratchLast atomic.Bool
	lastPing    atomic.Int64 // Unix nanoseconds of the last answered ping
	stopping    atomic.Bool
	pingUp      atomic.Bool
	pingSeen    atomic.Bool
	unauth      atomic.Int64 // unauthenticated rejections so far, for log sampling
	qstat       atomic.Pointer[queueStat]

	requests atomic.Int64            // webhook requests so far, whatever their reply
	window   [3]int64                // requests in each of the last three 5-second steps; only Run touches it
	lastReqs int64                   // the count at the last step; only Run touches it
	ingStat  atomic.Pointer[ingStat] // the replicas' total, as the last step read it
}

// ingStat is every ingress replica's requests per second together, and how many replicas reported.
type ingStat struct {
	perSecond float64
	replicas  int
}

// queueStat is the queue's figures as the last sample read them, which /status serves: the jobs
// waiting (queued and delayed), the bundle jobs waiting, the jobs running, and the age of the oldest
// job waiting to be taken. The autoscaler reads demand, their sum, and the age.
type queueStat struct {
	waiting, bundlesWaiting, running, unpack, unpackWaiting int
	oldest                                                  float64
}

// New prepares the front door. Its Cfg must be an ingress configuration.
func New(d Deps) *Front {
	if d.Now == nil {
		d.Now = time.Now
	}
	f := &Front{Deps: d, in: d.Cfg.Ingress, lanes: map[string]bool{}}
	for _, l := range d.Cfg.Lanes {
		f.lanes[l.Name] = true
	}
	d.Metrics.QueueLimit.Set(float64(f.in.QueueLimit))
	return f
}

// Register adds the webhook to mux, and the front door's readiness and the
// health endpoints to h.
func (f *Front) Register(mux *http.ServeMux, h *obs.Health) {
	mux.HandleFunc(WebhookRoute, f.webhook)
	h.Ready(obs.Check{Name: "ingress", Fn: f.Ready})
	h.Status(func(o map[string]any) {
		st := f.qstat.Load()
		if st == nil {
			st = &queueStat{}
		}
		o["queue"] = map[string]any{
			"waiting": st.waiting, "bundlesWaiting": st.bundlesWaiting, "running": st.running, "unpackWaiting": st.unpackWaiting, "unpackDemand": st.unpack,
			"demand": st.waiting + st.bundlesWaiting + st.running, "oldestWaitSeconds": st.oldest, "limit": f.in.QueueLimit,
		}
		ing := f.ingStat.Load()
		if ing == nil {
			ing = &ingStat{}
		}
		o["ingress"] = map[string]any{"replicas": ing.replicas, "requestsPerSecond": ing.perSecond}
	})
}

// Ready is true while Valkey answered a ping in the last 5 seconds and the
// process is not stopping.
func (f *Front) Ready() error {
	switch {
	case f.stopping.Load():
		return errors.New("stopping")
	case time.Since(time.Unix(0, f.lastPing.Load())) > 5*time.Second:
		return errors.New("valkey is not answering")
	}
	return nil
}

// Stop makes the front door report not ready, so the Service sends it no new requests.
func (f *Front) Stop() { f.stopping.Store(true) }

func (f *Front) event(level slog.Level, event string, args ...any) {
	obs.Event(context.Background(), f.Log, level, event, args...)
}

// reject answers a job that is refused before admission.
func (f *Front) reject(w http.ResponseWriter, code int, text string, args ...any) {
	label := metricReason[text]
	f.Metrics.JobsRejected.WithLabelValues(label).Inc()
	// A flood of unauthenticated requests would be a flood of log lines: log the
	// first 10, then one in 100; the counter above counts them all.
	if code != http.StatusUnauthorized || f.sampleUnauth() {
		f.event(slog.LevelWarn, obs.EventJobRejected, append([]any{"reason", label}, args...)...)
	}
	http.Error(w, text, code)
}

// sampleUnauth reports whether this unauthenticated rejection is to be logged.
func (f *Front) sampleUnauth() bool {
	n := f.unauth.Add(1)
	return n <= 10 || n%100 == 0
}

type component struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Version string `json:"version"`
	Format  string `json:"format"`
}

// body is the job. A field of the wrong type is a bad json, which json does for us.
type body struct {
	Type        string     `json:"type"`
	Scanner     string     `json:"scanner"`
	JobID       string     `json:"jobId"`
	Repository  string     `json:"repository"`
	Target      string     `json:"target"`
	Component   *component `json:"component"`
	ArtifactURL string     `json:"artifactUrl"`
	ArtefactURL string     `json:"artefactUrl"`
	CallbackURL string     `json:"callbackUrl"`
	Token       string     `json:"token"`
	ExpiresAt   string     `json:"expiresAt"`
}

// Options are the per-scanner options of the address a job was posted to.
type Options struct {
	Archives string
	OnLimit  string
	Lane     string
	Heavy    string
	// Groups and User label the scan for the dashboard. They are not scanner options and are not in Canonical.
	Groups []string
	User   string
}

var optionValues = map[string][]string{
	"archives": {"open", "skip"},
	"onlimit":  {"warn", "fail", "ignore"},
	"heavy":    {"auto", "always", "never"},
}

// ParseOptions reads the query of the request line. An unknown parameter or
// value, a repeated parameter, or an unknown lane is an error. `group` may be
// given up to 8 times, each a different name.
func (f *Front) ParseOptions(q url.Values) (Options, bool) {
	var o Options
	for k, vs := range q {
		if k == "group" {
			if len(vs) > config.MaxGroups {
				return o, false
			}
			seen := map[string]bool{}
			for _, g := range vs {
				if !config.GroupName.MatchString(g) || seen[g] {
					return o, false
				}
				seen[g] = true
			}
			o.Groups = vs
			continue
		}
		if len(vs) != 1 {
			return o, false
		}
		v := vs[0]
		switch k {
		case "lane":
			if !f.lanes[v] {
				return o, false
			}
			o.Lane = v
			continue
		case "user":
			if !config.UserName.MatchString(v) {
				return o, false
			}
			o.User = v
			continue
		case "archives", "onlimit", "heavy":
			ok := false
			for _, allowed := range optionValues[k] {
				ok = ok || v == allowed
			}
			if !ok {
				return o, false
			}
		default:
			return o, false
		}
		switch k {
		case "archives":
			o.Archives = v
		case "onlimit":
			o.OnLimit = v
		case "heavy":
			o.Heavy = v
		}
	}
	return o, true
}

// Allowed reports whether the consumer may name the groups and the user the options name.
func (o Options) Allowed(c config.Consumer) bool {
	for _, g := range o.Groups {
		if !c.AllowsGroup(g) {
			return false
		}
	}
	return o.User == "" || c.AllowsUser(o.User)
}

// Labels are the scan's groups and user: those the job named, or else the consumer's own groups.
func (o Options) Labels(c config.Consumer) (groups []string, user string) {
	if len(o.Groups) > 0 {
		return o.Groups, o.User
	}
	return c.Groups, o.User
}

// Canonical is the option string stored in the job record: the options that
// were given, other than the lane, as a sorted query string.
func (o Options) Canonical() string {
	v := url.Values{}
	if o.Archives != "" {
		v.Set("archives", o.Archives)
	}
	if o.Heavy != "" {
		v.Set("heavy", o.Heavy)
	}
	if o.OnLimit != "" {
		v.Set("onlimit", o.OnLimit)
	}
	return v.Encode()
}

// authenticate returns the consumer whose secret signed the body, if any. It
// tries every consumer and compares in constant time, so neither the header
// nor the position of the match shows how close a guess was.
func (f *Front) authenticate(header string, raw []byte) (config.Consumer, bool) {
	const prefix = "sha256="
	if !strings.HasPrefix(header, prefix) || len(header) != len(prefix)+64 {
		return config.Consumer{}, false
	}
	got, err := hex.DecodeString(header[len(prefix):])
	if err != nil || header != strings.ToLower(header) {
		return config.Consumer{}, false
	}
	var match config.Consumer
	found := false
	for _, c := range f.in.Consumers {
		m := hmac.New(sha256.New, []byte(c.Secret))
		m.Write(raw)
		if hmac.Equal(m.Sum(nil), got) && !found {
			match, found = c, true
		}
	}
	return match, found
}

func remoteHost(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func (f *Front) webhook(w http.ResponseWriter, r *http.Request) {
	f.requests.Add(1) // every request counts towards the rate, whatever its reply
	start := time.Now()
	defer func() { f.Metrics.AdmitDuration.Observe(time.Since(start).Seconds()) }()

	// 1. Cap the body. Over the cap is refused before anything is parsed.
	if r.ContentLength > f.in.MaxBody {
		f.reject(w, http.StatusRequestEntityTooLarge, "too large")
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, f.in.MaxBody))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			f.reject(w, http.StatusRequestEntityTooLarge, "too large")
			return
		}
		f.reject(w, http.StatusBadRequest, reasonBadJSON)
		return
	}

	// 2. Authenticate, with the same text for every way of failing.
	consumer, ok := f.authenticate(r.Header.Get(SignatureHeader), raw)
	if !ok {
		f.reject(w, http.StatusUnauthorized, "bad signature", "remote", remoteHost(r))
		return
	}

	// 3. Parse and validate.
	var b body
	if err := json.Unmarshal(raw, &b); err != nil {
		f.reject(w, http.StatusBadRequest, reasonBadJSON)
		return
	}
	if b.ArtefactURL != "" { // the spelling `artefactUrl` wins when both are present
		b.ArtifactURL = b.ArtefactURL
	}
	switch b.Type {
	case "scan", "ping":
	default:
		f.reject(w, http.StatusBadRequest, reasonIncomplete)
		return
	}
	if b.Scanner == "" {
		f.reject(w, http.StatusBadRequest, reasonIncomplete)
		return
	}
	if b.Type == "scan" {
		if reason := validateScan(b); reason != "" {
			f.reject(w, http.StatusBadRequest, reason)
			return
		}
	}

	// 4. The options from the request line, on a ping as well as a scan.
	opts, ok := f.ParseOptions(r.URL.Query())
	if !ok || !opts.Allowed(consumer) {
		f.reject(w, http.StatusBadRequest, reasonBadOption)
		return
	}
	if b.Type == "ping" {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
		return
	}

	// 5. Expiry and addresses.
	exp, reason := f.checkExpiry(b.ExpiresAt)
	if reason != "" {
		f.reject(w, http.StatusBadRequest, reason)
		return
	}
	if !f.hostAllowed(b.ArtifactURL) || !f.hostAllowed(b.CallbackURL) {
		f.reject(w, http.StatusBadRequest, reasonHost)
		return
	}

	// 6. Seal the credentials, binding them to the job.
	key := queue.KeyOf(consumer.Name, b.JobID)
	sealed, err := f.Sealer.Seal(key, seal.Credentials{ArtifactURL: b.ArtifactURL, CallbackURL: b.CallbackURL, Token: b.Token})
	if err != nil {
		f.unavailable(w)
		return
	}
	lane := opts.Lane
	if lane == "" {
		lane = consumer.Lane
	}
	if lane == "" {
		lane = "default"
	}
	job := queue.NewJob{
		Key: key, Consumer: consumer.Name, JobID: b.JobID, Lane: lane, Repo: b.Repository,
		Opts: opts.Canonical(), Sealed: sealed, Expires: exp,
		QueueLimit: f.in.QueueLimit, ConsumerLimit: f.in.ConsumerLimit, MemoryOver: f.memOver.Load(), ScratchOver: f.scratchOver.Load(),
	}
	if c := b.Component; c != nil {
		job.Name, job.Version, job.Format = c.Name, c.Version, c.Format
	}

	// 7. Admit, within the admit timeout.
	ctx, cancel := context.WithTimeout(r.Context(), f.in.AdmitTimeout)
	res, err := f.Queue.Admit(ctx, job)
	cancel()
	if err != nil {
		f.Metrics.Admissions.WithLabelValues("unavailable").Inc()
		f.event(slog.LevelError, obs.EventJobAdmissionFailed, "result", "unavailable")
		f.busy(w)
		return
	}
	f.Metrics.Admissions.WithLabelValues(string(res)).Inc()
	switch res {
	case queue.Admitted, queue.Redelivered:
		f.replicaWait(r.Context())
		w.WriteHeader(http.StatusAccepted)
	case queue.Duplicate:
		w.WriteHeader(http.StatusAccepted)
	case queue.ConsumerFull:
		f.Metrics.ConsumerRefused.WithLabelValues(consumer.Name).Inc()
		f.event(slog.LevelError, obs.EventJobAdmissionFailed, "result", "full", "consumer", consumer.Name)
		f.busy(w)
	case queue.Scratch:
		// The reason is in the metrics and the log only: the reply is the protocol's busy, and says nothing of other consumers.
		f.event(slog.LevelError, obs.EventJobAdmissionFailed, "result", "scratch")
		f.busy(w)
	default: // full, memory
		f.event(slog.LevelError, obs.EventJobAdmissionFailed, "result", "full")
		f.busy(w)
	}
}

// validateScan checks the fields of a scan and returns the reason it is
// refused, or "".
func validateScan(b body) string {
	if n := len(b.JobID); n < 1 || n > 128 {
		return reasonIncomplete
	}
	if b.ArtifactURL == "" || b.CallbackURL == "" || b.ExpiresAt == "" {
		return reasonIncomplete
	}
	if n := len(b.Token); n < 1 || n > 512 {
		return reasonIncomplete
	}
	switch b.Target {
	case "", "package", "image":
	default:
		return reasonIncomplete
	}
	if _, ok := parseAddress(b.ArtifactURL); !ok {
		return reasonBadAddress
	}
	if _, ok := parseAddress(b.CallbackURL); !ok {
		return reasonBadAddress
	}
	return ""
}

// parseAddress accepts an absolute http or https address.
func parseAddress(s string) (*url.URL, bool) {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, false
	}
	return u, true
}

// checkExpiry returns the credential's expiry, or the reason it is refused:
// absent was refused earlier; past is `expired`; unreadable or further ahead
// than CHITOND_MAX_EXPIRY is `bad expiry`.
func (f *Front) checkExpiry(s string) (time.Time, string) {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, reasonBadExpiry
	}
	now := f.Now()
	switch {
	case !t.After(now):
		return time.Time{}, reasonExpired
	case t.Sub(now) > f.in.MaxExpiry:
		return time.Time{}, reasonBadExpiry
	}
	return t, ""
}

// hostAllowed applies the allow-list, if set, and refuses a literal address in
// a denied network. A name that only resolves to a denied address is caught by
// the worker, at the address it dials.
func (f *Front) hostAllowed(raw string) bool {
	u, _ := parseAddress(raw)
	host := u.Hostname()
	if ip := net.ParseIP(host); ip != nil && netguard.Denied(f.Cfg.DenyNets, ip) {
		return false
	}
	if len(f.Cfg.AllowedHosts) > 0 && !HostMatches(f.Cfg.AllowedHosts, host) {
		return false
	}
	return true
}

// HostMatches reports whether host is one of the patterns: an exact name, or
// *.suffix, which matches any subdomain of the suffix but not the bare domain.
// Names compare without case, and a trailing dot is ignored.
func HostMatches(patterns []string, host string) bool { return netguard.HostMatches(patterns, host) }

// busy answers 503 with the retry hint, the same text whatever the cause so a
// refusal never shows other consumers' load.
func (f *Front) busy(w http.ResponseWriter) {
	secs := int(math.Ceil(f.in.RetryAfter.Seconds()))
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	http.Error(w, "busy", http.StatusServiceUnavailable)
}

func (f *Front) unavailable(w http.ResponseWriter) {
	f.Metrics.Admissions.WithLabelValues("unavailable").Inc()
	f.event(slog.LevelError, obs.EventJobAdmissionFailed, "result", "unavailable")
	f.busy(w)
}

// replicaWait, when on, waits for one replica to acknowledge the job. A timeout
// still answers 202 and is counted: the job is then as safe as with the wait
// off, on the primary's append-only file.
func (f *Front) replicaWait(ctx context.Context) {
	if !f.in.ReplicaWait {
		return
	}
	acked, err := f.Queue.WaitReplica(ctx, 1, f.in.ReplicaWaitTime)
	if err != nil || acked < 1 {
		f.Metrics.ReplicaWaitMiss.Inc()
	}
}
