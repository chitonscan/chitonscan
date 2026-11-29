package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/chitonscan/chitonscan/internal/clamd"
)

// SignatureHeader carries "sha256=" + hex(HMAC-SHA256(secret, body)).
const SignatureHeader = "X-Entrepot-Signature"

const maxRequestBody = 1 << 20

// Job is the scan request the consumer POSTs.
type Job struct {
	Type       string `json:"type"`
	JobID      string `json:"jobId"`
	Scanner    string `json:"scanner"`
	Repository string `json:"repository"`
	Component  struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		Version string `json:"version"`
		Format  string `json:"format"`
		PURL    string `json:"purl"`
	} `json:"component"`
	ArtifactURL string `json:"artifactUrl"`
	CallbackURL string `json:"callbackUrl"`
	Token       string `json:"token"`
}

type finding struct {
	VulnID   string `json:"vulnId"`
	Severity string `json:"severity"`
	Package  string `json:"package"`
	Title    string `json:"title"`
}

// outcome is everything a finished scan reports, for the callback, the metrics
// and the log line.
type outcome struct {
	result    string
	stage     string // set when result is error: where it failed
	payload   any
	bytes     int64
	chunks    int
	signature string
	err       error
	download  time.Duration
	scan      time.Duration
}

// Server is the chitond HTTP server and job runner.
type Server struct {
	cfg     Config
	clam    *clamd.Client
	http    *http.Client
	log     *slog.Logger
	met     *metrics
	sem     chan struct{}
	wg      sync.WaitGroup
	baseCtx context.Context
	started time.Time

	engine  atomic.Value // string: clamd version
	sigVer  atomic.Int64
	dbBuilt atomic.Int64 // unix seconds
	clamdOK atomic.Bool
}

// New builds a Server. ctx bounds all running jobs and the clamd poller.
func New(ctx context.Context, cfg Config, log *slog.Logger) (*Server, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	cl, err := clamd.New(cfg.ClamdAddr)
	if err != nil {
		return nil, err
	}
	s := &Server{
		cfg: cfg, clam: cl, log: log, started: time.Now(),
		met:     newMetrics(cfg.WorkDir, cfg.MaxConcurrent, cfg.MaxFileBytes, cfg.MaxTotalBytes),
		http:    &http.Client{},
		sem:     make(chan struct{}, cfg.MaxConcurrent),
		baseCtx: ctx,
	}
	s.engine.Store("")
	return s, nil
}

// Handler returns the HTTP routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok\n") })
	mux.HandleFunc("GET /readyz", s.ready)
	mux.HandleFunc("GET /status", s.status)
	mux.Handle("GET /metrics", s.met.handler())
	mux.HandleFunc("POST /v1/webhook", s.webhook)
	return mux
}

// PollClamd refreshes clamd health and database info every interval until ctx
// ends. It logs whenever the signature database version changes.
func (s *Server) PollClamd(ctx context.Context, interval time.Duration) {
	s.pollOnce(ctx)
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.pollOnce(ctx)
		}
	}
}

func (s *Server) pollOnce(ctx context.Context) {
	cctx, cancel := context.WithTimeout(ctx, clamd.DefaultTimeout)
	defer cancel()
	v, err := s.clam.Version(cctx)
	if err != nil {
		if s.clamdOK.Swap(false) {
			s.log.Error("clamd unreachable", "event", "clamd.down", "err", err)
		}
		s.met.clamdUp.Set(0)
		return
	}
	if !s.clamdOK.Swap(true) {
		s.log.Info("clamd reachable", "event", "clamd.up", "clamd", v)
	}
	s.met.clamdUp.Set(1)
	engine, sig, built, err := ParseClamdVersion(v)
	if err != nil {
		s.log.Warn("cannot parse clamd version", "event", "clamd.version_unparsed", "version", v, "err", err)
		return
	}
	if old := s.sigVer.Swap(sig); old != sig {
		s.log.Info("signature database loaded", "event", "db.updated", "from", old, "to", sig, "built", built.UTC().Format(time.RFC3339))
	}
	s.engine.Store(engine)
	s.dbBuilt.Store(built.Unix())
	s.met.sigVersion.Set(float64(sig))
	s.met.dbBuilt.Set(float64(built.Unix()))
}

// Wait blocks until running jobs finish or grace elapses.
func (s *Server) Wait(grace time.Duration) {
	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(grace):
		s.log.Warn("shutdown grace elapsed with jobs still running", "event", "shutdown.timeout")
	}
}

func (s *Server) ready(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), clamd.DefaultTimeout)
	defer cancel()
	if err := s.clam.Ping(ctx); err != nil {
		http.Error(w, "clamd not ready: "+err.Error(), http.StatusServiceUnavailable)
		return
	}
	io.WriteString(w, "ready\n")
}

// status is a human- and tool-friendly summary (for chitonctl and debugging).
func (s *Server) status(w http.ResponseWriter, _ *http.Request) {
	free, total := diskBytes(s.cfg.WorkDir)
	built := s.dbBuilt.Load()
	clamdStatus := map[string]any{
		"up":               s.clamdOK.Load(),
		"engine":           s.engine.Load(),
		"signatureVersion": s.sigVer.Load(),
	}
	if built > 0 { // unknown until the first successful poll
		clamdStatus["databaseBuilt"] = time.Unix(built, 0).UTC().Format(time.RFC3339)
		clamdStatus["databaseAgeSecs"] = int64(time.Since(time.Unix(built, 0)).Seconds())
	}
	st := map[string]any{
		"version":       Version,
		"uptimeSeconds": int64(time.Since(s.started).Seconds()),
		"clamd":         clamdStatus,
		"inFlight":      len(s.sem),
		"maxConcurrent": s.cfg.MaxConcurrent,
		"limits": map[string]any{
			"maxFileBytes": s.cfg.MaxFileBytes, "chunkSize": s.cfg.ChunkSize,
			"chunkOverlap": s.cfg.ChunkOverlap, "maxTotalBytes": s.cfg.MaxTotalBytes,
		},
		"workDir": map[string]any{"freeBytes": int64(free), "sizeBytes": int64(total)},
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(st)
}

// Sign returns the signature header value for body.
func Sign(secret string, body []byte) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write(body)
	return "sha256=" + hex.EncodeToString(m.Sum(nil))
}

func (s *Server) reject(w http.ResponseWriter, code int, reason, msg string, attrs ...any) {
	s.met.rejected.WithLabelValues(reason).Inc()
	s.log.Warn("job rejected", append([]any{"event", "job.rejected", "reason", reason}, attrs...)...)
	http.Error(w, msg, code)
}

func (s *Server) webhook(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBody))
	if err != nil {
		s.reject(w, http.StatusBadRequest, "bad_request", "bad body")
		return
	}
	if !hmac.Equal([]byte(r.Header.Get(SignatureHeader)), []byte(Sign(s.cfg.Secret, body))) {
		s.reject(w, http.StatusUnauthorized, "bad_signature", "bad signature", "remote", r.RemoteAddr)
		return
	}
	var j Job
	if err := json.Unmarshal(body, &j); err != nil {
		s.reject(w, http.StatusBadRequest, "bad_request", "bad json")
		return
	}
	if j.Type == "ping" {
		io.WriteString(w, `{"ok":true}`)
		return
	}
	if j.Type != "scan" || j.JobID == "" || j.ArtifactURL == "" || j.CallbackURL == "" || j.Token == "" {
		s.reject(w, http.StatusBadRequest, "bad_request", "incomplete scan job", "job", j.JobID)
		return
	}
	select {
	case s.sem <- struct{}{}:
	default:
		w.Header().Set("Retry-After", "30")
		s.reject(w, http.StatusServiceUnavailable, "busy", "busy", "job", j.JobID, "inFlight", len(s.sem))
		return
	}
	s.wg.Add(1)
	s.met.inFlight.Inc()
	go func() {
		defer func() { <-s.sem; s.met.inFlight.Dec(); s.wg.Done() }()
		s.run(j)
	}()
	w.WriteHeader(http.StatusAccepted)
}

// limitPrefix starts the pseudo-signature names clamd reports when a limit is hit.
const limitPrefix = "Heuristics.Limits.Exceeded"

func limitSeverity(policy string) string {
	switch policy {
	case OnLimitFail:
		return "critical"
	case OnLimitIgnore:
		return ""
	}
	return "medium"
}

var errTooLarge = errors.New("artifact exceeds the maximum total size")

func (s *Server) run(j Job) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(s.baseCtx, s.cfg.JobTimeout)
	defer cancel()

	o := s.scan(ctx, j)
	cbErr := s.callback(ctx, j, o.payload)
	total := time.Since(start)

	repo, format := orUnknown(j.Repository), orUnknown(j.Component.Format)
	s.met.scans.WithLabelValues(o.result, modeLabel(o.chunks), repo, format).Inc()
	s.met.jobDur.Observe(total.Seconds())
	if o.bytes > 0 {
		s.met.bytes.Add(float64(o.bytes))
		s.met.size.Observe(float64(o.bytes))
	}
	if o.chunks > 0 {
		s.met.chunks.Add(float64(o.chunks))
	}
	if o.err != nil {
		s.met.errors.WithLabelValues(o.stage).Inc()
	}
	if cbErr != nil {
		s.met.errors.WithLabelValues(StageCallback).Inc()
	}

	// One structured line per job. Fields are stable so Loki can `| json` them.
	// Never log artifactUrl, callbackUrl or the token: they carry credentials.
	attrs := []any{
		"event", "scan.finished", "job", j.JobID, "repository", j.Repository, "format", j.Component.Format,
		"pkg", j.Component.Name, "pkg_version", j.Component.Version,
		"result", o.result, "mode", modeLabel(o.chunks), "chunks", o.chunks, "bytes", o.bytes,
		"download_ms", o.download.Milliseconds(), "scan_ms", o.scan.Milliseconds(), "total_ms", total.Milliseconds(),
	}
	if o.signature != "" {
		attrs = append(attrs, "signature", o.signature)
	}
	if o.err != nil {
		attrs = append(attrs, "stage", o.stage, "err", o.err.Error())
	}
	if cbErr != nil {
		attrs = append(attrs, "callback_err", cbErr.Error())
	}
	switch {
	case o.result == ResultInfected:
		s.log.Warn("malware detected", attrs...)
	case o.result == ResultLimit:
		s.log.Warn("scan incomplete: clamd limit exceeded", attrs...)
	case o.result == ResultError || cbErr != nil:
		s.log.Error("scan failed", attrs...)
	default:
		s.log.Info("scan finished", attrs...)
	}
}

func (s *Server) scan(ctx context.Context, j Job) outcome {
	fail := func(stage string, err error, o outcome) outcome {
		o.result, o.stage, o.err = ResultError, stage, err
		o.payload = map[string]string{"error": stage + ": " + err.Error()}
		return o
	}
	var o outcome

	f, err := os.CreateTemp(s.cfg.WorkDir, "job-*")
	if err != nil {
		return fail(StageDisk, err, o)
	}
	defer os.Remove(f.Name())
	defer f.Close()
	// clamd runs as a different user and must be able to read the file.
	if err := f.Chmod(0o644); err != nil {
		return fail(StageDisk, err, o)
	}

	t0 := time.Now()
	n, err := s.download(ctx, j.ArtifactURL, f)
	o.bytes, o.download = n, time.Since(t0)
	s.met.dlDur.Observe(o.download.Seconds())
	if errors.Is(err, errTooLarge) {
		o.result, o.payload = ResultUnsupported, map[string]bool{"unsupported": true}
		return o
	}
	if err != nil {
		return fail(StageDownload, err, o)
	}

	t1 := time.Now()
	var res clamd.Result
	if n > s.cfg.MaxFileBytes {
		res, o.chunks, err = s.scanChunked(ctx, f, n)
	} else if s.cfg.ScanMode == ModeStream {
		if _, err = f.Seek(0, io.SeekStart); err == nil {
			res, err = s.clam.ScanStream(ctx, f)
		}
	} else {
		res, err = s.clam.ScanPath(ctx, f.Name())
	}
	o.scan = time.Since(t1)
	s.met.scanDur.Observe(o.scan.Seconds())
	if err != nil {
		return fail(StageScan, err, o)
	}
	if res.Infected && strings.HasPrefix(res.Signature, limitPrefix) {
		// AlertExceedsMax makes clamd report a hit limit as a FOUND. That is an
		// incomplete scan, not malware: classify it separately.
		o.result, o.signature = ResultLimit, res.Signature
		findings := []finding{}
		if sev := limitSeverity(s.cfg.OnLimit); sev != "" {
			findings = append(findings, finding{
				VulnID: "ChitonScan.ScanLimitExceeded", Severity: sev, Package: j.Component.Name,
				Title: "Scan incomplete: clamd limit exceeded (" + strings.TrimPrefix(res.Signature, limitPrefix+".") + ")",
			})
		}
		o.payload = map[string]any{"format": "entrepot", "findings": findings}
		return o
	}
	if res.Infected {
		o.result, o.signature = ResultInfected, res.Signature
		o.payload = map[string]any{"format": "entrepot", "findings": []finding{{
			VulnID: res.Signature, Severity: "critical", Package: j.Component.Name,
			Title: "Malware detected: " + res.Signature,
		}}}
		return o
	}
	findings := []finding{}
	o.result, o.payload = ResultClean, map[string]any{"format": "entrepot", "findings": findings}
	return o
}

// scanChunked scans a file larger than MaxFileBytes as overlapping chunks.
// Chunk i covers [i*ChunkSize, i*ChunkSize+ChunkSize+ChunkOverlap), so a
// signature no longer than ChunkOverlap+1 bytes that crosses a boundary lies
// entirely inside one chunk. It returns after the first infected chunk.
func (s *Server) scanChunked(ctx context.Context, f *os.File, size int64) (clamd.Result, int, error) {
	chunks := 0
	for off := int64(0); off < size; off += s.cfg.ChunkSize {
		end := min(off+s.cfg.ChunkSize+s.cfg.ChunkOverlap, size)
		res, err := s.clam.ScanStream(ctx, io.NewSectionReader(f, off, end-off))
		chunks++
		if err != nil {
			return clamd.Result{}, chunks, fmt.Errorf("chunk at offset %d: %w", off, err)
		}
		if res.Infected {
			return res, chunks, nil
		}
		if end == size {
			break
		}
	}
	return clamd.Result{}, chunks, nil
}

func (s *Server) download(ctx context.Context, url string, dst io.Writer) (int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	resp, err := s.http.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("artifact fetch: HTTP %d", resp.StatusCode)
	}
	if resp.ContentLength > s.cfg.MaxTotalBytes {
		return 0, errTooLarge
	}
	n, err := io.Copy(dst, io.LimitReader(resp.Body, s.cfg.MaxTotalBytes+1))
	if err == nil && n > s.cfg.MaxTotalBytes {
		return n, errTooLarge
	}
	return n, err
}

func (s *Server) callback(ctx context.Context, j Job, payload any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	var last error
	for attempt, delay := 0, time.Second; attempt < 4; attempt, delay = attempt+1, delay*2 {
		if attempt > 0 {
			s.met.callbackRetries.Inc()
			select {
			case <-time.After(delay):
			case <-ctx.Done():
				s.met.callbacks.WithLabelValues("failed").Inc()
				return ctx.Err()
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, j.CallbackURL, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+j.Token)
		resp, err := s.http.Do(req)
		if err != nil {
			last = err
			continue
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		switch {
		case resp.StatusCode/100 == 2:
			s.met.callbacks.WithLabelValues("ok").Inc()
			return nil
		case resp.StatusCode/100 == 4:
			// Token invalid or already used: retrying won't help.
			s.met.callbacks.WithLabelValues("rejected").Inc()
			return fmt.Errorf("callback rejected: HTTP %d", resp.StatusCode)
		}
		last = fmt.Errorf("callback: HTTP %d", resp.StatusCode)
	}
	s.met.callbacks.WithLabelValues("failed").Inc()
	return last
}
