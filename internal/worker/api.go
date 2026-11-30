package worker

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/pipeline"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/scratch"
)

// The direct scan API (FR-12): a person or a pipeline sends the artefact's bytes in the request and gets the verdict back,
// at once for a small file or by polling for a large one. It does not use the queue, since the bytes cannot go through it,
// so the scan takes a slot of the worker that receives the request. It is served by the worker role, only when
// CHITOND_API is on. A request authenticates with a service account's API key, checked against the mirror the admin
// console keeps in Valkey.

// APIRoutes are the direct scan API's routes, as the mux and the API document (api/openapi.yaml) name them.
var APIRoutes = []string{"POST /v1/scan", "GET /v1/results/{id}"}

// Results of a request, for the metric.
const (
	apiOK             = "ok"
	apiBadRequest     = "bad_request"
	apiUnauthorised   = "unauthorised"
	apiBusy           = "busy"
	apiOverConcurrent = "over_concurrency"
	apiTooLarge       = "too_large"
	apiNotFound       = "not_found"
)

// apiToken is the service account an API key belongs to, with the count of its direct scans running on this worker.
type apiToken struct {
	queue.APIKey
	running *atomic.Int32
}

// APIKeys reads the mirror of usable API keys that the admin console keeps in Valkey.
type APIKeys interface {
	GetAPIKey(ctx context.Context, sum string) (queue.APIKey, bool, error)
}

// apiKeyForm is an API key: chk_, an 8-character id, _, and 43 characters of unpadded base64url.
var apiKeyForm = regexp.MustCompile(`^chk_[A-Za-z0-9]{8}_[A-Za-z0-9_-]{43}$`)

// RegisterAPI adds the direct scan API's routes to mux.
func (w *Worker) RegisterAPI(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/scan", w.apiScan)
	mux.HandleFunc("GET /v1/results/{id}", w.apiResult)
}

// authenticate finds the service account whose API key the request presents, by the key's SHA-256 in the mirror. A key
// that is not of the form is refused without a lookup. unavailable is true when the mirror could not be read.
func (w *Worker) authenticate(r *http.Request) (tok *apiToken, unavailable bool) {
	h, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || !apiKeyForm.MatchString(h) {
		return nil, false
	}
	keys, ok := w.Queue.(APIKeys)
	if !ok {
		return nil, true
	}
	sum := sha256.Sum256([]byte(h))
	k, found, err := keys.GetAPIKey(r.Context(), hex.EncodeToString(sum[:]))
	w.noteValkey(err)
	if err != nil {
		return nil, true
	}
	if !found {
		return nil, false
	}
	if k.Concurrency < 1 {
		k.Concurrency = 2
	}
	w.mu.Lock()
	if w.apiRunning == nil {
		w.apiRunning = map[string]*atomic.Int32{}
	}
	n := w.apiRunning[k.Name]
	if n == nil {
		n = &atomic.Int32{}
		w.apiRunning[k.Name] = n
	}
	w.mu.Unlock()
	return &apiToken{APIKey: k, running: n}, false
}

// caller authenticates a request and answers it when it cannot go on: 401 for no usable key, 503 when the mirror cannot
// be read.
func (w *Worker) caller(rw http.ResponseWriter, r *http.Request) *apiToken {
	tok, unavailable := w.authenticate(r)
	switch {
	case unavailable:
		w.apiCount(nil, apiBusy)
		refuse(rw, http.StatusServiceUnavailable, "busy", true)
	case tok == nil:
		w.apiCount(nil, apiUnauthorised)
		refuse(rw, http.StatusUnauthorized, "unauthorised", false)
	}
	return tok
}

// scanGroups are the groups a direct scan is labelled with: those the request names, each of which must be one of the
// service account's (403 otherwise), or else all of the service account's, of which there may then be at most 8.
func scanGroups(named []string, k queue.APIKey) ([]string, int) {
	if len(named) == 0 {
		if len(k.Groups) > config.MaxGroups {
			return nil, http.StatusBadRequest
		}
		return k.Groups, 0
	}
	for _, g := range named {
		if !slices.Contains(k.Groups, g) {
			return nil, http.StatusForbidden
		}
	}
	return named, 0
}

func (w *Worker) apiCount(t *apiToken, result string) {
	name := "none"
	if t != nil {
		name = w.Metrics.Tokens.Value(t.Name)
	}
	w.Metrics.APIRequests.WithLabelValues(name, result).Inc()
}

func refuse(rw http.ResponseWriter, code int, text string, retry bool) {
	if retry {
		rw.Header().Set("Retry-After", "5")
	}
	http.Error(rw, text, code)
}

// scanQuery is the parameters of a scan request, checked.
type scanQuery struct {
	name, archives, onlimit string
	async                   bool
	groups                  []string // up to 8, each named once
}

func parseScanQuery(q url.Values) (scanQuery, bool) {
	var s scanQuery
	for k := range q {
		switch k {
		case "name", "archives", "onlimit", "async":
		case "group":
			vs := q[k]
			if len(vs) > config.MaxGroups {
				return s, false
			}
			for i, g := range vs {
				if !config.GroupName.MatchString(g) || slices.Contains(vs[:i], g) {
					return s, false
				}
			}
			s.groups = vs
		default:
			return s, false
		}
	}
	s.name, s.archives, s.onlimit = q.Get("name"), q.Get("archives"), q.Get("onlimit")
	if len([]rune(s.name)) > 255 {
		return s, false
	}
	switch s.archives {
	case "", "open", "skip":
	default:
		return s, false
	}
	switch s.onlimit {
	case "", "warn", "fail", "ignore":
	default:
		return s, false
	}
	switch q.Get("async") {
	case "", "0":
	case "1":
		s.async = true
	default:
		return s, false
	}
	return s, true
}

// apiResultBody is a direct scan's result, as the scan result schema describes it.
type apiResultBody struct {
	Outcome        string            `json:"outcome"`
	Findings       []json.RawMessage `json:"findings"`
	Error          string            `json:"error,omitempty"`
	SHA256         string            `json:"sha256"`
	Size           int64             `json:"size"`
	Mode           string            `json:"mode"`
	Chunks         int               `json:"chunks"`
	ScannerVersion string            `json:"scannerVersion"`
}

// resultOf turns what the pipeline returned into the API's result: the findings are those of the callback's body.
func resultOf(res pipeline.Result) apiResultBody {
	out := apiResultBody{Outcome: string(res.Outcome), Findings: []json.RawMessage{}, SHA256: res.SHA256, Size: res.Size, Mode: res.Mode, Chunks: res.Chunks, ScannerVersion: res.Scanner}
	var body struct {
		Findings []json.RawMessage `json:"findings"`
		Error    string            `json:"error"`
	}
	if json.Unmarshal([]byte(res.Body), &body) == nil {
		if body.Findings != nil {
			out.Findings = body.Findings
		}
		out.Error = body.Error
	}
	if out.Mode == "" {
		out.Mode = pipeline.ModeWhole
	}
	return out
}

func newID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// apiSlot takes a free slot of this worker for a direct scan, up to CHITOND_API_SLOTS at once, so that webhook work is never
// starved. It does not wait: a worker with none free answers 503 and the client tries again, here or on another worker.
func (w *Worker) apiSlot() (release func(), ok bool) {
	w.mu.Lock()
	if w.apiN >= w.Cfg.APISlots {
		w.mu.Unlock()
		return nil, false
	}
	w.apiN++
	w.mu.Unlock()
	// The pull loop holds the free slots while it waits for a job, and gives back the ones it did not use when its read
	// returns, so a slot may be a moment coming: wait for about one read, no longer.
	wait := time.NewTimer(w.Cfg.Block + 500*time.Millisecond)
	defer wait.Stop()
	select {
	case <-w.slots:
	case <-wait.C:
		w.mu.Lock()
		w.apiN--
		w.mu.Unlock()
		return nil, false
	}
	return func() {
		w.releaseSlot()
		w.mu.Lock()
		w.apiN--
		w.mu.Unlock()
	}, true
}

// reserve takes the room for a direct scan's upload in the same ledger as every other job. It reports false when the
// worker is scratch-low or the ledger cannot cover the body now, which is a 503 with Retry-After.
func (w *Worker) reserve(size int64) (*scratch.Reservation, bool) {
	if w.scratchLow.Load() {
		return nil, false
	}
	res := w.ledger.NewReservation()
	if res.Set(size) != nil {
		return nil, false
	}
	w.noteScratch()
	return res, true
}

func (w *Worker) apiScan(rw http.ResponseWriter, r *http.Request) {
	tok := w.caller(rw, r)
	if tok == nil {
		return
	}
	q, ok := parseScanQuery(r.URL.Query())
	if !ok {
		w.apiCount(tok, apiBadRequest)
		refuse(rw, http.StatusBadRequest, "bad parameter", false)
		return
	}
	// The scan's groups. They label it for the dashboard; the scan itself does not depend on them.
	if _, code := scanGroups(q.groups, tok.APIKey); code != 0 {
		w.apiCount(tok, apiBadRequest)
		if code == http.StatusForbidden {
			refuse(rw, code, "group not allowed", false)
		} else {
			refuse(rw, code, "name the groups", false)
		}
		return
	}
	switch size := r.ContentLength; {
	case size < 0:
		w.apiCount(tok, apiBadRequest)
		refuse(rw, http.StatusLengthRequired, "length required", false)
		return
	case size > w.Cfg.MaxTotalBytes:
		w.apiCount(tok, apiTooLarge)
		refuse(rw, http.StatusRequestEntityTooLarge, "too large", false)
		return
	case !q.async && size > w.Cfg.APISyncMax:
		w.apiCount(tok, apiTooLarge)
		refuse(rw, http.StatusRequestEntityTooLarge, "use async=1", false)
		return
	}
	if int(tok.running.Add(1)) > tok.Concurrency {
		tok.running.Add(-1)
		w.apiCount(tok, apiOverConcurrent)
		refuse(rw, http.StatusTooManyRequests, "too many scans", true)
		return
	}
	endToken := func() { tok.running.Add(-1) }
	release, ok := w.apiSlot()
	var res *scratch.Reservation
	if ok && !w.stopping.Load() && !w.draining.Load() {
		res, ok = w.reserve(r.ContentLength)
		if !ok {
			release()
			release = nil
		}
	} else if ok {
		release()
		ok = false
	}
	if !ok {
		endToken()
		w.apiCount(tok, apiBusy)
		refuse(rw, http.StatusServiceUnavailable, "busy", true)
		return
	}
	// The upload's room goes back with the slot, whichever way the scan ends.
	giveSlot := release
	release = func() {
		res.Close()
		w.noteScratch()
		giveSlot()
	}
	id := newID()
	st, err := w.stageBody(id, r)
	if err != nil {
		release()
		endToken()
		w.apiCount(tok, apiBadRequest)
		refuse(rw, http.StatusBadRequest, "the body could not be read", false)
		return
	}
	job := pipeline.Job{Key: "api-" + id, Name: q.name, Options: pipeline.Options{Archives: q.archives, OnLimit: q.onlimit}, UseCache: true, Staged: st}
	if q.async {
		// The body is staged: the client is told so, and the scan goes on without it.
		store, hasStore := w.Queue.(ResultStore)
		if !hasStore || store.SetResult(w.bg, id, tok.Name, "running", "", w.Cfg.APIResultTTL) != nil {
			release()
			endToken()
			_ = os.Remove(st.Path)
			w.apiCount(tok, apiBusy)
			refuse(rw, http.StatusServiceUnavailable, "busy", true)
			return
		}
		rw.Header().Set("Location", "/v1/results/"+id)
		rw.WriteHeader(http.StatusAccepted)
		w.apiCount(tok, apiOK)
		w.wg.Add(1)
		go func() {
			defer w.wg.Done()
			defer release()
			defer endToken()
			body, _ := w.apiRun(w.bg, tok, id, job)
			b, _ := json.Marshal(body)
			if err := store.SetResult(w.bg, id, tok.Name, "done", string(b), w.Cfg.APIResultTTL); err != nil {
				w.noteValkey(err)
			}
		}()
		return
	}
	w.wg.Add(1)
	defer w.wg.Done()
	defer release()
	defer endToken()
	body, err := w.apiRun(r.Context(), tok, id, job)
	if err != nil {
		w.apiCount(tok, apiBusy)
		refuse(rw, http.StatusServiceUnavailable, "busy", true)
		return
	}
	w.apiCount(tok, apiOK)
	rw.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(rw).Encode(body)
}

// ResultStore is the part of the queue that keeps an asynchronous result.
type ResultStore interface {
	SetResult(ctx context.Context, id, owner, state, result string, ttl time.Duration) error
	GetResult(ctx context.Context, id string) (owner, state, result string, ok bool, err error)
}

// stageBody writes the body of the request into a file in the scratch directory, computing its SHA-256 as it goes.
func (w *Worker) stageBody(id string, r *http.Request) (*pipeline.Staged, error) {
	path := filepath.Join(w.Cfg.WorkDir, "job-api-"+id)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644) // the engine runs as another user
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(r.Body, r.ContentLength+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && n != r.ContentLength {
		err = errors.New("the body is not as long as its Content-Length")
	}
	if err != nil {
		_ = os.Remove(path)
		return nil, err
	}
	return &pipeline.Staged{Path: path, Size: n, SHA256: hex.EncodeToString(h.Sum(nil))}, nil
}

// apiRun scans a staged file with the pipeline, under a deadline and as a job that a stop can cancel. A non-nil error means
// the scan did not finish for a reason that is not the file's: the engine, or a stop.
func (w *Worker) apiRun(ctx context.Context, tok *apiToken, id string, job pipeline.Job) (apiResultBody, error) {
	started := time.Now()
	sctx, scancel := context.WithCancelCause(ctx)
	sctx, dl := context.WithTimeout(sctx, w.Cfg.JobTimeout)
	defer dl()
	js := &jobState{w: w, key: queue.JobKey(job.Key), cancel: scancel, dcancel: func(error) {}, started: started}
	js.scanning.Store(true)
	w.mu.Lock()
	w.running[js.key] = js
	w.mu.Unlock()
	w.Metrics.JobsRunning.Inc()
	defer func() {
		w.mu.Lock()
		delete(w.running, js.key)
		w.mu.Unlock()
		w.Metrics.JobsRunning.Dec()
	}()
	res, err := w.Runner.Run(sctx, job)
	if err != nil {
		if errors.Is(err, pipeline.ErrEngineDown) {
			w.engineDown()
		}
		w.log(slog.LevelWarn, "api.scan_cancelled", "client", tok.Name, "key", tok.ID, "err", errText(err))
		return apiResultBody{}, err
	}
	w.remember(res.Verdict)
	level := slog.LevelInfo
	if res.Outcome == pipeline.Infected || res.Outcome == pipeline.Rejected || res.Outcome == pipeline.Limit {
		level = slog.LevelWarn
	} else if res.Outcome == pipeline.Failed {
		level = slog.LevelError
	}
	// The service account's name and the key's id, never the key; the file's name is only a label the caller chose.
	w.log(level, "api.scan", "client", tok.Name, "key", tok.ID, "outcome", string(res.Outcome), "mode", res.Mode, "bytes", res.Size, "sha256", res.SHA256, "total_ms", time.Since(started).Milliseconds())
	return resultOf(res), nil
}

func (w *Worker) apiResult(rw http.ResponseWriter, r *http.Request) {
	tok := w.caller(rw, r)
	if tok == nil {
		return
	}
	id := r.PathValue("id")
	if len(id) != 32 || strings.Trim(id, "0123456789abcdef") != "" {
		w.apiCount(tok, apiBadRequest)
		refuse(rw, http.StatusNotFound, "not found", false)
		return
	}
	store, ok := w.Queue.(ResultStore)
	if !ok {
		refuse(rw, http.StatusServiceUnavailable, "busy", true)
		return
	}
	owner, state, result, found, err := store.GetResult(r.Context(), id)
	w.noteValkey(err)
	switch {
	case err != nil:
		w.apiCount(tok, apiBusy)
		refuse(rw, http.StatusServiceUnavailable, "busy", true)
	case !found || owner != tok.Name: // another service account's result is not there for this one
		w.apiCount(tok, apiNotFound)
		refuse(rw, http.StatusNotFound, "not found", false)
	case state != "done":
		w.apiCount(tok, apiOK)
		rw.Header().Set("Content-Type", "application/json")
		rw.WriteHeader(http.StatusAccepted)
		_, _ = rw.Write([]byte(`{"state":"running"}`))
	default:
		w.apiCount(tok, apiOK)
		rw.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(rw, result)
	}
}
