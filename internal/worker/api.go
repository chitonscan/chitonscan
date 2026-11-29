package worker

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/chitonscan/chitonscan/internal/pipeline"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/scratch"
)

// The direct scan API (FR-12): a person or a pipeline sends the artefact's bytes in the request and gets the verdict back,
// at once for a small file or by polling for a large one. It does not use the queue, since the bytes cannot go through it,
// so the scan takes a slot of the worker that receives the request. It is served by the worker role, only when
// CHITOND_API_TOKENS_FILE is set.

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

// apiToken is a token of the tokens file, held by the hash of its secret.
type apiToken struct {
	Name        string
	sum         [sha256.Size]byte
	concurrency int
	running     atomic.Int32
}

// tokenLine is a line of the tokens file: [{"name":"ci-main","sha256":"<64 hex>","concurrency":2}].
type tokenLine struct {
	Name        string `json:"name"`
	SHA256      string `json:"sha256"`
	Concurrency int    `json:"concurrency"`
}

// LoadAPI reads the tokens file. A file that is unreadable or that holds a bad entry is an error: the worker does not
// start with a token list it cannot trust.
func (w *Worker) LoadAPI(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("tokens file: %w", err)
	}
	var lines []tokenLine
	if err := json.Unmarshal(b, &lines); err != nil {
		return fmt.Errorf("tokens file: %w", err)
	}
	seen := map[string]bool{}
	var toks []*apiToken
	for i, l := range lines {
		raw, err := hex.DecodeString(l.SHA256)
		if err != nil || len(raw) != sha256.Size || l.Name == "" || len(l.Name) > 64 || l.Concurrency < 0 {
			return fmt.Errorf("tokens file: entry %d is not a name, a 64-character SHA-256 and a concurrency", i+1)
		}
		if seen[l.Name] || seen[l.SHA256] {
			return fmt.Errorf("tokens file: entry %d repeats a name or a token", i+1)
		}
		seen[l.Name], seen[l.SHA256] = true, true
		t := &apiToken{Name: l.Name, concurrency: l.Concurrency}
		if t.concurrency == 0 {
			t.concurrency = 2
		}
		copy(t.sum[:], raw)
		toks = append(toks, t)
	}
	w.api = toks
	return nil
}

// RegisterAPI adds the direct scan API's routes to mux.
func (w *Worker) RegisterAPI(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/scan", w.apiScan)
	mux.HandleFunc("GET /v1/results/{id}", w.apiResult)
}

// authenticate finds the token a request presents: the hash of the bearer credential is compared in constant time with
// each one in the file, so the response never shows how close a guess was.
func (w *Worker) authenticate(r *http.Request) *apiToken {
	h, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || h == "" {
		return nil
	}
	sum := sha256.Sum256([]byte(h))
	var found *apiToken
	for _, t := range w.api {
		if subtle.ConstantTimeCompare(sum[:], t.sum[:]) == 1 {
			found = t
		}
	}
	return found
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
}

func parseScanQuery(q url.Values) (scanQuery, bool) {
	var s scanQuery
	for k := range q {
		switch k {
		case "name", "archives", "onlimit", "async":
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
	tok := w.authenticate(r)
	if tok == nil {
		w.apiCount(nil, apiUnauthorised)
		refuse(rw, http.StatusUnauthorized, "unauthorised", false)
		return
	}
	q, ok := parseScanQuery(r.URL.Query())
	if !ok {
		w.apiCount(tok, apiBadRequest)
		refuse(rw, http.StatusBadRequest, "bad parameter", false)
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
	if int(tok.running.Add(1)) > tok.concurrency {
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
	job := pipeline.Job{Key: "api-" + id, Name: q.name, Options: pipeline.Options{Archives: q.archives, OnLimit: q.onlimit}, Scope: "api:" + tok.Name, Staged: st}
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
		w.log(slog.LevelWarn, "api.scan_cancelled", "client", tok.Name, "err", errText(err))
		return apiResultBody{}, err
	}
	w.remember(res.Verdict)
	w.noteAPIRejection(tok, job, res)
	level := slog.LevelInfo
	if res.Outcome == pipeline.Infected || res.Outcome == pipeline.Rejected || res.Outcome == pipeline.Limit {
		level = slog.LevelWarn
	} else if res.Outcome == pipeline.Failed {
		level = slog.LevelError
	}
	// The token's name, never the token; the file's name is only a label the caller chose.
	w.log(level, "api.scan", "client", tok.Name, "outcome", string(res.Outcome), "mode", res.Mode, "bytes", res.Size, "sha256", res.SHA256, "total_ms", time.Since(started).Milliseconds())
	return resultOf(res), nil
}

// noteAPIRejection leaves the note an approver looks for, as for a job, with the scope of the token.
func (w *Worker) noteAPIRejection(tok *apiToken, job pipeline.Job, res pipeline.Result) {
	if res.Outcome != pipeline.Rejected || !w.Cfg.Waivers {
		return
	}
	if n, ok := w.Queue.(RejectionNoter); ok {
		entry := strings.TrimPrefix(strings.TrimPrefix(res.RejectedEntry, job.Name), "!")
		w.noteValkey(n.NoteRejection(w.bg, job.Scope, res.SHA256, queue.Rejection{Name: job.Name, Repository: "api", Entry: entry}))
	}
}

func (w *Worker) apiResult(rw http.ResponseWriter, r *http.Request) {
	tok := w.authenticate(r)
	if tok == nil {
		w.apiCount(nil, apiUnauthorised)
		refuse(rw, http.StatusUnauthorized, "unauthorised", false)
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
	case !found || owner != tok.Name: // another token's result is not there for this one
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
