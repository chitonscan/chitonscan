package worker

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/engine"
	"github.com/chitonscan/chitonscan/internal/inspect"
	"github.com/chitonscan/chitonscan/internal/notify"
	"github.com/chitonscan/chitonscan/internal/obs"
	"github.com/chitonscan/chitonscan/internal/pipeline"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/records"
	"github.com/chitonscan/chitonscan/internal/storage"
	"github.com/chitonscan/chitonscan/internal/store"
)

// down is an error each dependency's own check reads as unreachable.
var down = &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}

// fake is every dependency of the worker but the pipeline, keeping what it was told.
type fake struct {
	mu sync.Mutex

	fail   map[string]error // by method name
	calls  []string         // the calls that changed something, in order
	events []string         // "user type scan" of each event published
	// beforeHead runs, with f.mu held, at the start of each Head: a test makes another request act in between.
	beforeHead func(key string)
	beats      []queue.Heartbeat

	jobs       map[string]*queue.Job
	parts      map[string]map[string]queue.PartResult
	passwords  map[string][]string
	tasks      []string // kind:scan
	rows       map[string]records.Completion
	scans      map[string]*records.Scan   // the rows as Get gives them
	payloads   map[string]json.RawMessage // kind:scan
	volume     map[string]bool            // kind:scan of the tasks queued with Volume
	waiting    map[string]bool            // the scans whose copy no one has taken
	placements []records.Placement        // what SetPlacement was given
	admitted   []queue.Admission
	unfinished []records.Scan
	running    map[string]bool
	received   time.Time
	objects    map[string][]byte
	profile    string // the profile that active scans were taken under
}

func newFake() *fake {
	return &fake{fail: map[string]error{}, jobs: map[string]*queue.Job{}, parts: map[string]map[string]queue.PartResult{},
		passwords: map[string][]string{}, rows: map[string]records.Completion{}, scans: map[string]*records.Scan{},
		payloads: map[string]json.RawMessage{}, running: map[string]bool{},
		received: time.Now().Add(-time.Minute), objects: map[string][]byte{}}
}

func (f *fake) failure(name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.fail[name]
}

func (f *fake) record(call string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call)
}

func (f *fake) job(id string) queue.Job {
	f.mu.Lock()
	defer f.mu.Unlock()
	return *f.jobs[id]
}

// active adds an active job record at stage prepare, with its artefact stored.
func (f *fake) active(id string, body []byte) *queue.Job {
	f.mu.Lock()
	defer f.mu.Unlock()
	j := &queue.Job{ID: id, Phase: queue.PhaseActive, Stage: queue.StagePrepare, Task: queue.KindPrepare, Via: "api",
		SHA256: "ab", Entropy: 6.5, Size: int64(len(body)), Profile: f.profile, QueuedUntil: time.Now().Add(time.Hour).Unix()}
	f.jobs[id] = j
	f.objects[originalKey(id)] = body
	cp := *j
	return &cp
}

// Queue.

func (f *fake) Decide(_ context.Context, id, outcome, reason string) error {
	if err := f.failure("Decide"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	j := f.jobs[id]
	if j.Outcome != "" || j.Phase == queue.PhaseDone {
		return queue.ErrAlreadyDecided
	}
	j.Outcome, j.Reason = outcome, reason
	f.calls = append(f.calls, "Decide "+outcome+" "+reason)
	return nil
}

func (f *fake) SetPhase(_ context.Context, id string, ch queue.PhaseChange) error {
	if err := f.failure("SetPhase"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	j := f.jobs[id]
	if j.Outcome != "" || j.Phase == queue.PhaseDone {
		return queue.ErrAlreadyDecided
	}
	if j.Phase != ch.From || (ch.From != queue.PhaseActive && ch.To != queue.PhaseActive) {
		return queue.ErrPhase
	}
	// The moves of a password wait.
	switch {
	case ch.To == queue.PhaseAwaitingPassword:
		j.Phase = ch.To
		j.WaitUntil = ch.Set.WaitUntil
	case ch.From == queue.PhaseAwaitingPassword:
		j.Phase = ch.To
		f.passwords[id] = ch.Passwords
	}
	if ch.SHA256 != "" {
		j.SHA256, j.SHA1, j.MD5, j.Size, j.Entropy = ch.SHA256, ch.SHA1, ch.MD5, ch.Size, ch.Entropy
	}
	s := ch.Set
	if s.Stage != "" {
		j.Stage = s.Stage
	}
	if s.Task != "" {
		j.Task = s.Task
	}
	if s.Format != "" {
		j.Format = s.Format
	}
	if s.Deadline != 0 {
		j.Deadline = s.Deadline
	}
	if s.Profile != "" {
		j.Profile = s.Profile
	}
	if s.Split != "" {
		j.Split = s.Split
	}
	if s.Deferred != "" {
		j.Deferred = s.Deferred
	}
	f.calls = append(f.calls, fmt.Sprintf("SetPhase %+v", s))
	return nil
}

func (f *fake) Enqueue(_ context.Context, t queue.Task) error {
	if err := f.failure("Enqueue"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tasks = append(f.tasks, t.Kind+":"+t.ScanID)
	f.payloads[t.Kind+":"+t.ScanID] = t.Payload
	if t.Volume {
		if f.volume == nil {
			f.volume = map[string]bool{}
		}
		f.volume[t.Kind+":"+t.ScanID] = true
	}
	return nil
}

func (f *fake) queued(kind, id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, t := range f.tasks {
		if t == kind+":"+id {
			return true
		}
	}
	return false
}

func (f *fake) Passwords(_ context.Context, id string) ([]obs.Secret, error) {
	if err := f.failure("Passwords"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []obs.Secret
	for _, p := range f.passwords[id] {
		out = append(out, obs.Secret(p))
	}
	return out, nil
}

// PartDone keeps the first result for a key and decides as partDone does for the keys of a scan without numbered parts: infected at once, and
// otherwise at the end of the walk with no numbered parts.
func (f *fake) PartDone(_ context.Context, id, key string, r queue.PartResult, end bool) error {
	if err := f.failure("PartDone"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.parts[id] == nil {
		f.parts[id] = map[string]queue.PartResult{}
	}
	if _, ok := f.parts[id][key]; !ok {
		f.parts[id][key] = r
	}
	f.calls = append(f.calls, fmt.Sprintf("PartDone %s %v", key, end))
	j := f.jobs[id]
	if j.Outcome != "" {
		return nil
	}
	var infected, rejected, pua bool
	reason := ""
	for _, k := range []string{keyPrepare, keyWhole, keyWalk} {
		p, ok := f.parts[id][k]
		if !ok {
			continue
		}
		infected, pua = infected || p.Infected, pua || p.PUA
		if p.Rejected && !rejected {
			rejected, reason = true, p.Reason
		}
	}
	switch {
	case infected:
		j.Outcome = queue.OutcomeInfected
	case !end:
		return nil
	case rejected:
		j.Outcome, j.Reason = queue.OutcomeRejected, reason
	case pua:
		j.Outcome = queue.OutcomePUA
	default:
		j.Outcome = queue.OutcomeClean
	}
	f.tasks = append(f.tasks, queue.KindFinish+":"+id)
	return nil
}

func (f *fake) PartResults(_ context.Context, id string) (map[string]queue.PartResult, error) {
	if err := f.failure("PartResults"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]queue.PartResult{}
	for k, v := range f.parts[id] {
		out[k] = v
	}
	return out, nil
}

func (f *fake) Finished(_ context.Context, id string) error {
	if err := f.failure("Finished"); err != nil {
		return err
	}
	f.record("Finished")
	return nil
}

func (f *fake) SetNoCache(_ context.Context, id string) error {
	if err := f.failure("SetNoCache"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	j, ok := f.jobs[id]
	if !ok {
		return queue.ErrNotFound
	}
	j.NoCache = true
	f.calls = append(f.calls, "SetNoCache")
	return nil
}

func (f *fake) Complete(_ context.Context, id string) error {
	if err := f.failure("Complete"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.jobs[id].Phase = queue.PhaseDone
	f.calls = append(f.calls, "Complete")
	return nil
}

// Store.

func (f *fake) Put(_ context.Context, key string, r io.Reader, max int64) (store.Hashes, error) {
	if err := f.failure("Put"); err != nil {
		return store.Hashes{}, err
	}
	b, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return store.Hashes{}, err
	}
	if int64(len(b)) > max {
		return store.Hashes{}, store.ErrTooLarge
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.objects[key] = b
	sum := sha256.Sum256(b)
	var meter inspect.Meter
	_, _ = meter.Write(b)
	return store.Hashes{SHA256: sum[:], Size: int64(len(b)), Entropy: meter.Highest()}, nil
}

func (f *fake) Get(_ context.Context, key string) (io.ReadCloser, error) {
	if err := f.failure("Get"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return io.NopCloser(bytes.NewReader(f.objects[key])), nil
}

func (f *fake) GetRange(_ context.Context, key string, off, n int64) (io.ReadCloser, error) {
	if err := f.failure("GetRange"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return io.NopCloser(bytes.NewReader(f.objects[key][off : off+n])), nil
}

func (f *fake) DeleteScan(_ context.Context, id string, keepOriginal bool) error {
	if err := f.failure("DeleteScan"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for k := range f.objects {
		if strings.HasPrefix(k, "artefacts/"+id+"/") && (!keepOriginal || k != originalKey(id)) {
			delete(f.objects, k)
		}
	}
	f.calls = append(f.calls, "DeleteScan")
	return nil
}

// Records.

func (f *fake) SetRunning(_ context.Context, id string) error {
	if err := f.failure("SetRunning"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.running[id] = true
	f.calls = append(f.calls, "SetRunning")
	return nil
}

// RecordsComplete is records' Complete; the fake's Complete is the queue's.
type recordsOf struct{ *fake }

func (r recordsOf) Complete(_ context.Context, id string, c records.Completion) (time.Time, error) {
	if err := r.failure("RecordsComplete"); err != nil {
		return time.Time{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.rows[id]; ok {
		return time.Time{}, nil
	}
	r.rows[id] = c
	r.calls = append(r.calls, "RecordsComplete")
	state, at := "none", time.Now()
	if c.CallbackPending {
		state = "pending"
	}
	scan := &records.Scan{ID: id, State: "completed", Outcome: &c.Outcome, Size: c.Size, Caution: c.Caution,
		CautionReasons: c.CautionReasons, CallbackState: &state, CallbackUntil: c.CallbackUntil, CompletedAt: &at,
		Findings: c.Findings, Placement: cmp.Or(c.Placement, "none")}
	if old := r.scans[id]; old != nil {
		scan.StoredAt = old.StoredAt // completing a scan leaves it
	}
	for dst, src := range map[**string]string{&scan.Reason: c.Reason, &scan.SHA256: c.SHA256,
		&scan.Coverage: c.Coverage, &scan.SignatureVersion: c.SignatureVersion} {
		if src != "" {
			v := src
			*dst = &v
		}
	}
	if j := r.jobs[id]; j != nil && j.JobID != "" {
		scan.CallerJobID = &j.JobID
	}
	if j := r.jobs[id]; j != nil && j.Submitter != "" {
		scan.TokenID = &j.Submitter
	}
	if prev := r.scans[id]; prev != nil {
		scan.Resume, scan.Via, scan.TokenID = prev.Resume, prev.Via, cmp.Or(scan.TokenID, prev.TokenID)
		scan.UserID = prev.UserID
	}
	r.scans[id] = scan
	return r.received, nil
}

func (r recordsOf) Get(_ context.Context, id string) (*records.Scan, error) {
	if err := r.failure("Get"); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.scans[id]
	if s == nil {
		return nil, records.ErrNotFound
	}
	c := *s
	return &c, nil
}

func (r recordsOf) Unfinished(_ context.Context, olderThan time.Time) ([]records.Scan, error) {
	if err := r.failure("Unfinished"); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []records.Scan
	for _, s := range r.unfinished {
		if s.ReceivedAt.Before(olderThan) {
			out = append(out, s)
		}
	}
	return out, nil
}

func (r recordsOf) PendingCallbacks(_ context.Context, olderThan time.Time) ([]records.Scan, error) {
	if err := r.failure("PendingCallbacks"); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []records.Scan
	for _, s := range r.scans {
		if s.CallbackState != nil && *s.CallbackState == callbackPending && s.CompletedAt != nil &&
			s.CompletedAt.Before(olderThan) {
			out = append(out, *s)
		}
	}
	slices.SortFunc(out, func(a, b records.Scan) int { return a.CompletedAt.Compare(*b.CompletedAt) })
	return out, nil
}

func (r recordsOf) Delete(_ context.Context, id string) error {
	if err := r.failure("Delete"); err != nil {
		return err
	}
	r.record("Delete " + id)
	return nil
}

func (r recordsOf) SetResume(_ context.Context, id, address string) error {
	if err := r.failure("SetResume"); err != nil {
		return err
	}
	r.record("SetResume " + id + " " + address)
	return nil
}

func (r recordsOf) Retain(_ context.Context, before time.Time) (int, error) {
	if err := r.failure("Retain"); err != nil {
		return 0, err
	}
	r.record("Retain " + before.UTC().Format(time.RFC3339))
	return 3, nil
}

// Queue, for the lost-scan check.

func (f *fake) Job(_ context.Context, id string) (*queue.Job, error) {
	if err := f.failure("Job"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	j, ok := f.jobs[id]
	if !ok {
		return nil, nil
	}
	cp := *j
	return &cp, nil
}

func (f *fake) Release(_ context.Context, id string) error {
	if err := f.failure("Release"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	j, ok := f.jobs[id]
	switch {
	case !ok:
		return queue.ErrNotFound
	case j.Outcome != "":
		return queue.ErrAlreadyDecided
	case j.Phase != queue.PhaseReserved:
		return queue.ErrPhase
	}
	delete(f.jobs, id)
	f.calls = append(f.calls, "Release "+id)
	return nil
}

func (f *fake) TaskQueued(_ context.Context, kind, id string) (bool, error) {
	if err := f.failure("TaskQueued"); err != nil {
		return false, err
	}
	return f.queued(kind, id), nil
}

func (f *fake) DropWaitingCopy(_ context.Context, id string) (bool, error) {
	if err := f.failure("DropWaitingCopy"); err != nil {
		return false, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.waiting[id] {
		return false, nil
	}
	delete(f.waiting, id)
	f.tasks = slices.DeleteFunc(f.tasks, func(t string) bool { return t == queue.KindPlace+":"+id })
	f.calls = append(f.calls, "DropWaitingCopy "+id)
	return true, nil
}

func (f *fake) Requeue(ctx context.Context, t queue.Task) error {
	f.mu.Lock()
	f.calls = append(f.calls, "Requeue "+t.Kind+":"+t.ScanID)
	f.mu.Unlock()
	return f.Enqueue(ctx, t)
}

func (f *fake) Admitted(context.Context) ([]queue.Admission, error) {
	if err := f.failure("Admitted"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.admitted), nil
}

func (f *fake) Unadmit(_ context.Context, id, owner string) error {
	if err := f.failure("Unadmit"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.admitted = slices.DeleteFunc(f.admitted, func(a queue.Admission) bool { return a.ScanID == id })
	f.calls = append(f.calls, "Unadmit "+id+" "+owner)
	return nil
}

func (r recordsOf) SetCallback(_ context.Context, id, state string, _ *time.Time) error {
	if err := r.failure("SetCallback"); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.scans[id] == nil {
		return records.ErrNotFound
	}
	r.scans[id].CallbackState = &state
	r.calls = append(r.calls, "SetCallback "+state)
	return nil
}

// fetcher serves body for every address, or fails; it keeps what it was asked.
type fetcher struct {
	body  []byte
	err   error // returned before the sink is called
	urls  []string
	token []string
}

func (f *fetcher) Fetch(_ context.Context, rawURL string, token obs.Secret, sink func(io.Reader) error) error {
	f.urls, f.token = append(f.urls, rawURL), append(f.token, string(token))
	if f.err != nil {
		return f.err
	}
	return sink(bytes.NewReader(f.body))
}

// notifier gives its answers in turn, the last for ever, and keeps what it was asked.
type notifier struct {
	answers []sent
	got     []notify.Payload
}

type sent struct {
	result notify.Result
	after  time.Duration
	err    error
}

func (n *notifier) Send(_ context.Context, _ string, p notify.Payload) (notify.Result, time.Duration, error) {
	n.got = append(n.got, p)
	a := n.answers[min(len(n.got), len(n.answers))-1]
	return a.result, a.after, a.err
}

func (r recordsOf) SetRunning(ctx context.Context, id string) error {
	return r.fake.SetRunning(ctx, id)
}

// pinger answers PING with err.
type pinger struct{ err error }

func (p *pinger) Ping(context.Context) error { return p.err }

func (p *pinger) Versions() map[string]string { return map[string]string{"magic": "1"} }

// versioner answers VERSION.
type versioner struct {
	v   engine.Version
	err error
}

func (v *versioner) Version(context.Context) (engine.Version, error) { return v.v, v.err }

// fakePipeline gives the answers a test sets.
type fakePipeline struct {
	prepared pipeline.Prepared
	result   *pipeline.PartResult
	split    *pipeline.Split
	part     pipeline.PartResult
	err      error
	got      pipeline.Artefact
	walk     *pipeline.Split    // a whole scan asks for a walk
	real     *pipeline.Pipeline // for Result
	blocked  bool               // the artefact is on a list
	during   func()             // runs while a part is scanned
	// prepare, when set, answers Prepare from the artefact; gets counts the calls.
	prepare func(pipeline.Artefact) pipeline.Prepared
	gets    int
	// needs is a scan that stops for a password, until there is one.
	needs bool
}

func (p *fakePipeline) Prepare(ctx context.Context, a pipeline.Artefact) (pipeline.Prepared, error) {
	p.got = a
	if p.err != nil {
		return pipeline.Prepared{}, p.err
	}
	// Read the artefact, as the real one does, so that a failing store is met.
	body, err := a.Reader.Open(ctx)
	if err != nil {
		return pipeline.Prepared{}, fmt.Errorf("pipeline: opening the artefact: %w", err)
	}
	defer func() { _ = body.Close() }()
	if _, err := io.Copy(io.Discard, body); err != nil {
		return pipeline.Prepared{}, fmt.Errorf("pipeline: reading: %w", err)
	}
	p.gets++
	if p.prepare != nil {
		return p.prepare(a), nil
	}
	return p.prepared, nil
}

func (p *fakePipeline) Split(pipeline.Artefact) *pipeline.Split { return p.split }

func (p *fakePipeline) Scan(_ context.Context, a pipeline.Artefact, _ func(queue.Part) error) (pipeline.Scanned, error) {
	p.got = a
	if p.during != nil {
		p.during()
	}
	if p.needs && len(a.Passwords) == 0 && (p.walk == nil || a.Split != nil) {
		return pipeline.Scanned{NeedsPassword: true}, nil
	}
	if p.walk != nil && a.Split == nil {
		return pipeline.Scanned{Walk: p.walk, Result: pipeline.PartResult{PUA: true}}, p.err
	}
	if p.result == nil {
		return pipeline.Scanned{}, p.err
	}
	return pipeline.Scanned{Single: true, Result: *p.result}, p.err
}

func (p *fakePipeline) Part(context.Context, pipeline.Artefact, queue.Part) (pipeline.PartResult, error) {
	if p.during != nil {
		p.during()
	}
	return p.part, p.err
}

func (p *fakePipeline) Blocked(int64, pipeline.Hashes) bool { return p.blocked }

func (p *fakePipeline) RARVersion(context.Context) string { return "none" }

func (p *fakePipeline) Result(ctx context.Context, job *queue.Job, parts map[string]queue.PartResult) (pipeline.Result, error) {
	return p.real.Result(ctx, job, parts)
}

// env is a worker on fakes, with clamd ready.
type env struct {
	f         *fake
	p         *fakePipeline
	inspector *pinger
	clamd     *pinger
	fetch     *fetcher
	notify    *notifier
	w         *Worker
}

func newEnv(t *testing.T) *env {
	t.Helper()
	f := newFake()
	e := &env{f: f, p: &fakePipeline{real: pipeline.New(nil, nil, nil, nil, 1, config.Defaults)}, inspector: &pinger{},
		clamd: &pinger{}}
	sig := NewSignatures(&versioner{v: engine.Version{Engine: "1.5.5", Signature: "daily-1"}})
	sig.check(t.Context())
	snap := &config.Snapshot{Settings: config.Defaults()}
	e.fetch, e.notify = &fetcher{}, &notifier{answers: []sent{{result: notify.Delivered}}}
	e.w = New(Deps{Queue: f, Store: f, Records: recordsOf{f}, Fetcher: e.fetch, Notifier: e.notify, Pipeline: e.p, Inspector: e.inspector, Engine: e.clamd,
		Signatures: sig, Config: func() *config.Snapshot { return snap }})
	e.w.retryDelay = time.Millisecond
	f.profile = e.w.profile(t.Context())
	return e
}

func (f *fake) Event(_ context.Context, id, event string, detail any) error {
	if err := f.failure("Event"); err != nil {
		return err
	}
	f.record(fmt.Sprintf("Event %s %s %v", id, event, detail))
	return nil
}

func (f *fake) Publish(_ context.Context, userID string, _ *queue.Job, e queue.Event) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "Publish")
	f.events = append(f.events, userID+" "+e.Type+" "+e.ScanID)
}

func (f *fake) WriteHeartbeat(_ context.Context, h queue.Heartbeat) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.beats = append(f.beats, h)
	return nil
}

// Placement.

func (f *fake) Head(_ context.Context, key string) (int64, time.Time, error) {
	if err := f.failure("Head"); err != nil {
		return 0, time.Time{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.beforeHead != nil {
		f.beforeHead(key)
	}
	b, ok := f.objects[key]
	if !ok {
		return 0, time.Time{}, store.ErrNotFound
	}
	return int64(len(b)), time.Time{}, nil
}

func (f *fake) Hold(_ context.Context, key string) (time.Time, error) {
	if err := f.failure("Hold"); err != nil {
		return time.Time{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.objects[key]; !ok {
		return time.Time{}, store.ErrNotFound
	}
	f.calls = append(f.calls, "Hold")
	return time.Time{}, nil
}

func (r recordsOf) SetPlacement(_ context.Context, id string, p records.Placement) error {
	if err := r.failure("SetPlacement"); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.scans[id]
	if s == nil {
		return records.ErrNotFound
	}
	r.placements = append(r.placements, p)
	s.Placement = p.State
	s.HeldUntil = p.HeldUntil
	s.PlacementReason = &p.Reason
	if p.State == placementDone || p.State == placementDiscard || p.State == placementDeleted {
		s.StoredAt = p.StoredAt
	}
	if p.State != placementPending {
		s.PlacementChange = nil
	}
	r.calls = append(r.calls, "SetPlacement "+p.State+" "+p.Reason+" "+p.PlacedTo)
	return nil
}

func (r recordsOf) HeldBefore(_ context.Context, t time.Time, limit int) ([]records.Scan, error) {
	if err := r.failure("HeldBefore"); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []records.Scan
	for _, s := range r.scans {
		if s.Placement == placementHeld && s.HeldUntil != nil && s.HeldUntil.Before(t) {
			out = append(out, *s)
		}
	}
	slices.SortFunc(out, func(a, b records.Scan) int { return a.HeldUntil.Compare(*b.HeldUntil) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (r recordsOf) ExpirePlacement(_ context.Context, id, from string) (bool, error) {
	if err := r.failure("ExpirePlacement"); err != nil {
		return false, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.scans[id]
	if s == nil {
		return false, records.ErrNotFound
	}
	if s.Placement != from {
		return false, nil
	}
	s.Placement = placementExpired
	r.calls = append(r.calls, "ExpirePlacement "+from)
	return true, nil
}

func (r recordsOf) Corrections(context.Context, string) (records.Corrected, error) {
	return records.Corrected{}, nil
}

func (r recordsOf) SetStored(_ context.Context, id string, at json.RawMessage) error {
	if err := r.failure("SetStored"); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if row, ok := r.scans[id]; ok {
		row.StoredAt = at
	}
	return nil
}

func (r recordsOf) SharesFileLocked(_ context.Context, id, sha string, at json.RawMessage) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.sharesLocked(id, sha, at)
}

// GiveUp is one step here as it is in the database: the lock is held over the check and the change.
func (r recordsOf) GiveUp(_ context.Context, id, sha string, at json.RawMessage, placement string) (bool, error) {
	if err := r.failure("GiveUp"); err != nil {
		return false, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	shared, err := r.sharesLocked(id, sha, at)
	row := r.scans[id]
	if err != nil || !shared || row == nil {
		return false, err
	}
	reason := records.ReasonShared
	row.Placement, row.PlacementReason, row.PlacementChange = placement, &reason, nil
	row.PlacedTo, row.HeldUntil, row.StoredAt = nil, nil, nil
	return true, nil
}

func (r recordsOf) sharesLocked(id, sha string, at json.RawMessage) (bool, error) {
	var want storage.At
	if err := json.Unmarshal(at, &want); err != nil {
		return false, err
	}
	for _, s := range r.scans {
		var got storage.At
		if s.ID == id || s.SHA256 == nil || *s.SHA256 != sha || len(s.StoredAt) == 0 ||
			s.Placement != placementDone && s.Placement != placementPending && s.Placement != placementHeld {
			continue
		}
		if json.Unmarshal(s.StoredAt, &got) == nil && storage.SameFile(got, want) {
			return true, nil
		}
	}
	return false, nil
}

func (r recordsOf) AbandonChange(_ context.Context, id, reason string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if s := r.scans[id]; s != nil && s.Placement == placementPending && s.PlacementChange != nil {
		s.Placement, s.PlacementChange, s.PlacementReason = placementDone, nil, &reason
	}
	return nil
}

func (r recordsOf) CountHeld(context.Context) (int, error) {
	if err := r.failure("CountHeld"); err != nil {
		return 0, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, s := range r.scans {
		if s.Placement == placementHeld {
			n++
		}
	}
	return n, nil
}

func (r recordsOf) PendingPlacements(_ context.Context, olderThan time.Time) ([]records.Scan, error) {
	if err := r.failure("PendingPlacements"); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []records.Scan
	for _, s := range r.scans {
		if s.Placement == placementPending && s.CompletedAt != nil && s.CompletedAt.Before(olderThan) {
			out = append(out, *s)
		}
	}
	slices.SortFunc(out, func(a, b records.Scan) int { return a.CompletedAt.Compare(*b.CompletedAt) })
	return out, nil
}
