package worker

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/notify"
	"github.com/chitonscan/chitonscan/internal/obs"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/records"
)

var old = time.Now().Add(-time.Hour)

func ptr[T any](v T) *T { return &v }

// row adds an unfinished row the check lists, received an hour ago.
func (f *fake) row(id, via string, resume *string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := records.Scan{ID: id, Via: via, State: "received", ReceivedAt: old, Resume: resume, TokenID: ptr("token-1")}
	f.unfinished = append(f.unfinished, s)
	cp := s
	f.scans[id] = &cp
}

func (f *fake) called(prefix string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			out = append(out, c)
		}
	}
	return out
}

func TestLostNeverAccepted(t *testing.T) {
	e := newEnv(t)
	e.f.row("s", "api", nil)
	if err := e.w.Lost(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := e.f.called("Delete"); !slices.Equal(got, []string{"Delete s"}) {
		t.Errorf("calls %v", got)
	}
	if _, ok := e.f.rows["s"]; ok {
		t.Error("a scan never accepted is not completed")
	}
}

func TestLostWithValkeysData(t *testing.T) {
	// An upload: completed failed lost, its artefacts deleted, counted once however often the check runs.
	e := newEnv(t)
	e.f.row("s", "api", ptr(""))
	e.f.objects[originalKey("s")] = []byte("x")
	lost := obs.ScansLost.WithLabelValues("api")
	n := testutil.ToFloat64(lost)
	for range 2 {
		if err := e.w.Lost(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	row := e.f.rows["s"]
	if row.Outcome != queue.OutcomeFailed || row.Reason != queue.ReasonLost || row.CallbackPending {
		t.Errorf("row %+v", row)
	}
	if len(e.f.objects) != 0 || e.f.queued(queue.KindCallback, "s") {
		t.Errorf("objects %v, tasks %v", e.f.objects, e.f.tasks)
	}
	if testutil.ToFloat64(lost) != n+1 {
		t.Error("scans_lost_total counts each lost scan once")
	}

	// A webhook: its failure callback queued to resume, signed with the row's token, retried until callback.retry_for.
	e = newEnv(t)
	e.f.row("s", "webhook", ptr(callbackURL))
	before := time.Now()
	if err := e.w.Lost(t.Context()); err != nil {
		t.Fatal(err)
	}
	row = e.f.rows["s"]
	retry := time.Duration(config.Defaults().CallbackRetryFor)
	if row.Reason != queue.ReasonLost || !row.CallbackPending || row.CallbackUntil == nil ||
		row.CallbackUntil.Before(before.Add(retry)) {
		t.Errorf("row %+v", row)
	}
	var p notify.Payload
	if err := json.Unmarshal(e.f.payloads["callback:s"], &p); err != nil {
		t.Fatal(err)
	}
	var body struct{ ScanID, Outcome, Reason string }
	if p.URL != callbackURL || p.TokenID != "token-1" || json.Unmarshal(p.Body, &body) != nil || body.ScanID != "s" ||
		body.Outcome != queue.OutcomeFailed || body.Reason != queue.ReasonLost {
		t.Errorf("payload %+v %s", p, p.Body)
	}
}

func TestLostTimes(t *testing.T) {
	past, future := time.Now().Add(-time.Second).Unix(), time.Now().Add(time.Hour).Unix()
	for _, c := range []struct {
		name   string
		job    queue.Job
		reason string
	}{
		{"past deadline", queue.Job{Deadline: past, QueuedUntil: future}, queue.ReasonTimeout},
		{"never taken", queue.Job{QueuedUntil: past}, queue.ReasonQueueTimeout},
		{"taken in time", queue.Job{Deadline: future, QueuedUntil: past}, ""},
		{"no password", queue.Job{Phase: queue.PhaseAwaitingPassword, Deadline: future, WaitUntil: past}, queue.ReasonPasswordTimeout},
		{"waiting", queue.Job{Phase: queue.PhaseAwaitingPassword, Deadline: future, WaitUntil: future}, ""},
		{"reserved", queue.Job{Phase: queue.PhaseReserved, QueuedUntil: past}, ""},
	} {
		e := newEnv(t)
		e.f.row("s", "api", ptr(""))
		j := c.job
		j.ID, j.Phase, j.Stage, j.Task = "s", cmpOr(j.Phase, queue.PhaseActive), queue.StageParts, ""
		e.f.jobs["s"] = &j
		if err := e.w.Lost(t.Context()); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		got := e.f.job("s")
		if got.Reason != c.reason || (c.reason != "") != e.f.queued(queue.KindFinish, "s") {
			t.Errorf("%s: reason %q, finish queued %v", c.name, got.Reason, e.f.queued(queue.KindFinish, "s"))
		}
	}
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// An accepted scan whose queuing failed after activation: its task is queued again, once.
func TestLostQueuingFailed(t *testing.T) {
	future := time.Now().Add(time.Hour).Unix()
	for _, c := range []struct {
		name, phase, stage, task, outcome, want string
	}{
		{"prepare never queued", queue.PhaseActive, queue.StagePrepare, queue.KindPrepare, "", queue.KindPrepare},
		{"scan never queued", queue.PhaseActive, queue.StageScan, queue.KindScan, "", queue.KindScan},
		{"finish never queued", queue.PhaseActive, queue.StageScan, queue.KindScan, queue.OutcomeClean, queue.KindFinish},
		{"parts are the library's", queue.PhaseActive, queue.StageParts, queue.KindScan, "", ""},
		{"awaiting a password", queue.PhaseAwaitingPassword, queue.StagePrepare, queue.KindPrepare, "", ""},
	} {
		e := newEnv(t)
		e.f.row("s", "api", ptr(""))
		e.f.jobs["s"] = &queue.Job{ID: "s", Phase: c.phase, Stage: c.stage, Task: c.task, Outcome: c.outcome,
			Deadline: future, QueuedUntil: future, WaitUntil: future}
		for range 2 {
			if err := e.w.Lost(t.Context()); err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
		}
		var want []string
		if c.want != "" {
			want = []string{c.want + ":s"}
		}
		if !slices.Equal(e.f.tasks, want) {
			t.Errorf("%s: tasks %v, want %v", c.name, e.f.tasks, want)
		}
		if requeued := e.f.called("Requeue"); (c.want != "") != (len(requeued) > 0) {
			t.Errorf("%s: requeued %v", c.name, requeued) // a task that is gone is queued by Requeue, which frees its id
		}
	}

	// A task that is still there is not queued again.
	e := newEnv(t)
	e.f.row("s", "api", ptr(""))
	e.f.jobs["s"] = &queue.Job{ID: "s", Phase: queue.PhaseActive, Stage: queue.StagePrepare, Task: queue.KindPrepare,
		Deadline: future}
	e.f.tasks = []string{"prepare:s"}
	e.f.fail["Enqueue"] = errors.New("queued twice")
	if err := e.w.Lost(t.Context()); err != nil {
		t.Errorf("a queued task: %v", err)
	}
}

// An accepted scan whose resume write failed: it is given it from the job record, so it is never taken for one that
// was never accepted.
func TestLostResumeFailed(t *testing.T) {
	future := time.Now().Add(time.Hour).Unix()
	for name, c := range map[string]struct {
		job  *queue.Job
		want string
	}{
		"a webhook": {newFake().webhook("s"), "SetResume s " + callbackURL},
		"an upload": {&queue.Job{ID: "s", Phase: queue.PhaseActive, Stage: queue.StageParts, Deadline: future}, "SetResume s "},
	} {
		e := newEnv(t)
		e.f.row("s", "webhook", nil)
		j := *c.job
		j.Stage, j.Task, j.Deadline = queue.StageParts, "", future
		e.f.jobs["s"] = &j
		if err := e.w.Lost(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := e.f.called("SetResume"); !slices.Equal(got, []string{c.want}) || len(e.f.called("Delete")) != 0 {
			t.Errorf("%s: %v, deleted %v", name, got, e.f.called("Delete"))
		}
	}
	// A row that has its resume keeps it.
	e := newEnv(t)
	e.f.row("s", "api", ptr(""))
	e.f.jobs["s"] = &queue.Job{ID: "s", Phase: queue.PhaseActive, Stage: queue.StageParts, Deadline: future}
	_ = e.w.Lost(t.Context())
	if got := e.f.called("SetResume"); len(got) != 0 {
		t.Errorf("SetResume %v", got)
	}
}

func TestLostAdmitted(t *testing.T) {
	stale := time.Now().Add(-config.UploadTimeout - 6*time.Minute)
	young := time.Now().Add(-config.UploadTimeout)
	for _, c := range []struct {
		name  string
		job   *queue.Job
		row   *records.Scan
		at    time.Time
		calls []string
		tasks []string
	}{
		{"a stale reservation", &queue.Job{ID: "s", Phase: queue.PhaseReserved, Owner: "g-1"}, nil, stale,
			[]string{"Release s", "Delete s"}, nil},
		{"a young one", &queue.Job{ID: "s", Phase: queue.PhaseReserved, Owner: "g-1"}, nil, young, nil, nil},
		{"a stale decided one", &queue.Job{ID: "s", Phase: queue.PhaseReserved, Outcome: queue.OutcomeFailed}, nil, stale,
			nil, []string{"finish:s"}},
		{"done", &queue.Job{ID: "s", Phase: queue.PhaseDone, Owner: "g-1"}, nil, young, []string{"Unadmit s g-1"}, nil},
		{"gone, a group's", nil, &records.Scan{ID: "s", GroupID: ptr("g-2"), UserID: ptr("u-1")}, young,
			[]string{"Unadmit s g-2"}, nil},
		{"gone, a user's", nil, &records.Scan{ID: "s", UserID: ptr("u-1")}, young, []string{"Unadmit s u-1"}, nil},
		{"gone, no row", nil, nil, young, []string{"Unadmit s "}, nil},
		{"active", &queue.Job{ID: "s", Phase: queue.PhaseActive, Stage: queue.StageParts}, nil, stale, nil, nil},
	} {
		e := newEnv(t)
		if c.job != nil {
			e.f.jobs["s"] = c.job
		}
		if c.row != nil {
			e.f.scans["s"] = c.row
		}
		e.f.admitted = []queue.Admission{{ScanID: "s", At: c.at}}
		if err := e.w.Lost(t.Context()); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		var calls []string
		for _, call := range e.f.calls {
			if strings.HasPrefix(call, "Release") || strings.HasPrefix(call, "Delete") || strings.HasPrefix(call, "Unadmit") {
				calls = append(calls, call)
			}
		}
		if !slices.Equal(calls, c.calls) || !slices.Equal(e.f.tasks, c.tasks) {
			t.Errorf("%s: calls %v, tasks %v", c.name, calls, e.f.tasks)
		}
	}
}

func TestLostCallbacks(t *testing.T) {
	e := newEnv(t)
	until := time.Now().Add(time.Hour)
	at := time.Now().Add(-10 * time.Minute)
	pending := callbackPending
	e.f.scans["s"] = &records.Scan{ID: "s", Via: "webhook", Outcome: ptr(queue.OutcomeClean), CallbackState: &pending,
		CallbackUntil: &until, CompletedAt: &at, Resume: ptr(callbackURL), TokenID: ptr("token-1")}
	if err := e.w.Lost(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(e.f.tasks, []string{"callback:s"}) || !slices.Equal(e.f.called("Requeue"), []string{"Requeue callback:s"}) {
		t.Fatalf("tasks %v, calls %v", e.f.tasks, e.f.calls)
	}
	// Still queued: nothing more.
	if err := e.w.Lost(t.Context()); err != nil || len(e.f.tasks) != 1 {
		t.Errorf("%v, tasks %v", err, e.f.tasks)
	}
	// Recent, or settled: not looked at.
	e = newEnv(t)
	recent := time.Now()
	delivered := callbackDelivered
	e.f.scans["r"] = &records.Scan{ID: "r", Outcome: ptr(queue.OutcomeClean), CallbackState: &pending, CompletedAt: &recent,
		Resume: ptr(callbackURL)}
	e.f.scans["d"] = &records.Scan{ID: "d", Outcome: ptr(queue.OutcomeClean), CallbackState: &delivered, CompletedAt: &at}
	if err := e.w.Lost(t.Context()); err != nil || len(e.f.tasks) != 0 {
		t.Errorf("%v, tasks %v", err, e.f.tasks)
	}

	// Queued again, it still ends at the row's callback_until.
	e = newEnv(t)
	gone := time.Now().Add(-time.Second)
	e.f.scans["s"] = &records.Scan{ID: "s", Outcome: ptr(queue.OutcomeClean), CallbackState: &pending,
		CallbackUntil: &gone, CompletedAt: &at, Resume: ptr(callbackURL)}
	if err := e.w.Lost(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := e.w.Callback(t.Context(), "s", e.f.payloads["callback:s"]); err != nil {
		t.Fatal(err)
	}
	if *e.f.scans["s"].CallbackState != callbackFailed || len(e.notify.got) != 0 {
		t.Errorf("state %s, sent %d", *e.f.scans["s"].CallbackState, len(e.notify.got))
	}
}

// A callback that follows a placement is queued once the placement ends, not while its place task is still to run.
func TestLostCallbackWaitsForItsPlacement(t *testing.T) {
	e := newEnv(t)
	until := time.Now().Add(time.Hour)
	at := time.Now().Add(-10 * time.Minute)
	pending := callbackPending
	e.f.scans["s"] = &records.Scan{ID: "s", Via: "webhook", Outcome: ptr(queue.OutcomeClean), CallbackState: &pending,
		CallbackUntil: &until, CompletedAt: &at, Resume: ptr(callbackURL), TokenID: ptr("token-1"), Placement: placementPending}
	e.f.tasks = append(e.f.tasks, "place:s")
	if err := e.w.Lost(t.Context()); err != nil {
		t.Fatal(err)
	}
	if e.f.queued(queue.KindCallback, "s") {
		t.Errorf("the callback was queued while the placement is pending: %v", e.f.tasks)
	}
}

// Finish and a lost callback build the same payload for the same row.
func TestCallbackBodyIsTheRows(t *testing.T) {
	e := newEnv(t)
	job := finishedWebhook(e)
	if err := e.w.Finish(t.Context(), job); err != nil {
		t.Fatal(err)
	}
	fromFinish := e.f.payloads["callback:s"]
	e.f.tasks, e.f.payloads = nil, map[string]json.RawMessage{}
	e.f.scans["s"].Resume = ptr(callbackURL)
	*e.f.scans["s"].CompletedAt = time.Now().Add(-10 * time.Minute)
	if err := e.w.lostCallback(t.Context(), "s"); err != nil {
		t.Fatal(err)
	}
	fromLost := e.f.payloads["callback:s"]
	var a, b notify.Payload
	_ = json.Unmarshal(fromFinish, &a)
	_ = json.Unmarshal(fromLost, &b)
	if a.URL != b.URL || a.TokenID != b.TokenID {
		t.Errorf("finish %+v, lost %+v", a, b)
	}
	strip := func(body []byte) map[string]any {
		var m map[string]any
		_ = json.Unmarshal(body, &m)
		delete(m, "completedAt") // moved by the test, to make the row old enough
		return m
	}
	if ma, mb := strip(a.Body), strip(b.Body); !jsonEqual(ma, mb) {
		t.Errorf("bodies differ:\n%s\n%s", a.Body, b.Body)
	}
}

func jsonEqual(a, b map[string]any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

func TestLostDependencyDown(t *testing.T) {
	for _, method := range []string{"Unfinished", "Job", "Admitted", "PendingCallbacks", "Decide", "TaskQueued", "Complete"} {
		e := newEnv(t)
		e.f.row("lost", "api", ptr(""))
		e.f.row("old", "api", ptr(""))
		e.f.jobs["old"] = &queue.Job{ID: "old", Phase: queue.PhaseActive, Stage: queue.StageParts,
			Deadline: time.Now().Add(-time.Second).Unix()}
		e.f.admitted = []queue.Admission{{ScanID: "old", At: old}}
		if method == "Complete" {
			e.f.fail["RecordsComplete"] = down
		} else {
			e.f.fail[method] = down
		}
		err := e.w.Lost(t.Context())
		if !errors.Is(err, queue.ErrNotYet) {
			t.Errorf("%s down: %v", method, err)
		}
		if method == "Unfinished" || method == "Job" {
			if _, ok := e.f.rows["lost"]; ok || e.f.job("old").Outcome != "" {
				t.Errorf("%s down: something was decided", method)
			}
		}
	}

	// A scan whose own step fails for another reason is logged, and the next is still taken.
	e := newEnv(t)
	e.f.row("a", "api", ptr(""))
	e.f.row("b", "api", nil)
	e.f.fail["RecordsComplete"] = errors.New("a constraint")
	if err := e.w.Lost(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := e.f.called("Delete"); !slices.Equal(got, []string{"Delete b"}) {
		t.Errorf("the next scan: %v", got)
	}
}

func TestRetention(t *testing.T) {
	e := newEnv(t)
	now := time.Date(2026, 12, 17, 3, 17, 0, 0, time.UTC)
	e.w.now = func() time.Time { return now }
	if err := e.w.Retention(t.Context()); err != nil {
		t.Fatal(err)
	}
	want := "Retain " + now.Add(-time.Duration(config.Defaults().RecordsRetention)).Format(time.RFC3339)
	if got := e.f.called("Retain"); !slices.Equal(got, []string{want}) {
		t.Errorf("%v, want %s", got, want)
	}
	e.f.fail["Retain"] = down
	if err := e.w.Retention(t.Context()); !errors.Is(err, queue.ErrNotYet) {
		t.Errorf("PostgreSQL down: %v", err)
	}
}

func TestPeriodicHandlers(t *testing.T) {
	e := newEnv(t)
	h := e.w.Handlers()
	if h.Periodic[queue.KindLost] == nil || h.Periodic[queue.KindRetention] == nil {
		t.Errorf("periodic handlers %v", h.Periodic)
	}
}
