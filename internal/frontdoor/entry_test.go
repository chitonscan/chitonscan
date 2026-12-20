package frontdoor

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/identity"
	"github.com/chitonscan/chitonscan/internal/problem"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/records"
)

const seeded = "019389a6-6e8f-7c3a-9a35-5f0d2c1b7e44"

func codeOf(t *testing.T, err error) string {
	t.Helper()
	var pe *problem.Error
	if !errors.As(err, &pe) {
		t.Fatalf("not a problem: %v", err)
	}
	return pe.Code
}

func TestSubmitAnUpload(t *testing.T) {
	e := newEnv(t)
	alice := e.principals["alice"]
	var waiter queue.Waiter
	id, err := e.s.Submit(context.Background(), alice, Submission{
		Via: ViaMetadefender, Name: "a.zip", Group: "team", Body: strings.NewReader("hello"), Length: 5,
		Passwords: []string{"s3cret", "second"}, Waiter: &waiter,
	})
	if err != nil {
		t.Fatal(err)
	}
	row, job := e.rows[id], e.jobs[id]
	if row.Via != ViaMetadefender || *row.FileName != "a.zip" || *row.GroupID != "g-team" || job.Via != ViaMetadefender ||
		job.Phase != queue.PhaseActive {
		t.Errorf("row %+v, job %+v", row, job)
	}
	if !slices.Equal(e.passwords[id], []string{"s3cret", "second"}) || string(e.objects["artefacts/"+id+"/original"]) != "hello" {
		t.Errorf("password %q, stored %q", e.passwords[id], e.objects["artefacts/"+id+"/original"])
	}
	if len(e.tasks) != 1 || !isTask(e.tasks[0], queue.KindPrepare, id) {
		t.Errorf("tasks: %+v", e.tasks)
	}
	if waiter != nil {
		t.Error("Submit waited for the result")
	}
}

func TestSubmitRefusals(t *testing.T) {
	e := newEnv(t)
	alice := e.principals["alice"]
	ctx := context.Background()
	body := func() *strings.Reader { return strings.NewReader("x") }
	for name, c := range map[string]struct {
		sub  Submission
		code string
	}{
		"a name with a control character": {Submission{Name: "a\nb", Body: body(), Length: 1}, problem.Schema},
		"more passwords than the most":    {Submission{Body: body(), Length: 1, Passwords: make11()}, problem.Schema},
		"an empty password":               {Submission{Body: body(), Length: 1, Passwords: []string{"a", ""}}, problem.Schema},
		"a password too long": {
			Submission{Body: body(), Length: 1, Passwords: []string{strings.Repeat("p", maxPassword+1)}}, problem.Schema},
		"a body above the limit": {Submission{Body: body(), Length: testMax + 1}, problem.TooLarge},
		"a reference to a location that delivers only": {
			Submission{Reference: true, Storage: "drop", Target: "a"}, problem.StorageCapability},
	} {
		if _, err := e.s.Submit(ctx, alice, c.sub); codeOf(t, err) != c.code {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := e.s.Submit(ctx, alice, Submission{}); err == nil {
		t.Error("a submission with nothing to scan was admitted")
	}
	if _, err := e.s.Submit(ctx, e.principals["session"],
		Submission{Body: body(), Length: 1, Storage: "bobs", Target: "a"}); codeOf(t, err) != problem.StorageNotOffered {
		t.Errorf("a location nobody offers: %v", err)
	}
	// What a session or a token may not do is refused whoever calls Submit.
	for name, c := range map[string]struct {
		who  string
		sub  Submission
		code string
	}{
		"a session's upload that names no storage": {"session", Submission{Body: body(), Length: 1}, problem.StorageRequired},
		"a token's upload that names a storage location": {"alice",
			Submission{Body: body(), Length: 1, Storage: "builds", Target: "a"}, problem.StorageNotAllowed},
		"a session's reference": {"session",
			Submission{Reference: true, Storage: "builds", Target: "a.zip"}, problem.PermissionInsufficient},
	} {
		if _, err := e.s.Submit(ctx, e.principals[c.who], c.sub); codeOf(t, err) != c.code {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A callback is signed with a token's key: a session, or a caller with no token, may not ask for one.
	hook := &Hook{JobID: "job-1", ExpiresAt: time.Now().Add(time.Hour), Record: `{"url":"https://a.example/x"}`}
	noToken := identity.Principal{Kind: identity.KindPersonal, UserID: "u-alice", Name: "ident-alice"}
	for who, p := range map[string]identity.Principal{"a session": e.principals["session"], "a caller with no token": noToken} {
		for what, sub := range map[string]Submission{
			"a webhook":          {Via: viaWebhook, Webhook: hook},
			"a callback address": {Reference: true, Storage: "builds", Target: "a.zip", Resume: "https://a.example/cb"},
		} {
			if _, err := e.s.Submit(ctx, p, sub); codeOf(t, err) != problem.PermissionInsufficient {
				t.Errorf("%s from %s: %v", what, who, err)
			}
		}
	}
	if left := e.left(); left != [4]int{} {
		t.Errorf("left behind: %v", left)
	}
}

func TestSubmitARepeatedJobIsTheScanThatHasIt(t *testing.T) {
	e := newEnv(t)
	alice := e.principals["alice"]
	hook := &Hook{JobID: "job-1", ExpiresAt: time.Now().Add(time.Hour), Record: `{"url":"https://a.example/x"}`}
	first, err := e.s.Submit(context.Background(), alice, Submission{Via: viaWebhook, Webhook: hook})
	if err != nil {
		t.Fatal(err)
	}
	e.jobs[first].Phase = queue.PhaseActive
	again, err := e.s.Submit(context.Background(), alice, Submission{Via: viaWebhook, Webhook: hook})
	if err != nil || again != first || len(e.rows) != 1 {
		t.Errorf("again: %q %v, first %q, %d rows", again, err, first, len(e.rows))
	}
}

// A scan the caller has sent whole is carried through, whether or not the caller stays.
func TestAdmissionOutlivesTheCaller(t *testing.T) {
	alice := newEnv(t).principals["alice"]
	// A request that has gone before its artefact is fetched or its reference read.
	e := newEnv(t)
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	hook := &Hook{JobID: "job-1", ExpiresAt: time.Now().Add(time.Hour), Record: `{"url":"https://a.example/x"}`}
	for name, sub := range map[string]Submission{
		"a webhook":   {Via: viaWebhook, Webhook: hook},
		"a reference": {Reference: true, Storage: "builds", Target: "a.zip"},
	} {
		id, err := e.s.Submit(gone, alice, sub)
		if err != nil || e.jobs[id].Phase != queue.PhaseActive || e.rows[id] == nil {
			t.Errorf("%s: %q %v", name, id, err)
		}
	}
	if len(e.tasks) != 2 {
		t.Errorf("tasks: %+v", e.tasks)
	}

	// A request that goes when the body has been stored.
	e = newEnv(t)
	caller, leave := context.WithCancel(context.Background())
	e.onPut = func(*fake, string) { leave() }
	id, err := e.s.Submit(caller, alice, Submission{Body: strings.NewReader("x"), Length: 1})
	if err != nil || e.jobs[id].Phase != queue.PhaseActive || len(e.tasks) != 1 || !isTask(e.tasks[0], queue.KindPrepare, id) {
		t.Errorf("an upload: %q %v, job %+v, tasks %+v", id, err, e.jobs[id], e.tasks)
	}
}

// The read deadline of an upload is the upload's timeout, and it is cleared when the upload has been read.
func TestTheReadDeadlineIsSetAndCleared(t *testing.T) {
	e := newEnv(t)
	var mu sync.Mutex
	var set []time.Time
	_, err := e.s.Submit(context.Background(), e.principals["alice"], Submission{
		Body: strings.NewReader("x"), Length: 1,
		SetReadDeadline: func(at time.Time) error {
			mu.Lock()
			defer mu.Unlock()
			set = append(set, at)
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(set) != 2 || time.Until(set[0]) < time.Minute || !set[1].IsZero() {
		t.Errorf("deadlines set: %v", set)
	}
}

// A request that waits for the result does not wait when the scan could not be queued.
func TestNoWaitForAScanThatWasNotQueued(t *testing.T) {
	e := newEnv(t)
	e.settings.APISyncWait = config.Duration(5 * time.Second)
	e.fail["Enqueue"] = errors.New("down")
	start := time.Now()
	a := e.do(t, stream("alice", "", []byte("x")))
	if a.status != 202 || time.Since(start) > 2*time.Second {
		t.Errorf("%d after %v", a.status, time.Since(start))
	}
}

func TestResult(t *testing.T) {
	e := newEnv(t)
	alice := e.principals["alice"]
	ctx := context.Background()
	seed(e, "running", "u-alice", "", queue.PhaseActive)
	e.progress[seeded] = queue.Progress{Phase: queue.PhaseActive, Stage: queue.StageScan, Done: 3, Total: 8}
	// With hyphens or without, as the emulation writes it.
	for _, id := range []string{seeded, strings.ReplaceAll(seeded, "-", "")} {
		row, progress, err := e.s.Result(ctx, alice, id)
		if err != nil || row.ID != seeded || progress.Done != 3 || progress.Total != 8 {
			t.Errorf("%s: %+v %+v %v", id, row, progress, err)
		}
	}
	if _, _, err := e.s.Result(ctx, e.principals["bob"], seeded); codeOf(t, err) != problem.NotFound {
		t.Errorf("a stranger's: %v", err)
	}
	if _, _, err := e.s.Result(ctx, alice, "not-an-id"); codeOf(t, err) != problem.NotFound {
		t.Errorf("a bad id: %v", err)
	}
	e.fail["Progress"] = errors.New("down")
	if _, _, err := e.s.Result(ctx, alice, seeded); codeOf(t, err) != problem.DependencyUnavailable {
		t.Errorf("queue down: %v", err)
	}
	// A completed scan needs no progress, and the queue is not asked.
	e.rows[seeded].State = stateCompleted
	if row, progress, err := e.s.Result(ctx, alice, seeded); err != nil || row.State != stateCompleted || progress != (queue.Progress{}) {
		t.Errorf("completed: %+v %v", progress, err)
	}
}

func TestCancelAScan(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	seed(e, "running", "u-alice", "g-team", queue.PhaseActive)
	if err := e.s.Cancel(ctx, e.principals["team"], seeded); codeOf(t, err) != problem.PermissionInsufficient {
		t.Errorf("a viewer's: %v", err)
	}
	if err := e.s.Cancel(ctx, e.principals["bob"], seeded); codeOf(t, err) != problem.NotFound {
		t.Errorf("a stranger's: %v", err)
	}
	if err := e.s.Cancel(ctx, e.principals["alice"], seeded); err != nil || e.jobs[seeded].Reason != queue.ReasonCancelled {
		t.Errorf("the submitter's: %v, %+v", err, e.jobs[seeded])
	}
	if err := e.s.Cancel(ctx, e.principals["alice"], seeded); codeOf(t, err) != problem.AlreadyCompleted {
		t.Errorf("twice: %v", err)
	}
}

func TestMount(t *testing.T) {
	e := newEnv(t)
	type seen struct {
		path string
		ctx  context.Context
	}
	got, release := make(chan seen), make(chan struct{})
	e.s.Mount("/metadefender/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- seen{r.URL.Path, r.Context()}
		<-release
		w.WriteHeader(http.StatusNoContent)
	}))
	// call starts a request, and returns what the handler saw of it while it is still running.
	call := func(method, path string) seen {
		t.Helper()
		go e.s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(context.Background(), method, path, nil))
		return <-got
	}
	if s := call("GET", "/metadefender/file/abc"); s.path != "/file/abc" {
		t.Errorf("the handler saw %q", s.path)
	}
	release <- struct{}{}
	// The server's own routes are as they were.
	if a := e.do(t, request{method: "GET", path: "/v1/nothing", who: "alice"}); a.status != 404 {
		t.Errorf("/v1/nothing: %d", a.status)
	}
	// When the server stops and drain_timeout has passed, a read is ended and an upload runs on.
	read, upload := call("GET", "/metadefender/version"), call("POST", "/metadefender/file")
	if read.ctx.Err() != nil || upload.ctx.Err() != nil {
		t.Fatal("ended before the server stopped")
	}
	e.s.endRequests()
	select {
	case <-read.ctx.Done():
	case <-time.After(time.Second):
		t.Error("a read of the mount was not ended")
	}
	time.Sleep(50 * time.Millisecond)
	if upload.ctx.Err() != nil {
		t.Error("an upload of the mount was ended")
	}
	release <- struct{}{}
	release <- struct{}{}
	for _, prefix := range []string{"metadefender/", "/metadefender"} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%q was accepted", prefix)
				}
			}()
			e.s.Mount(prefix, http.NotFoundHandler())
		}()
	}
}

// make11 is one password more than a scan may have.
func make11() []string {
	out := make([]string, maxPasswords+1)
	for i := range out {
		out[i] = strings.Repeat("p", i+1)
	}
	return out
}

// An address that netguard refuses is refused at admission, whoever asked: the callback's, and the artefact's of a
// scan that fetches one. A callback's address is kept as the row's resume.
func TestSubmitChecksAddresses(t *testing.T) {
	e := newEnv(t)
	alice := e.principals["alice"]
	ctx := context.Background()
	body := func() *strings.Reader { return strings.NewReader("x") }
	hook := func(url string) *Hook {
		return &Hook{ExpiresAt: time.Now().Add(time.Hour), Record: `{"url":"` + url + `"}`, URL: url}
	}
	for name, c := range map[string]struct {
		sub  Submission
		code string
	}{
		"a callback that is no address":       {Submission{Body: body(), Length: 1, Resume: "http://a.example/cb"}, problem.BadAddress},
		"a callback to a host not allowed":    {Submission{Body: body(), Length: 1, Resume: "https://blocked.example/cb"}, problem.HostNotAllowed},
		"an artefact that is no address":      {Submission{Webhook: hook("https://bad.example/a")}, problem.BadAddress},
		"an artefact on a host not allowed":   {Submission{Webhook: hook("https://blocked.example/a")}, problem.HostNotAllowed},
		"an artefact with a callback refused": {Submission{Webhook: hook("https://a.example/a"), Resume: "https://bad.example/cb"}, problem.BadAddress},
	} {
		if _, err := e.s.Submit(ctx, alice, c.sub); codeOf(t, err) != c.code {
			t.Errorf("%s: %v", name, err)
		}
	}
	if left := e.left(); left != [4]int{} {
		t.Errorf("left behind: %v", left)
	}
	id, err := e.s.Submit(ctx, alice, Submission{Body: body(), Length: 1, Resume: "https://a.example/cb"})
	if err != nil || e.rows[id].Resume == nil || *e.rows[id].Resume != "https://a.example/cb" {
		t.Errorf("an upload with a callback: %v, resume %v", err, e.rows[id].Resume)
	}
	id, err = e.s.Submit(ctx, alice, Submission{Webhook: hook("https://a.example/a"), Resume: "https://a.example/cb"})
	if err != nil || e.rows[id].Resume == nil || *e.rows[id].Resume != "https://a.example/cb" {
		t.Errorf("a fetch with a callback: %v, resume %v", err, e.rows[id].Resume)
	}
}

// The newest completed scan of a hash is found among the scans the caller may view, and no others.
func TestLatestBySHA256(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	sha := strings.Repeat("ab", 32)
	at := time.Now()
	add := func(id, user, group string, age time.Duration) {
		done := at.Add(-age)
		e.rows[id] = &records.Scan{ID: id, State: stateCompleted, SHA256: &sha, UserID: nonEmpty(user),
			GroupID: nonEmpty(group), CompletedAt: &done, ReceivedAt: done}
	}
	add("own-old", "u-alice", "", time.Hour)
	add("own-new", "u-alice", "", time.Minute)
	add("group-newest", "u-carol", "g-team", time.Second)
	add("strangers", "u-bob", "g-other", 0)

	for who, want := range map[string]string{"alice": "group-newest", "team": "group-newest"} {
		if row, err := e.s.LatestBySHA256(ctx, e.principals[who], sha); err != nil || row.ID != want {
			t.Errorf("%s: %v, %v", who, row, err)
		}
	}
	// Bob has a scan of his own, and not of the group's, which he may not view.
	if row, err := e.s.LatestBySHA256(ctx, e.principals["bob"], sha); err != nil || row.ID != "strangers" {
		t.Errorf("bob: %v, %v", row, err)
	}
	if _, err := e.s.LatestBySHA256(ctx, e.principals["alice"], strings.Repeat("cd", 32)); codeOf(t, err) != problem.NotFound {
		t.Errorf("another hash: %v", err)
	}
	e.fail["ViewableGroups"] = errors.New("down")
	if _, err := e.s.LatestBySHA256(ctx, e.principals["alice"], sha); codeOf(t, err) != problem.DependencyUnavailable {
		t.Errorf("identity down: %v", err)
	}
	delete(e.fail, "ViewableGroups")
	e.fail["LatestBySHA256"] = errors.New("down")
	if _, err := e.s.LatestBySHA256(ctx, e.principals["alice"], sha); codeOf(t, err) != problem.DependencyUnavailable {
		t.Errorf("records down: %v", err)
	}
}

// Status says whether the service is up and what the queue holds, and leaves out what it cannot ask.
func TestStatus(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	version := "27100"
	done := time.Now()
	e.rows["x"] = &records.Scan{ID: "x", State: stateCompleted, SignatureVersion: &version, CompletedAt: &done}
	e.jobs["a"], e.jobs["b"] = &queue.Job{}, &queue.Job{}
	if s := e.s.Status(ctx); !s.Up || s.Admitted == nil || *s.Admitted != 2 || s.SignatureVersion != version {
		t.Errorf("%+v", s)
	}
	e.fail["AdmittedCount"] = errors.New("down")
	if s := e.s.Status(ctx); !s.Up || s.Admitted != nil || s.SignatureVersion != version {
		t.Errorf("queue down: %+v", s)
	}
	e.s.stopping.Store(true)
	if s := e.s.Status(ctx); s.Up {
		t.Errorf("a stopping server is up: %+v", s)
	}
}
