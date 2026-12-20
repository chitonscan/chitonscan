package frontdoor

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/chitonscan/chitonscan/internal/obs"
	"github.com/chitonscan/chitonscan/internal/problem"
	"github.com/chitonscan/chitonscan/internal/queue"
)

const (
	hookArtefact = "https://repo.example/files/app-1.4.2.tar.gz?sig=artefact-secret"
	hookCallback = "https://repo.example/hooks/chitonscan?sig=callback-secret"
	hookToken    = "host-credential" //nolint:gosec // a test value
	hookPassword = "archive-password"
)

// body is a webhook request: the defaults, then what a test changes. A nil value removes a field.
func (e *env) body(change map[string]any) []byte {
	m := map[string]any{
		"artefactUrl": hookArtefact, "callbackUrl": hookCallback,
		"expiresAt": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	}
	for k, v := range change {
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
	}
	b, err := json.Marshal(m)
	if err != nil {
		panic(err)
	}
	return b
}

func (e *env) hook(t *testing.T, who string, body []byte) answer {
	t.Helper()
	return e.do(t, request{method: "POST", path: "/v1/webhook", who: who, contentType: "application/json", body: body})
}

func TestWebhookAccepted(t *testing.T) {
	e := newEnv(t)
	requested := testutil.ToFloat64(obs.ScansRequested.WithLabelValues("webhook"))
	expires := time.Now().Add(2 * time.Hour).UTC().Truncate(time.Second)
	a := e.hook(t, "alice", e.body(map[string]any{
		"jobId": "build-4411-artefact-2", "token": hookToken, "archivePassword": hookPassword, "group": "payments",
		"expiresAt": expires.Format(time.RFC3339),
	}))
	if a.status != http.StatusAccepted {
		t.Fatalf("%d %s", a.status, a.body)
	}
	b := a.scan(t)
	if a.header.Get("Location") != "/v1/scans/"+b.ScanID || b.State != "received" || b.JobID == nil || *b.JobID != "build-4411-artefact-2" ||
		b.Outcome != nil || b.Name != nil {
		t.Errorf("answer %+v, Location %q", b, a.header.Get("Location"))
	}

	j := e.jobs[b.ScanID]
	hook, err := j.Webhook()
	if err != nil || hook == nil || *hook != (queue.Webhook{URL: hookArtefact, Token: hookToken, CallbackURL: hookCallback, KeyID: "t-alice"}) {
		t.Errorf("webhook field %+v, %v", hook, err)
	}
	if j.Phase != queue.PhaseActive || j.Stage != queue.StagePrepare || j.Task != queue.KindPrepare || j.Via != "webhook" ||
		j.ExpiresAt != expires.Unix() || j.Owner != "g-payments" || j.Group != "g-payments" || j.Submitter != "t-alice" ||
		j.QueuedUntil == 0 || j.SHA256 != "" {
		t.Errorf("job %+v", j)
	}
	row := e.rows[b.ScanID]
	if row.Via != "webhook" || row.CallerJobID == nil || *row.CallerJobID != "build-4411-artefact-2" || row.Resume == nil ||
		*row.Resume != hookCallback || row.TokenID == nil || *row.TokenID != "t-alice" || row.FileName != nil ||
		row.Submitter != "ident-alice" {
		t.Errorf("row %+v", row)
	}
	if !slices.Equal(e.passwords[b.ScanID], []string{hookPassword}) {
		t.Error("the archive password is stored")
	}
	if len(e.tasks) != 1 || e.tasks[0].Kind != queue.KindPrepare || e.tasks[0].ScanID != b.ScanID {
		t.Errorf("tasks %+v", e.tasks)
	}
	if len(e.objects) != 0 {
		t.Error("nothing is stored by ingress")
	}
	if testutil.ToFloat64(obs.ScansRequested.WithLabelValues("webhook")) != requested+1 {
		t.Error("scans_requested_total{via=webhook}")
	}

	// A group token's webhook is the group's; the alias is accepted; nothing else is required.
	a = e.hook(t, "team", e.body(map[string]any{"artefactUrl": nil, "artifactUrl": hookArtefact}))
	if a.status != http.StatusAccepted || e.jobs[a.scan(t).ScanID].Owner != "g-team" {
		t.Errorf("group token: %d %s", a.status, a.body)
	}
}

func TestWebhookRefusals(t *testing.T) {
	long := strings.Repeat("a", maxURL)
	for _, tc := range []struct {
		name   string
		who    string
		body   func(*env) []byte
		status int
		code   string
		schema bool // whether the schema refuses it too
	}{
		{"a session", "session", (*env).ok, 403, problem.PermissionInsufficient, false},
		{"no credentials", "", (*env).ok, 401, problem.MissingCredentials, false},
		{"not JSON", "alice", raw(`{"callbackUrl":`), 400, problem.InvalidJSON, true},
		{"empty", "alice", raw(``), 400, problem.InvalidJSON, true},
		{"data after", "alice", func(e *env) []byte { return append(e.ok(), []byte(` {}`)...) }, 400, problem.InvalidJSON, true},
		{"an array", "alice", raw(`[]`), 400, problem.Schema, true},
		{"an unknown field", "alice", with(map[string]any{"callback": hookCallback}), 400, problem.Schema, true},
		{"a name in another case", "alice", with(map[string]any{"callbackURL": hookCallback}), 400, problem.Schema, true},
		{"a wrong type", "alice", with(map[string]any{"jobId": 7}), 400, problem.Schema, true},
		{"no callbackUrl", "alice", with(map[string]any{"callbackUrl": nil}), 400, problem.Schema, true},
		{"no expiresAt", "alice", with(map[string]any{"expiresAt": nil}), 400, problem.Schema, true},
		{"no artefact", "alice", with(map[string]any{"artefactUrl": nil}), 400, problem.Schema, true},
		{"both spellings", "alice", with(map[string]any{"artifactUrl": hookArtefact}), 400, problem.Schema, true},
		{"a URL and a storage", "alice", with(map[string]any{"storage": "builds", "path": "x"}), 400, problem.Schema, true},
		{"a storage without a path", "alice", with(map[string]any{"artefactUrl": nil, "storage": "builds"}), 400, problem.Schema, true},
		{"not a time", "alice", with(map[string]any{"expiresAt": "tomorrow"}), 400, problem.Schema, true},
		{"an empty address", "alice", with(map[string]any{"callbackUrl": ""}), 400, problem.Schema, true},
		{"a long artefact address", "alice", with(map[string]any{"artefactUrl": "https://x.example/" + long}), 400, problem.Schema, true},
		{"a long callback address", "alice", with(map[string]any{"callbackUrl": "https://x.example/" + long}), 400, problem.Schema, true},
		{"a long token", "alice", with(map[string]any{"token": strings.Repeat("t", maxToken+1)}), 400, problem.Schema, true},
		{"a long password", "alice", with(map[string]any{"archivePassword": strings.Repeat("p", maxPassword+1)}), 400, problem.Schema, true},
		{"a bad job id", "alice", with(map[string]any{"jobId": "has a space"}), 400, problem.Schema, true},
		{"a long job id", "alice", with(map[string]any{"jobId": strings.Repeat("j", 129)}), 400, problem.Schema, true},
		{"an empty job id", "alice", with(map[string]any{"jobId": ""}), 400, problem.Schema, true},
		{"a reference to a location not offered", "alice", with(map[string]any{"artefactUrl": nil, "storage": "bobs", "path": "x"}), 403, problem.StorageNotOffered, false},
		{"a reference to a location that is not there", "alice", with(map[string]any{"artefactUrl": nil, "storage": "nowhere", "path": "x"}), 403, problem.StorageNotOffered, false},
		{"a reference to a location that takes none", "alice", with(map[string]any{"artefactUrl": nil, "storage": "drop", "path": "x"}), 422, problem.StorageCapability, false},
		{"a reference with a path out of the location", "alice", with(map[string]any{"artefactUrl": nil, "storage": "builds", "path": "../x"}), 400, problem.Schema, false},
		{"a bad artefact address", "alice", with(map[string]any{"artefactUrl": "https://bad.example/x?sig=artefact-secret"}), 400, problem.BadAddress, false},
		{"a bad callback address", "alice", with(map[string]any{"callbackUrl": "http://repo.example/x?sig=callback-secret"}), 400, problem.BadAddress, false},
		{"a host not allowed", "alice", with(map[string]any{"artefactUrl": "https://blocked.example/x"}), 400, problem.HostNotAllowed, false},
		{"a callback host not allowed", "alice", with(map[string]any{"callbackUrl": "https://blocked.example/x"}), 400, problem.HostNotAllowed, false},
		{"already expired", "alice", with(map[string]any{"expiresAt": time.Now().Add(-time.Second).UTC().Format(time.RFC3339)}), 400, problem.Expired, false},
		{"too far ahead", "alice", with(map[string]any{"expiresAt": time.Now().Add(25 * time.Hour).UTC().Format(time.RFC3339)}), 400, problem.BadExpiry, false},
		{"too large", "alice", func(*env) []byte { return append([]byte(`{"jobId":"`), bytes.Repeat([]byte("x"), maxWebhookBody)...) }, 413, problem.TooLarge, false},
	} {
		e := newEnv(t)
		refused := obs.RequestsRefused.WithLabelValues("webhook", tc.code)
		n := testutil.ToFloat64(refused)
		body := tc.body(e)
		a := e.hook(t, tc.who, body)
		if a.status != tc.status || a.code(t) != tc.code {
			t.Errorf("%s: %d %s, want %d %s", tc.name, a.status, a.body, tc.status, tc.code)
		}
		if left := e.left(); left != [4]int{} || len(e.tasks) != 0 {
			t.Errorf("%s: left behind %v, tasks %v", tc.name, left, e.tasks)
		}
		for _, secret := range []string{"artefact-secret", "callback-secret", hookToken, hookPassword} {
			if strings.Contains(string(a.body), secret) {
				t.Errorf("%s: the answer holds %q", tc.name, secret)
			}
		}
		if testutil.ToFloat64(refused) != n+1 {
			t.Errorf("%s: requests_refused_total{via=webhook, code=%s}", tc.name, tc.code)
		}
		if tc.who == "alice" && tc.status <= 413 && tc.code != problem.TooLarge {
			// The schema is the contract: what the code calls a schema error it refuses too, and what it takes it takes.
			if invalid := e.schemaRefuses(t, body); invalid != tc.schema && (tc.code == problem.Schema || tc.code == problem.InvalidJSON) {
				t.Errorf("%s: the schema refuses it: %v, want %v", tc.name, invalid, tc.schema)
			}
		}
	}
}

func (e *env) ok() []byte { return e.body(nil) }

func raw(s string) func(*env) []byte { return func(*env) []byte { return []byte(s) } }

func with(change map[string]any) func(*env) []byte {
	return func(e *env) []byte { return e.body(change) }
}

// schemaRefuses reports whether webhook-request.schema.json refuses a body.
func (e *env) schemaRefuses(t *testing.T, body []byte) bool {
	t.Helper()
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(body))
	if err != nil {
		return true // not JSON
	}
	return schema(t, "webhook-request").Validate(v) != nil
}

// The requests the code takes are the schema's too.
func TestWebhookRequestsAreTheSchemas(t *testing.T) {
	e := newEnv(t)
	for name, change := range map[string]map[string]any{
		"the minimum": nil, "every field": {"jobId": "a.b:c_d-1", "token": "t", "group": "g", "archivePassword": "p"},
		"nulls": {"jobId": nil, "token": nil, "group": nil, "archivePassword": nil}, "the alias": {"artefactUrl": nil, "artifactUrl": hookArtefact},
		"a fractional time":   {"expiresAt": time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)},
		"the longest address": {"artefactUrl": "https://x.example/" + strings.Repeat("a", maxURL-len("https://x.example/"))},
		"the longest token":   {"token": strings.Repeat("t", maxToken)},
	} {
		body := e.body(change)
		if name == "nulls" {
			for k := range change {
				body = bytes.Replace(body, []byte("}"), []byte(fmt.Sprintf(`,%q:null}`, k)), 1)
			}
		}
		if e.schemaRefuses(t, body) {
			t.Errorf("%s: the schema refuses %s", name, body)
		}
		if a := e.hook(t, "alice", body); a.status != http.StatusAccepted {
			t.Errorf("%s: %d %s", name, a.status, a.body)
		}
	}
}

func TestWebhookRepeatedJobID(t *testing.T) {
	e := newEnv(t)
	first := e.hook(t, "alice", e.body(map[string]any{"jobId": "job-1"}))
	id := first.scan(t).ScanID
	left, tasks := e.left(), len(e.tasks)

	again := e.hook(t, "alice", e.body(map[string]any{"jobId": "job-1", "callbackUrl": "https://other.example/x"}))
	if again.status != http.StatusAccepted || again.scan(t).ScanID != id || again.header.Get("Location") != "/v1/scans/"+id {
		t.Errorf("a repeat: %d %s", again.status, again.body)
	}
	if e.left() != left || len(e.tasks) != tasks {
		t.Errorf("a repeat started something: %v, %d tasks", e.left(), len(e.tasks))
	}
	if hook, _ := e.jobs[id].Webhook(); hook.CallbackURL != hookCallback {
		t.Errorf("a repeat changed the scan: %+v", hook)
	}

	// Another owner's job id is its own; no job id is never a repeat.
	if other := e.hook(t, "bob", e.body(map[string]any{"jobId": "job-1"})); other.status != http.StatusAccepted || other.scan(t).ScanID == id {
		t.Errorf("another owner: %d %s", other.status, other.body)
	}
	one, two := e.hook(t, "alice", e.ok()), e.hook(t, "alice", e.ok())
	if one.scan(t).ScanID == two.scan(t).ScanID {
		t.Error("two webhooks with no job id are one scan")
	}

	// A repeat of one still being accepted is asked to come back.
	if err := e.Reserve(t.Context(), queue.Reservation{ScanID: "pending", Owner: "u-alice", JobID: "job-2"}); err != nil {
		t.Fatal(err)
	}
	a := e.hook(t, "alice", e.body(map[string]any{"jobId": "job-2"}))
	if a.status != http.StatusServiceUnavailable || a.code(t) != problem.InProgress || a.header.Get("Retry-After") == "" {
		t.Errorf("in progress: %d %s", a.status, a.body)
	}
	// A released scan's job id is free again.
	if err := e.Release(t.Context(), "pending"); err != nil {
		t.Fatal(err)
	}
	if a := e.hook(t, "alice", e.body(map[string]any{"jobId": "job-2"})); a.status != http.StatusAccepted {
		t.Errorf("after release: %d %s", a.status, a.body)
	}
}

func TestWebhookFailures(t *testing.T) {
	unreachable := errors.New("boom")
	for _, tc := range []struct {
		name, method string
		err          error
		status       int
		code         string
		left         [4]int // what is kept
	}{
		{"valkey down at admission", "Reserve", unreachable, 503, problem.DependencyUnavailable, [4]int{}},
		{"the queue is full", "Reserve", queue.ErrQueueFull, 503, problem.QueueFull, [4]int{}},
		{"the owner's share is full", "Reserve", queue.ErrOwnerShare, 429, problem.OwnerShare, [4]int{}},
		{"PostgreSQL down", "Insert", unreachable, 503, problem.DependencyUnavailable, [4]int{}},
		{"the password is not stored", "StorePasswords", unreachable, 503, problem.DependencyUnavailable, [4]int{}},
		{"the scan is not activated", "SetPhase", unreachable, 503, problem.DependencyUnavailable, [4]int{}},
		{"the authorisation is not read", "CanSubmit", unreachable, 503, problem.DependencyUnavailable, [4]int{}},
	} {
		e := newEnv(t)
		e.fail[tc.method] = tc.err
		a := e.hook(t, "alice", e.body(map[string]any{"archivePassword": hookPassword}))
		if a.status != tc.status || a.code(t) != tc.code {
			t.Errorf("%s: %d %s", tc.name, a.status, a.body)
		}
		if left := e.left(); left != tc.left || len(e.tasks) != 0 {
			t.Errorf("%s: left behind %v, tasks %v", tc.name, left, e.tasks)
		}
	}

	// Once the scan is active it is accepted, whatever happens to its row or its queuing: the lost-scan check puts it right.
	for _, method := range []string{"SetResume", "Enqueue", "Get"} {
		e := newEnv(t)
		e.fail[method] = errors.New("boom")
		a := e.hook(t, "alice", e.ok())
		if a.status != http.StatusAccepted {
			t.Errorf("%s fails: %d %s", method, a.status, a.body)
		}
		if left := e.left(); left[0] != 1 || left[1] != 1 {
			t.Errorf("%s fails: left %v", method, left)
		}
	}

	// Decided while it was being admitted: finish is queued in place of prepare.
	e := newEnv(t)
	e.fail["SetPhase"] = queue.ErrAlreadyDecided
	if a := e.hook(t, "alice", e.ok()); a.status != http.StatusAccepted || len(e.tasks) != 1 || e.tasks[0].Kind != queue.KindFinish {
		t.Errorf("decided: %d %s, tasks %+v", a.status, a.body, e.tasks)
	}
}

// A webhook is never answered from a session, whatever carries it.
func TestWebhookNeedsAToken(t *testing.T) {
	e := newEnv(t)
	for _, r := range []request{
		{method: "POST", path: "/v1/webhook", who: "session", cookie: true, contentType: "application/json", body: e.ok()},
		{method: "POST", path: "/v1/webhook", who: "session", contentType: "application/json", body: e.ok()},
	} {
		if a := e.do(t, r); a.status != http.StatusForbidden || a.code(t) != problem.PermissionInsufficient {
			t.Errorf("%+v: %d %s", r.cookie, a.status, a.body)
		}
	}
	if e.left() != [4]int{} {
		t.Error("a session left something behind")
	}
}
