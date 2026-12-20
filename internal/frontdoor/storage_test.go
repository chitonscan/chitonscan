package frontdoor

import (
	"bytes"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/chitonscan/chitonscan/internal/problem"
	"github.com/chitonscan/chitonscan/internal/queue"
)

func jsonScan(who string, body any) request {
	b, _ := json.Marshal(body)
	return request{method: "POST", path: "/v1/scans", who: who, contentType: "application/json", body: b}
}

// A reference is accepted at once: nothing is stored by ingress, and the worker's prepare reads the artefact.
func TestReferenceAccepted(t *testing.T) {
	e := newEnv(t)
	a := e.do(t, jsonScan("alice", map[string]any{"storage": "builds", "path": "release/app-1.4.2.tar.gz",
		"archivePassword": hookPassword, "group": "payments"}))
	if a.status != http.StatusAccepted {
		t.Fatalf("%d %s", a.status, a.body)
	}
	b := a.scan(t)
	if a.header.Get("Location") != "/v1/scans/"+b.ScanID || b.State != "received" {
		t.Errorf("answer %+v, Location %q", b, a.header.Get("Location"))
	}
	j := e.jobs[b.ScanID]
	if !j.Ref || j.Storage != "builds" || j.Target != "release/app-1.4.2.tar.gz" || j.Via != "api" ||
		j.Phase != queue.PhaseActive || j.Stage != queue.StagePrepare || j.Task != queue.KindPrepare ||
		j.Owner != "g-payments" || j.WebhookJSON != "" || j.SHA256 != "" {
		t.Errorf("job %+v", j)
	}
	row := e.rows[b.ScanID]
	if !row.ByReference || row.Storage == nil || *row.Storage != "builds" || row.Target == nil ||
		*row.Target != "release/app-1.4.2.tar.gz" || row.Resume == nil || *row.Resume != "" || row.Via != "api" {
		t.Errorf("row %+v", row)
	}
	if !slices.Equal(e.passwords[b.ScanID], []string{hookPassword}) || len(e.objects) != 0 {
		t.Error("the password is kept, and nothing is stored")
	}
	if len(e.tasks) != 1 || e.tasks[0].Kind != queue.KindPrepare {
		t.Errorf("tasks %+v", e.tasks)
	}
	// A group token is offered its group's locations.
	if a := e.do(t, jsonScan("team", map[string]any{"storage": "shared", "path": "x"})); a.status != http.StatusAccepted {
		t.Errorf("group token: %d %s", a.status, a.body)
	}
}

func TestReferenceRefusals(t *testing.T) {
	longPath := strings.Repeat("a/", 600)
	for _, tc := range []struct {
		name   string
		r      request
		status int
		code   string
	}{
		{"a session", func() request {
			r := jsonScan("session", map[string]any{"storage": "builds", "path": "x"})
			r.cookie = true
			return r
		}(), 403, problem.PermissionInsufficient},
		{"no credentials", jsonScan("", map[string]any{"storage": "builds", "path": "x"}), 401, problem.MissingCredentials},
		{"not JSON", request{method: "POST", path: "/v1/scans", who: "alice", contentType: "application/json", body: []byte(`{"storage":`)}, 400, problem.InvalidJSON},
		{"an array", request{method: "POST", path: "/v1/scans", who: "alice", contentType: "application/json", body: []byte(`[]`)}, 400, problem.Schema},
		{"an unknown field", jsonScan("alice", map[string]any{"storage": "builds", "path": "x", "name": "n"}), 400, problem.Schema},
		{"no path", jsonScan("alice", map[string]any{"storage": "builds"}), 400, problem.Schema},
		{"no storage", jsonScan("alice", map[string]any{"path": "x"}), 400, problem.Schema},
		{"a wrong type", jsonScan("alice", map[string]any{"storage": "builds", "path": 7}), 400, problem.Schema},
		{"a long password", jsonScan("alice", map[string]any{"storage": "builds", "path": "x", "archivePassword": strings.Repeat("p", maxPassword+1)}), 400, problem.Schema},
		{"a location that is not there", jsonScan("alice", map[string]any{"storage": "nowhere", "path": "x"}), 403, problem.StorageNotOffered},
		{"another user's location", jsonScan("alice", map[string]any{"storage": "bobs", "path": "x"}), 403, problem.StorageNotOffered},
		{"a group's location, not in the group", jsonScan("bob", map[string]any{"storage": "shared", "path": "x"}), 403, problem.StorageNotOffered},
		{"a location that takes no references", jsonScan("alice", map[string]any{"storage": "drop", "path": "x"}), 422, problem.StorageCapability},
		{"an empty path", jsonScan("alice", map[string]any{"storage": "builds", "path": ""}), 400, problem.Schema},
		{"a path out of the location", jsonScan("alice", map[string]any{"storage": "builds", "path": "a/../../x"}), 400, problem.Schema},
		{"an absolute path", jsonScan("alice", map[string]any{"storage": "builds", "path": "/etc/passwd"}), 400, problem.Schema},
		{"a path with a control character", jsonScan("alice", map[string]any{"storage": "builds", "path": "a\u0000b"}), 400, problem.Schema},
		{"a long path", jsonScan("alice", map[string]any{"storage": "builds", "path": longPath}), 400, problem.Schema},
		{"too large", request{method: "POST", path: "/v1/scans", who: "alice", contentType: "application/json",
			body: append([]byte(`{"path":"`), bytes.Repeat([]byte("x"), maxReferenceBody)...)}, 413, problem.TooLarge},
	} {
		e := newEnv(t)
		a := e.do(t, tc.r)
		if a.status != tc.status || a.code(t) != tc.code {
			t.Errorf("%s: %d %s, want %d %s", tc.name, a.status, a.body, tc.status, tc.code)
		}
		if left := e.left(); left != [4]int{} || len(e.tasks) != 0 {
			t.Errorf("%s: left behind %v, tasks %v", tc.name, left, e.tasks)
		}
	}
}

// An interactive upload names the location it is delivered to, and the name it is delivered under.
func TestInteractiveUploadWithStorage(t *testing.T) {
	e := newEnv(t)
	r := stream("session", "?storage=builds&name=report/q4.pdf&async=true", []byte("x"))
	r.cookie = true
	a := e.do(t, r)
	if a.status != http.StatusAccepted {
		t.Fatalf("%d %s", a.status, a.body)
	}
	id := a.scan(t).ScanID
	j := e.jobs[id]
	if j.Storage != "builds" || j.Target != "report/q4.pdf" || j.Ref || j.Via != "ui" {
		t.Errorf("job %+v", j)
	}
	row := e.rows[id]
	if row.Storage == nil || *row.Storage != "builds" || row.Target == nil || *row.Target != "report/q4.pdf" || row.ByReference {
		t.Errorf("row %+v", row)
	}
	// The group's location is offered to a member; the name is optional, and the scan id is then the name.
	r = stream("session", "?storage=shared&async=true", []byte("x"))
	r.cookie = true
	b := e.do(t, r)
	if b.status != http.StatusAccepted || e.jobs[b.scan(t).ScanID].Target != "" {
		t.Errorf("without a name: %d %s", b.status, b.body)
	}
}

func TestInteractiveUploadStorageRefusals(t *testing.T) {
	for _, tc := range []struct {
		name, query, who string
		status           int
		code             string
	}{
		{"no storage", "", "session", 400, problem.StorageRequired},
		{"an empty storage", "?storage=", "session", 400, problem.StorageRequired},
		{"not there", "?storage=nowhere", "session", 403, problem.StorageNotOffered},
		{"another user's", "?storage=bobs", "session", 403, problem.StorageNotOffered},
		{"a group's, not a member", "?storage=shared", "bobsession", 403, problem.StorageNotOffered},
		{"takes no uploads", "?storage=archive", "session", 422, problem.StorageCapability},
		{"a name out of the location", "?storage=builds&name=../x", "session", 400, problem.Schema},
		{"an absolute name", "?storage=builds&name=/x", "session", 400, problem.Schema},
	} {
		e := newEnv(t)
		r := stream(tc.who, tc.query, []byte("x"))
		r.cookie = true
		a := e.do(t, r)
		if a.status != tc.status || a.code(t) != tc.code {
			t.Errorf("%s: %d %s, want %d %s", tc.name, a.status, a.body, tc.status, tc.code)
		}
		if left := e.left(); left != [4]int{} || len(e.tasks) != 0 {
			t.Errorf("%s: left behind %v, tasks %v", tc.name, left, e.tasks)
		}
	}
	// A token's upload may not name one.
	e := newEnv(t)
	if a := e.do(t, stream("alice", "?storage=builds", []byte("x"))); a.status != 400 || a.code(t) != problem.StorageNotAllowed {
		t.Errorf("a token naming storage: %d %s", a.status, a.body)
	}
}

// A webhook may name a location in place of an address; the callback still goes where callbackUrl says.
func TestWebhookReference(t *testing.T) {
	e := newEnv(t)
	a := e.hook(t, "alice", e.body(map[string]any{"artefactUrl": nil, "storage": "builds", "path": "out/app.tar.gz", "jobId": "j1"}))
	if a.status != http.StatusAccepted {
		t.Fatalf("%d %s", a.status, a.body)
	}
	id := a.scan(t).ScanID
	j := e.jobs[id]
	hook, err := j.Webhook()
	if err != nil || hook == nil || hook.URL != "" || hook.CallbackURL != hookCallback || hook.KeyID != "t-alice" {
		t.Errorf("webhook field %+v, %v", hook, err)
	}
	if !j.Ref || j.Storage != "builds" || j.Target != "out/app.tar.gz" || j.Via != "webhook" || j.ExpiresAt == 0 {
		t.Errorf("job %+v", j)
	}
	if row := e.rows[id]; !row.ByReference || row.Resume == nil || *row.Resume != hookCallback {
		t.Errorf("row %+v", row)
	}
	// The callback address is still checked.
	b := e.hook(t, "alice", e.body(map[string]any{"artefactUrl": nil, "storage": "builds", "path": "x", "callbackUrl": "https://blocked.example/x"}))
	if b.status != 400 || b.code(t) != problem.HostNotAllowed {
		t.Errorf("a callback host not allowed: %d %s", b.status, b.body)
	}
}
