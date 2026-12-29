package frontdoor

import (
	"errors"
	"maps"
	"net/http"
	"strings"
	"testing"

	"github.com/chitonscan/chitonscan/internal/problem"
	"github.com/chitonscan/chitonscan/internal/storage"
)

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
	if j.Storage != "builds" || j.Target != "report/q4.pdf" || j.ETag != "" || j.Via != "ui" {
		t.Errorf("job %+v", j)
	}
	row := e.rows[id]
	if row.Storage == nil || *row.Storage != "builds" || row.Target == nil || *row.Target != "report/q4.pdf" || row.StoredAt != nil {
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
	// A token's upload may name one, and a group token is offered its group's.
	for who, location := range map[string]string{"alice": "builds", "team": "shared"} {
		e := newEnv(t)
		a := e.do(t, stream(who, "?async=true&name=a.bin&storage="+location, []byte("x")))
		if a.status != http.StatusAccepted {
			t.Fatalf("%s: %d %s", who, a.status, a.body)
		}
		if j := e.jobs[a.scan(t).ScanID]; j.Storage != location || j.Target != "a.bin" || j.Via != "api" {
			t.Errorf("%s: job %+v", who, j)
		}
	}
}

// An upload to a tag location is written there, not to the working bucket, and its row and job say where it is.
func TestUploadToTagLocation(t *testing.T) {
	for _, r := range []request{
		stream("alice", "?async=true&storage=drop&name=in/a.bin", []byte("x")),
		multipartOf("alice", "?async=true&storage=drop&name=in/a.bin", part{name: "file", file: "f", value: "x"}),
	} {
		e := newEnv(t)
		a := e.do(t, r)
		if a.status != http.StatusAccepted {
			t.Fatalf("%d %s", a.status, a.body)
		}
		id := a.scan(t).ScanID
		if j := e.jobs[id]; j.Storage != "drop" || j.Target != "in/a.bin" || j.ETag != "e1" || j.SHA256 == "" || j.Size != 1 {
			t.Errorf("job %+v", j)
		}
		if at := string(e.rows[id].StoredAt); !strings.Contains(at, `"name":"in/a.bin"`) || !strings.Contains(at, `"etag":"e1"`) {
			t.Errorf("stored_at %s", at)
		}
		if _, ok := e.objects["tag/in/a.bin"]; !ok || len(e.objects) != 1 {
			t.Errorf("objects %v", e.objects)
		}
	}
}

// Whatever fails once an upload to a tag location has been written, it is deleted from there.
func TestUploadToTagLocationRefusals(t *testing.T) {
	down := errors.New("down")
	plain := stream("alice", "?storage=drop", []byte("x"))
	for _, tt := range []struct {
		name   string
		r      request
		fail   map[string]error
		status int
		code   string
	}{
		{"the name is taken", plain, map[string]error{"Store": storage.ErrTargetExists}, 409, problem.TargetExists},
		{"the store is down", plain, map[string]error{"Store": down}, 503, problem.DependencyUnavailable},
		{"the database at stored_at", plain, map[string]error{"SetStored": down}, 503, problem.DependencyUnavailable},
		{"valkey at activation", plain, map[string]error{"SetPhase": down}, 503, problem.DependencyUnavailable},
		{"a part after the file", multipartOf("alice", "?storage=drop", part{name: "file", file: "f", value: "x"},
			part{name: "archivePassword", value: "p"}), nil, 400, problem.Schema},
		{"one byte too many", stream("alice", "?storage=drop", make([]byte, testMax+1)), nil, 413, problem.TooLarge},
	} {
		e := newEnv(t)
		maps.Copy(e.fail, tt.fail)
		a := e.do(t, tt.r)
		if a.status != tt.status || a.code(t) != tt.code {
			t.Errorf("%s: %d %s", tt.name, a.status, a.body)
		}
		if left := e.left(); left != [4]int{} || len(e.tasks) != 0 {
			t.Errorf("%s: left %v, queued %v", tt.name, left, e.tasks)
		}
	}
}
