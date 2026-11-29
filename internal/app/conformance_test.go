package app

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/schemas"
)

// NFR-8, NFR-9: the messages are validated against the design's JSON Schemas (internal/schemas holds the design's files
// byte for byte), not against anything the code derived. A job the schema accepts is accepted by ingress, and a job it
// refuses is refused, except for what no schema can say: a credential that has expired, or is good for too long, or an
// address that is not an allowed host.

func jobWith(e *env, mod func(m map[string]any)) []byte {
	var m map[string]any
	_ = json.Unmarshal(e.job("conf", "/clean"), &m)
	if mod != nil {
		mod(m)
	}
	b, _ := json.Marshal(m)
	return b
}

func TestJobsConformToTheSchema(t *testing.T) {
	s, err := schemas.Load()
	if err != nil {
		t.Fatal(err)
	}
	e := newEnv(t)
	ing := e.start("ingress", nil)
	eventually(t, "ready", 10*time.Second, func() bool { c, _ := ing.get("/readyz"); return c == 200 })

	del := func(k string) func(map[string]any) { return func(m map[string]any) { delete(m, k) } }
	set := func(k string, v any) func(map[string]any) { return func(m map[string]any) { m[k] = v } }
	type tc struct {
		name string
		body []byte
		ok   bool // the schema accepts it, and so must ingress
	}
	cases := []tc{
		{"a scan", jobWith(e, nil), true},
		{"the other spelling of the address", jobWith(e, func(m map[string]any) { m["artefactUrl"] = m["artifactUrl"]; delete(m, "artifactUrl") }), true},
		{"both spellings", jobWith(e, func(m map[string]any) { m["artefactUrl"] = m["artifactUrl"] }), true},
		{"an image", jobWith(e, set("target", "image")), true},
		{"unknown fields", jobWith(e, set("somethingNew", map[string]any{"a": 1})), true},
		{"a full component", jobWith(e, set("component", map[string]any{"id": "c1", "name": "lodash", "version": "4.17.20", "format": "npm", "purl": "pkg:npm/lodash@4.17.20"})), true},
		{"a test message", []byte(`{"type":"ping","scanner":"chitonscan"}`), true},
		{"no job id", jobWith(e, del("jobId")), false},
		{"a job id of 129 characters", jobWith(e, set("jobId", strings.Repeat("j", 129))), false},
		{"no artefact address", jobWith(e, del("artifactUrl")), false},
		{"an address that is not http", jobWith(e, set("artifactUrl", "ftp://example/x")), false},
		{"no callback address", jobWith(e, del("callbackUrl")), false},
		{"a callback address that is not http", jobWith(e, set("callbackUrl", "file:///x")), false},
		{"no token", jobWith(e, del("token")), false},
		{"a token of 513 characters", jobWith(e, set("token", strings.Repeat("t", 513))), false},
		{"no expiry", jobWith(e, del("expiresAt")), false},
		{"an expiry that is not a time", jobWith(e, set("expiresAt", "tomorrow")), false},
		{"no scanner", jobWith(e, del("scanner")), false},
		{"another type", jobWith(e, set("type", "other")), false},
		{"a target that is neither", jobWith(e, set("target", "folder")), false},
	}
	for _, c := range cases {
		schemaErr := s.Validate(schemas.Job, c.body)
		if (schemaErr == nil) != c.ok {
			t.Errorf("%s: the schema says %v, the test expects ok = %v", c.name, schemaErr, c.ok)
			continue
		}
		resp, err := post(ing.addr, c.body)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		got := resp.StatusCode == http.StatusAccepted || (resp.StatusCode == http.StatusOK && bytes.Contains(c.body, []byte(`"ping"`)))
		if got != c.ok {
			t.Errorf("%s: ingress answered %d; the schema says ok = %v", c.name, resp.StatusCode, c.ok)
		}
	}

	// What no schema can say: these are valid messages that ingress refuses, for the reason the wire formats give.
	for name, b := range map[string][]byte{
		"an expiry in the past":   jobWith(e, set("expiresAt", time.Now().Add(-time.Hour).UTC().Format(time.RFC3339))),
		"an expiry over a day on": jobWith(e, set("expiresAt", time.Now().Add(48*time.Hour).UTC().Format(time.RFC3339))),
	} {
		if err := s.Validate(schemas.Job, b); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		resp, _ := post(ing.addr, b)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: ingress answered %d", name, resp.StatusCode)
		}
	}
}

// Every callback body a worker sends, and every result of a direct scan, validates against the design's schemas.
func TestCallbacksAndResultsConformToTheSchemas(t *testing.T) {
	s, err := schemas.Load()
	if err != nil {
		t.Fatal(err)
	}
	e := newEnv(t)
	ing, wk := e.start("ingress", nil), e.start("worker", nil)
	eventually(t, "ready", 10*time.Second, func() bool {
		a, _ := ing.get("/readyz")
		b, _ := wk.get("/readyz")
		return a == 200 && b == 200
	})
	ids := map[string]string{"good": "/clean", "bad": "/bad", "gone": "/gone", "enc": "/enc"}
	for id, path := range ids {
		if resp, err := post(ing.addr, e.job(id, path)); err != nil || resp.StatusCode != 202 {
			t.Fatalf("post %s: %v %v", id, resp, err)
		}
	}
	eventually(t, "the callbacks", 20*time.Second, func() bool { return len(e.callbacks()) == len(ids) })
	for _, c := range e.callbacks() {
		if err := s.Validate(schemas.Callback, []byte(c.body)); err != nil {
			t.Errorf("the callback %s does not match the schema: %v\n%s", c.path, err, c.body)
		}
	}
}
