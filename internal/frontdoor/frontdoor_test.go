package frontdoor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers"
	"github.com/getkin/kin-openapi/routers/gorillamux"
	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/identity"
	"github.com/chitonscan/chitonscan/internal/problem"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/records"
	"github.com/chitonscan/chitonscan/internal/storage"
)

const testMax = 64 << 10

// testLocations are the locations of the tests: builds is alice's and takes both uploads and references; shared is the
// group g-team's; archive takes references only; drop takes uploads only; nobody's is bob's alone.
func testLocations() map[string]config.Location {
	return map[string]config.Location{
		"builds":  {Name: "builds", Type: "volume", Path: "/v", Users: []string{"alice"}, Deliver: true, Reference: true},
		"shared":  {Name: "shared", Type: "volume", Path: "/v", Groups: []string{"g-team"}, Deliver: true, Reference: true},
		"archive": {Name: "archive", Type: "volume", Path: "/v", Users: []string{"alice"}, Reference: true},
		"drop":    {Name: "drop", Type: "volume", Path: "/v", Users: []string{"alice"}, Deliver: true},
		"bobs":    {Name: "bobs", Type: "volume", Path: "/v", Users: []string{"bob"}, Deliver: true, Reference: true},
	}
}

type env struct {
	*fake
	s        *Server
	settings config.Settings
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{fake: newFake(), settings: config.Defaults()}
	e.settings.ScanMaxTotalBytes = testMax
	e.settings.APISyncMax = 1 << 10
	e.settings.APISyncWait = config.Duration(100 * time.Millisecond)
	snapshot := func() *config.Snapshot { return &config.Snapshot{Settings: e.settings, Locations: testLocations()} }
	e.s = New(Deps{Auth: e.fake, Queue: e.fake, Records: e.fake, Store: e.fake, Addresses: e.fake, UploadsMax: 2,
		Locations: storage.New(storage.Deps{Config: snapshot}), Config: snapshot})
	return e
}

// request is a call to the API; who is a key of the fake's principals.
type request struct {
	method, path, who, contentType string
	body                           []byte
	cookie                         bool
	header                         map[string]string
}

func (r request) build(base string) *http.Request {
	req := httptest.NewRequestWithContext(context.Background(), r.method, base+r.path, bytes.NewReader(r.body))
	req.RequestURI = ""
	if r.contentType != "" {
		req.Header.Set("Content-Type", r.contentType)
	}
	switch {
	case r.who == "":
	case r.cookie:
		req.AddCookie(&http.Cookie{Name: identity.CookieName, Value: r.who}) //nolint:gosec // as a client sends it
	default:
		req.Header.Set("Authorization", "Bearer "+r.who)
	}
	for k, v := range r.header {
		req.Header.Set(k, v)
	}
	return req
}

type answer struct {
	status int
	header http.Header
	body   []byte
}

func (a answer) scan(t *testing.T) scanBody {
	t.Helper()
	var b scanBody
	if err := json.Unmarshal(a.body, &b); err != nil || b.ScanID == "" {
		t.Fatalf("not a scan: %d %s", a.status, a.body)
	}
	return b
}

func (a answer) code(t *testing.T) string {
	t.Helper()
	var p struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(a.body, &p); err != nil {
		t.Fatalf("not a problem: %d %s", a.status, a.body)
	}
	return p.Code
}

// do sends r and checks the answer against the contract.
func (e *env) do(t *testing.T, r request) answer {
	t.Helper()
	w := httptest.NewRecorder()
	req := r.build("https://scan.test")
	e.s.Handler().ServeHTTP(w, req)
	a := answer{status: w.Code, header: w.Header(), body: w.Body.Bytes()}
	checkContract(t, r.build("https://scan.test"), a)
	return a
}

func stream(who, query string, body []byte) request {
	return request{method: "POST", path: "/v1/scans" + query, who: who, contentType: "application/octet-stream", body: body}
}

type part struct{ name, file, value string }

func multipartOf(who, query string, parts ...part) request {
	var b bytes.Buffer
	w := multipart.NewWriter(&b)
	for _, p := range parts {
		var pw io.Writer
		if p.file != "" {
			pw, _ = w.CreateFormFile(p.name, p.file)
		} else {
			pw, _ = w.CreateFormField(p.name)
		}
		_, _ = io.WriteString(pw, p.value)
	}
	_ = w.Close()
	return request{method: "POST", path: "/v1/scans" + query, who: who, contentType: w.FormDataContentType(), body: b.Bytes()}
}

// The contract: api/openapi.yaml, and the JSON Schemas.

func router(t *testing.T) routers.Router {
	t.Helper()
	doc, err := openapi3.NewLoader().LoadFromFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := doc.Validate(t.Context()); err != nil {
		t.Fatalf("api/openapi.yaml: %v", err)
	}
	r, err := gorillamux.NewRouter(doc)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func schema(t *testing.T, name string) *jsonschema.Schema {
	t.Helper()
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	for _, f := range []string{"callback", "problem", "scan-result", "scan-request", "webhook-request"} {
		b, err := os.ReadFile("../../schemas/" + f + ".schema.json") //nolint:gosec // the repository's own files
		if err != nil {
			t.Fatal(err)
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		if err := c.AddResource("https://chitonscan.io/schemas/"+f+".schema.json", doc); err != nil {
			t.Fatal(err)
		}
	}
	s, err := c.Compile("https://chitonscan.io/schemas/" + name + ".schema.json")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func checkContract(t *testing.T, req *http.Request, a answer) {
	t.Helper()
	name := "scan-result"
	if a.header.Get("Content-Type") == "application/problem+json" {
		name = "problem"
	}
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(a.body))
	if err != nil {
		t.Fatalf("%s %s: %d with a body that is not JSON: %q", req.Method, req.URL.Path, a.status, a.body)
	}
	if err := schema(t, name).Validate(v); err != nil {
		t.Errorf("%s %s: %d is not a %s: %v\n%s", req.Method, req.URL.Path, a.status, name, err, a.body)
	}
	route, params, err := router(t).FindRoute(req)
	if err != nil {
		return // a path that is not served
	}
	in := &openapi3filter.ResponseValidationInput{
		RequestValidationInput: &openapi3filter.RequestValidationInput{Request: req, Route: route, PathParams: params},
		Status:                 a.status, Header: a.header,
		Options: &openapi3filter.Options{IncludeResponseStatus: true},
	}
	in.SetBodyBytes(a.body)
	if err := openapi3filter.ValidateResponse(t.Context(), in); err != nil {
		t.Errorf("%s %s: %d is not in api/openapi.yaml: %v\n%s", req.Method, req.URL.Path, a.status, err, a.body)
	}
}

// enum is the enum of a property of a schema file, without null.
func enum(t *testing.T, file, property string) []string {
	t.Helper()
	b, err := os.ReadFile("../../schemas/" + file + ".schema.json") //nolint:gosec // the repository's own files
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		Properties map[string]struct {
			Enum []*string `json:"enum"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, v := range s.Properties[property].Enum {
		if v != nil {
			out = append(out, *v)
		}
	}
	slices.Sort(out)
	return out
}

func sorted(s []string) []string {
	s = slices.Clone(s)
	slices.Sort(s)
	return s
}

func TestContractListsMatchTheCode(t *testing.T) {
	all := problem.Codes()
	for name, got := range map[string][2][]string{
		"codes":    {enum(t, "problem", "code"), sorted(all)},
		"outcomes": {enum(t, "scan-result", "outcome"), sorted(queue.Outcomes)},
		"reasons":  {enum(t, "scan-result", "reason"), sorted(queue.Reasons)},
	} {
		if !slices.Equal(got[0], got[1]) {
			t.Errorf("%s: the schema has %v, the code %v", name, got[0], got[1])
		}
	}
	// The OpenAPI document holds its own copy of the two schemas.
	doc, err := openapi3.NewLoader().LoadFromFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for schemaName, file := range map[string]string{"Problem": "problem", "ScanResult": "scan-result"} {
		props := doc.Components.Schemas[schemaName].Value.Properties
		for _, p := range []string{"code", "outcome", "reason", "state", "coverage", "placement"} {
			if props[p] == nil {
				continue
			}
			var got []string
			for _, v := range props[p].Value.Enum {
				if s, ok := v.(string); ok {
					got = append(got, s)
				}
			}
			if !slices.Equal(sorted(got), enum(t, file, p)) {
				t.Errorf("openapi.yaml %s.%s = %v, the schema %v", schemaName, p, got, enum(t, file, p))
			}
		}
		b, err := os.ReadFile("../../schemas/" + file + ".schema.json") //nolint:gosec // the repository's own files
		if err != nil {
			t.Fatal(err)
		}
		var s struct {
			Properties map[string]any `json:"properties"`
		}
		if err := json.Unmarshal(b, &s); err != nil {
			t.Fatal(err)
		}
		if len(s.Properties) != len(props) {
			t.Errorf("openapi.yaml %s has %d properties, the schema %d", schemaName, len(props), len(s.Properties))
		}
		for p := range s.Properties {
			if props[p] == nil {
				t.Errorf("openapi.yaml %s has no %s", schemaName, p)
			}
		}
	}
}

func TestEveryProblemIsInTheSchema(t *testing.T) {
	s := schema(t, "problem")
	for _, code := range problem.Codes() {
		status := problem.Status(code)
		w := httptest.NewRecorder()
		problem.Write(w, problem.New(code), config.RetryAfter)
		v, err := jsonschema.UnmarshalJSON(bytes.NewReader(w.Body.Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Validate(v); err != nil || w.Code != status {
			t.Errorf("%s: %d %s: %v", code, w.Code, w.Body, err)
		}
		retry := status == 429 || status == 503
		if got := w.Header().Get("Retry-After"); (got == "30") != retry {
			t.Errorf("%s: Retry-After %q", code, got)
		}
	}
}

func isTask(t queue.Task, kind, id string) bool { return t.Kind == kind && t.ScanID == id }

func TestSubmitStream(t *testing.T) {
	e := newEnv(t)
	a := e.do(t, stream("alice", "?name=report.pdf&async=true", []byte("hello")))
	if a.status != 202 {
		t.Fatalf("%d %s", a.status, a.body)
	}
	got := a.scan(t)
	if got.State != "received" || got.Outcome != nil || *got.Name != "report.pdf" || a.header.Get("Location") != "/v1/scans/"+got.ScanID {
		t.Errorf("answer: %s, Location %q", a.body, a.header.Get("Location"))
	}
	row, job := e.rows[got.ScanID], e.jobs[got.ScanID]
	if row.Via != "api" || row.Submitter != "ident-alice" || *row.UserID != "u-alice" || *row.TokenID != "t-alice" ||
		row.GroupID != nil || row.Resume == nil || *row.Resume != "" {
		t.Errorf("row: %+v", row)
	}
	const sha = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
	if job.Phase != queue.PhaseActive || job.Stage != queue.StagePrepare || job.Task != queue.KindPrepare ||
		job.SHA256 != sha || job.SHA1 == "" || job.MD5 == "" || job.Size != 5 || job.Entropy < 1.9 || job.Entropy > 2 || // "hello"
		job.Owner != "u-alice" ||
		job.Submitter != "t-alice" || job.Via != "api" || job.QueuedUntil < time.Now().Unix()+3600 {
		t.Errorf("job: %+v", job)
	}
	if string(e.objects["artefacts/"+got.ScanID+"/original"]) != "hello" {
		t.Error("not stored")
	}
	if len(e.tasks) != 1 || !isTask(e.tasks[0], queue.KindPrepare, got.ScanID) {
		t.Errorf("tasks: %+v", e.tasks)
	}
}

func TestSubmitMultipart(t *testing.T) {
	e := newEnv(t)
	a := e.do(t, multipartOf("team", "?async=true", part{name: "archivePassword", value: "s3cret"},
		part{name: "file", file: "a.zip", value: "PK"}))
	if a.status != 202 {
		t.Fatalf("%d %s", a.status, a.body)
	}
	got := a.scan(t)
	row := e.rows[got.ScanID]
	if *got.Name != "a.zip" || *row.FileName != "a.zip" || !slices.Equal(e.passwords[got.ScanID], []string{"s3cret"}) ||
		*row.GroupID != "g-team" || row.UserID != nil || e.jobs[got.ScanID].Owner != "g-team" {
		t.Errorf("answer %s row %+v", a.body, row)
	}
	if string(e.objects["artefacts/"+got.ScanID+"/original"]) != "PK" {
		t.Error("the stored artefact is not the file part")
	}

	// The name parameter is kept in place of the file name.
	a = e.do(t, multipartOf("alice", "?async=true&name=given", part{name: "file", file: "a.zip", value: "PK"}))
	if got := a.scan(t); *got.Name != "given" || *e.rows[got.ScanID].FileName != "given" {
		t.Errorf("%s", a.body)
	}

	// A part's transfer encoding does not change the artefact.
	raw := "--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"q\"\r\n" +
		"Content-Transfer-Encoding: quoted-printable\r\n\r\na=3Db\r\n--b--\r\n"
	a = e.do(t, request{method: "POST", path: "/v1/scans?async=true", who: "alice",
		contentType: "multipart/form-data; boundary=b", body: []byte(raw)})
	if got := string(e.objects["artefacts/"+a.scan(t).ScanID+"/original"]); got != "a=3Db" {
		t.Errorf("stored %q", got)
	}
}

// A multipart upload's file name is in the row as it is inserted, before the artefact is stored.
func TestTheRowHasTheFileNameFromTheStart(t *testing.T) {
	for query, want := range map[string]string{"": "a.zip", "?name=given": "given"} {
		e := newEnv(t)
		var stored []string
		e.onPut = func(f *fake, id string) {
			if row := f.rows[id]; row != nil && row.FileName != nil {
				stored = append(stored, *row.FileName)
			}
		}
		e.do(t, multipartOf("alice", query, part{name: "file", file: "a.zip", value: "PK"}))
		if !slices.Equal(stored, []string{want}) {
			t.Errorf("%q: names while storing %v", query, stored)
		}
	}
}

func TestSynchronous(t *testing.T) {
	e := newEnv(t)
	// The result is published as soon as the scan is queued, before the wait starts: it is not missed.
	e.onEnqueue = func(f *fake, id string) { f.complete(id) }
	e.settings.APISyncWait = config.Duration(30 * time.Second)
	began := time.Now()
	a := e.do(t, stream("alice", "", []byte("x")))
	// A missed end would still be answered with the result, but only once the wait ran out.
	if took := time.Since(began); a.status != 200 || took > 10*time.Second {
		t.Fatalf("%d after %v: %s", a.status, took, a.body)
	}
	e.settings.APISyncWait = config.Duration(100 * time.Millisecond)
	if got := a.scan(t); got.State != "completed" || *got.Outcome != "infected" || len(got.Findings) != 1 ||
		got.Findings[0].Location == nil {
		t.Errorf("%s", a.body)
	}

	// Above api.sync_max, or with async=true, the answer is 202 although the scan is done.
	for _, r := range []request{stream("alice", "", bytes.Repeat([]byte("x"), 2<<10)), stream("alice", "?async=true", []byte("x"))} {
		if a := e.do(t, r); a.status != 202 {
			t.Errorf("%s: %d", r.path, a.status)
		}
	}

	// No result within api.sync_wait is a 202.
	e.onEnqueue = nil
	start := time.Now()
	if a := e.do(t, stream("alice", "", []byte("x"))); a.status != 202 || time.Since(start) < 100*time.Millisecond {
		t.Errorf("%d after %v", a.status, time.Since(start))
	}

	// A wait that cannot be set up does not refuse the scan.
	e.fail["Subscribe"] = errors.New("valkey down")
	if a := e.do(t, stream("alice", "", []byte("x"))); a.status != 202 {
		t.Errorf("%d %s", a.status, a.body)
	}
}

func TestAcceptedDespiteLaterFailures(t *testing.T) {
	for _, method := range []string{"SetResume", "Enqueue", "Get"} {
		e := newEnv(t)
		e.fail[method] = errors.New("down")
		a := e.do(t, multipartOf("alice", "", part{name: "file", file: "f", value: "x"}))
		if a.status != 202 || e.left() != [4]int{1, 1, 1, 0} {
			t.Errorf("%s failing: %d %s, left %v", method, a.status, a.body, e.left())
		}
	}
}

func TestRefusalsLeaveNothing(t *testing.T) {
	down := errors.New("down")
	small := []byte("x")
	for _, tt := range []struct {
		name   string
		r      request
		fail   map[string]error
		status int
		code   string
	}{
		{"no credentials", stream("", "", small), nil, 401, problem.MissingCredentials},
		{"unknown token", stream("nobody", "", small), nil, 401, problem.InvalidCredentials},
		{"database at authentication", stream("alice", "", small), map[string]error{"Authenticate": down}, 503, problem.DependencyUnavailable},
		{"async", stream("alice", "?async=yes", small), nil, 400, problem.Schema},
		{"long name", stream("alice", "?name="+strings.Repeat("a", 256), small), nil, 400, problem.Schema},
		{"name with a NUL", stream("alice", "?name=a%00b", small), nil, 400, problem.Schema},
		{"storage from a token", stream("alice", "?storage=x", small), nil, 400, problem.StorageNotAllowed},
		{"a reference without a location", request{method: "POST", path: "/v1/scans", who: "alice", contentType: "application/json", body: []byte("{}")}, nil, 400, problem.Schema},
		{"no boundary", request{method: "POST", path: "/v1/scans", who: "alice", contentType: "multipart/form-data", body: small}, nil, 415, problem.UnsupportedMediaType},
		{"group required", stream("alice", "", small), map[string]error{"CanSubmit": identity.ErrGroupRequired}, 400, problem.GroupRequired},
		{"group forbidden", stream("alice", "", small), map[string]error{"CanSubmit": identity.ErrGroupForbidden}, 403, problem.GroupForbidden},
		{"permission", stream("alice", "", small), map[string]error{"CanSubmit": identity.ErrPermissionInsufficient}, 403, problem.PermissionInsufficient},
		{"database at CanSubmit", stream("alice", "", small), map[string]error{"CanSubmit": down}, 503, problem.DependencyUnavailable},
		{"queue full", stream("alice", "", small), map[string]error{"Reserve": queue.ErrQueueFull}, 503, problem.QueueFull},
		{"owner share", stream("alice", "", small), map[string]error{"Reserve": queue.ErrOwnerShare}, 429, problem.OwnerShare},
		{"valkey at reserve", stream("alice", "", small), map[string]error{"Reserve": down}, 503, problem.DependencyUnavailable},
		{"database at insert", stream("alice", "", small), map[string]error{"Insert": down}, 503, problem.DependencyUnavailable},
		{"database at a multipart insert", multipartOf("alice", "", part{name: "file", file: "f", value: "x"}), map[string]error{"Insert": down}, 503, problem.DependencyUnavailable},
		{"valkey at the password", multipartOf("alice", "", part{name: "archivePassword", value: "p"}, part{name: "file", file: "f", value: "x"}), map[string]error{"StorePasswords": down}, 503, problem.DependencyUnavailable},
		{"s3", stream("alice", "", small), map[string]error{"Put": down}, 503, problem.DependencyUnavailable},
		{"valkey at activation", stream("alice", "", small), map[string]error{"SetPhase": down}, 503, problem.DependencyUnavailable},
		{"released meanwhile", stream("alice", "", small), map[string]error{"SetPhase": queue.ErrNotFound}, 408, problem.UploadTimeout},
		{"no file part", multipartOf("alice", "", part{name: "archivePassword", value: "p"}), nil, 400, problem.Schema},
		{"another part first", multipartOf("alice", "", part{name: "other", value: "p"}, part{name: "file", file: "f", value: "x"}), nil, 400, problem.Schema},
		{"a part after the file", multipartOf("alice", "", part{name: "file", file: "f", value: "x"}, part{name: "archivePassword", value: "p"}), nil, 400, problem.Schema},
		{"long password", multipartOf("alice", "", part{name: "archivePassword", value: strings.Repeat("p", 1025)}, part{name: "file", file: "f", value: "x"}), nil, 400, problem.Schema},
		{"long file name", multipartOf("alice", "", part{name: "file", file: strings.Repeat("f", 256), value: "x"}), nil, 400, problem.Schema},
		{"multipart cut short", request{method: "POST", path: "/v1/scans", who: "alice", contentType: "multipart/form-data; boundary=b",
			body: []byte("--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"f\"\r\n\r\nabc")}, nil, 400, problem.Schema},
		{"one byte too many", stream("alice", "", make([]byte, testMax+1)), nil, 413, problem.TooLarge},
		{"one byte too many in a part", multipartOf("alice", "", part{name: "file", file: "f", value: strings.Repeat("x", testMax+1)}), nil, 413, problem.TooLarge},
	} {
		e := newEnv(t)
		for k, v := range tt.fail {
			e.fail[k] = v
		}
		a := e.do(t, tt.r)
		if a.status != tt.status || a.code(t) != tt.code {
			t.Errorf("%s: %d %s", tt.name, a.status, a.body)
		}
		// A reservation that SetPhase could not move is the fake's still to hold: releasing is what is checked.
		if left := e.left(); left != [4]int{} && tt.name != "released meanwhile" {
			t.Errorf("%s left %v (reservations, rows, objects, passwords)", tt.name, left)
		}
		if len(e.tasks) != 0 {
			t.Errorf("%s queued %+v", tt.name, e.tasks)
		}
		if len(e.s.uploads) != 0 {
			t.Errorf("%s kept an upload place", tt.name)
		}
	}
}

func TestExactlyTheLargest(t *testing.T) {
	e := newEnv(t)
	if a := e.do(t, stream("alice", "", make([]byte, testMax))); a.status != 202 {
		t.Errorf("stream: %d %s", a.status, a.body)
	}
	// The framing of a multipart body does not count against the artefact.
	r := multipartOf("alice", "", part{name: "file", file: "f", value: strings.Repeat("x", testMax)})
	if a := e.do(t, r); a.status != 202 {
		t.Errorf("multipart: %d %s", a.status, a.body)
	}
}

// unread fails the test if the body is read.
type unread struct{ t *testing.T }

func (u unread) Read([]byte) (int, error) {
	u.t.Error("the body was read")
	return 0, io.EOF
}

func TestDeclaredLengthIsRefusedBeforeReading(t *testing.T) {
	for contentType, length := range map[string]int64{
		"application/octet-stream":        testMax + 1,
		"multipart/form-data; boundary=b": testMax + framing + 1,
	} {
		e := newEnv(t)
		req := httptest.NewRequestWithContext(t.Context(), "POST", "https://scan.test/v1/scans", unread{t})
		req.ContentLength = length
		req.Header.Set("Content-Type", contentType)
		req.Header.Set("Authorization", "Bearer alice")
		w := httptest.NewRecorder()
		e.s.Handler().ServeHTTP(w, req)
		if w.Code != 413 || e.left() != [4]int{} {
			t.Errorf("%s: %d %s", contentType, w.Code, w.Body)
		}
	}
}

func TestCancelledWhileArriving(t *testing.T) {
	cancel := func(f *fake, id string) {
		if err := f.Decide(context.Background(), id, queue.OutcomeFailed, queue.ReasonCancelled); err != nil {
			panic(err)
		}
	}
	// Decided after the body was stored: the scan is finished, not given up.
	e := newEnv(t)
	e.onPut = cancel
	a := e.do(t, stream("alice", "", []byte("x")))
	if a.status != 202 || e.left() != [4]int{1, 1, 1, 0} {
		t.Fatalf("%d %s, left %v", a.status, a.body, e.left())
	}
	id := a.scan(t).ScanID
	if len(e.tasks) != 1 || !isTask(e.tasks[0], queue.KindFinish, id) || e.rows[id].Resume == nil {
		t.Errorf("tasks %+v, row %+v", e.tasks, e.rows[id])
	}

	// Decided while arriving, and then the upload fails: the same, though the client is told of the failure.
	e = newEnv(t)
	e.onPut = cancel
	r := multipartOf("alice", "", part{name: "file", file: "f", value: "x"}, part{name: "extra", value: "y"})
	a = e.do(t, r)
	if a.status != 400 || len(e.tasks) != 1 || e.tasks[0].Kind != queue.KindFinish || len(e.rows) != 1 {
		t.Fatalf("%d %s, tasks %+v, rows %d", a.status, a.body, e.tasks, len(e.rows))
	}
	for _, row := range e.rows {
		if row.Resume == nil || row.FileName == nil || *row.FileName != "f" {
			t.Errorf("row %+v", row)
		}
	}

	// The same by Submit, which has a callback to keep: it is kept, for the callback is still due.
	e = newEnv(t)
	e.onPut = cancel
	if _, err := e.s.Submit(t.Context(), e.principals["alice"],
		Submission{Body: strings.NewReader("--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"f\"\r\n\r\nx\r\n" +
			"--b\r\nContent-Disposition: form-data; name=\"extra\"\r\n\r\ny\r\n--b--\r\n"), Boundary: "b",
			Resume: "https://a.example/cb"}); err == nil {
		t.Fatal("a body with a part after the file was accepted")
	}
	if len(e.rows) != 1 {
		t.Fatalf("rows %d", len(e.rows))
	}
	for _, row := range e.rows {
		if row.Resume == nil || *row.Resume != "https://a.example/cb" {
			t.Errorf("resume of a scan decided while arriving: %v", row.Resume)
		}
	}
}

func seed(e *env, state string, user, group string, phase string) string {
	id := "019389a6-6e8f-7c3a-9a35-5f0d2c1b7e44"
	row := &records.Scan{ID: id, State: state, Placement: "none", ReceivedAt: time.Now()}
	row.UserID, row.GroupID = nonEmpty(user), nonEmpty(group)
	e.rows[id] = row
	if phase != "" {
		e.jobs[id] = &queue.Job{Phase: phase}
	}
	return id
}

func TestGet(t *testing.T) {
	e := newEnv(t)
	id := seed(e, "running", "u-alice", "", "")
	path := "/v1/scans/" + id
	a := e.do(t, request{method: "GET", path: path, who: "alice"})
	if a.status != 200 || a.scan(t).State != "running" {
		t.Errorf("%d %s", a.status, a.body)
	}
	// A session reads with its cookie.
	if a := e.do(t, request{method: "GET", path: path, who: "session", cookie: true}); a.status != 200 {
		t.Errorf("session: %d %s", a.status, a.body)
	}
	for name, r := range map[string]request{
		"another's scan": {method: "GET", path: path, who: "bob"},
		"no such scan":   {method: "GET", path: "/v1/scans/019389a6-0000-7000-8000-000000000000", who: "alice"},
		"not an id":      {method: "GET", path: "/v1/scans/nonsense", who: "alice"},
	} {
		if a := e.do(t, r); a.status != 404 || a.code(t) != problem.NotFound {
			t.Errorf("%s: %d %s", name, a.status, a.body)
		}
	}
	e.complete(id)
	if a := e.do(t, request{method: "GET", path: path, who: "alice"}); a.scan(t).Outcome == nil {
		t.Errorf("%s", a.body)
	}
	e.fail["CanView"] = errors.New("down")
	if a := e.do(t, request{method: "GET", path: path, who: "alice"}); a.status != 503 {
		t.Errorf("%d %s", a.status, a.body)
	}
	e.fail["Get"] = errors.New("down")
	if a := e.do(t, request{method: "GET", path: path, who: "alice"}); a.status != 503 {
		t.Errorf("%d %s", a.status, a.body)
	}
}

func TestCancel(t *testing.T) {
	cancel := func(e *env, who string) answer {
		return e.do(t, request{method: "POST", path: "/v1/scans/019389a6-6e8f-7c3a-9a35-5f0d2c1b7e44/cancel", who: who})
	}
	for _, phase := range []string{queue.PhaseReserved, queue.PhaseActive} {
		e := newEnv(t)
		id := seed(e, "received", "u-alice", "g-team", phase)
		if a := cancel(e, "alice"); a.status != 202 {
			t.Fatalf("%s: %d %s", phase, a.status, a.body)
		}
		if j := e.jobs[id]; j.Outcome != queue.OutcomeFailed || j.Reason != queue.ReasonCancelled {
			t.Errorf("%s: %+v", phase, j)
		}
		// A scan still arriving is finished by its upload.
		if queued := len(e.tasks) == 1; queued != (phase == queue.PhaseActive) {
			t.Errorf("%s: tasks %+v", phase, e.tasks)
		}
		if a := cancel(e, "alice"); a.status != 409 || a.code(t) != problem.AlreadyCompleted {
			t.Errorf("twice: %d %s", a.status, a.body)
		}
	}

	e := newEnv(t)
	seed(e, "running", "u-alice", "g-team", queue.PhaseActive)
	// The group's token sees the scan but did not submit it; bob does not see it at all.
	if a := cancel(e, "team"); a.status != 403 || a.code(t) != problem.PermissionInsufficient {
		t.Errorf("viewer: %d %s", a.status, a.body)
	}
	if a := cancel(e, "bob"); a.status != 404 {
		t.Errorf("stranger: %d %s", a.status, a.body)
	}
	e.fail["Decide"] = errors.New("down")
	if a := cancel(e, "alice"); a.status != 503 {
		t.Errorf("%d %s", a.status, a.body)
	}
	if len(e.tasks) != 0 {
		t.Errorf("tasks %+v", e.tasks)
	}

	e = newEnv(t)
	seed(e, "completed", "u-alice", "", "")
	if a := cancel(e, "alice"); a.status != 409 {
		t.Errorf("completed: %d %s", a.status, a.body)
	}
}

func TestPassword(t *testing.T) {
	const path = "/v1/scans/019389a6-6e8f-7c3a-9a35-5f0d2c1b7e44/password"
	send := func(e *env, who, body string) answer {
		return e.do(t, request{method: "POST", path: path, who: who, cookie: true, contentType: "application/json",
			body: []byte(body)})
	}
	const good = `{"password": "sec ret"}`

	// The submitter's session gives it: the scan is active again, names the resume, and the resume is queued.
	e := newEnv(t)
	id := seed(e, "running", "u-alice", "", queue.PhaseAwaitingPassword)
	a := send(e, "session", good)
	if a.status != 202 || a.header.Get("Location") != "/v1/scans/"+id {
		t.Fatalf("%d %v %s", a.status, a.header, a.body)
	}
	if j := e.jobs[id]; j.Phase != queue.PhaseActive || j.Task != queue.KindScanResume || !slices.Equal(e.passwords[id], []string{"sec ret"}) {
		t.Errorf("job %+v, password %q", j, e.passwords[id])
	}
	if len(e.tasks) != 1 || e.tasks[0].Kind != queue.KindScanResume || e.tasks[0].ScanID != id {
		t.Errorf("tasks %+v", e.tasks)
	}
	// Again: it is not waiting now.
	if a := send(e, "session", good); a.status != 409 || a.code(t) != problem.NotAwaitingPassword {
		t.Errorf("twice: %d %s", a.status, a.body)
	}

	// Not waiting, or decided while it waited (a cancel, a revoked permission): refused, and nothing is kept.
	for name, phase := range map[string]string{"running": queue.PhaseActive, "reserved": queue.PhaseReserved, "done": queue.PhaseDone} {
		e = newEnv(t)
		seed(e, "running", "u-alice", "", phase)
		if a := send(e, "session", good); a.status != 409 || a.code(t) != problem.NotAwaitingPassword {
			t.Errorf("%s: %d %s", name, a.status, a.body)
		}
	}
	e = newEnv(t)
	id = seed(e, "running", "u-alice", "", queue.PhaseAwaitingPassword)
	e.jobs[id].Outcome, e.jobs[id].Reason = queue.OutcomeFailed, queue.ReasonCancelled
	if a := send(e, "session", good); a.status != 409 || a.code(t) != problem.NotAwaitingPassword {
		t.Errorf("decided: %d %s", a.status, a.body)
	}
	if _, kept := e.passwords[id]; kept || len(e.tasks) != 0 {
		t.Errorf("a password for a decided scan was kept (%q) or resumed (%+v)", e.passwords[id], e.tasks)
	}

	// Only the submitter's session. A token is not one; a group's member who did not submit may see, not answer; a
	// stranger does not see the scan.
	e = newEnv(t)
	seed(e, "running", "u-alice", "g-team", queue.PhaseAwaitingPassword)
	for who, want := range map[string]int{"alice": 403, "team": 403, "bobsession": 404} {
		r := request{method: "POST", path: path, who: who, contentType: "application/json", body: []byte(good)}
		r.cookie = who == "bobsession"
		if a := e.do(t, r); a.status != want {
			t.Errorf("%s: %d %s", who, a.status, a.body)
		}
	}
	if a := e.do(t, request{method: "POST", path: path, who: "nobody", cookie: true, contentType: "application/json",
		body: []byte(good)}); a.status != 401 {
		t.Errorf("no session: %d %s", a.status, a.body)
	}
	if len(e.passwords) != 0 {
		t.Error("a refused request kept a password")
	}

	// A body that is not a password of one to 1024 bytes in the one field.
	for name, body := range map[string]string{
		"empty": `{"password": ""}`, "missing": `{}`, "null": `{"password": null}`, "not JSON": `sec ret`,
		"another field": `{"password": "x", "extra": 1}`, "two values": `{"password": "x"} {"password": "y"}`,
		"too long": `{"password": "` + strings.Repeat("a", 1025) + `"}`,
	} {
		e = newEnv(t)
		seed(e, "running", "u-alice", "", queue.PhaseAwaitingPassword)
		if a := send(e, "session", body); a.status != 400 || a.code(t) != problem.Schema {
			t.Errorf("%s: %d %s", name, a.status, a.body)
		}
		if len(e.passwords) != 0 {
			t.Errorf("%s: kept", name)
		}
	}
	e = newEnv(t)
	seed(e, "running", "u-alice", "", queue.PhaseAwaitingPassword)
	if a := send(e, "session", `{"password": "`+strings.Repeat("a", 1024)+`"}`); a.status != 202 {
		t.Errorf("1024 bytes: %d %s", a.status, a.body)
	}

	// A form posted from another site does not give it.
	e = newEnv(t)
	seed(e, "running", "u-alice", "", queue.PhaseAwaitingPassword)
	r := request{method: "POST", path: path, who: "session", cookie: true, contentType: "application/json", body: []byte(good),
		header: map[string]string{"Sec-Fetch-Site": "cross-site"}}
	if a := e.do(t, r); a.status != 403 || a.code(t) != problem.CSRF {
		t.Errorf("cross-site: %d %s", a.status, a.body)
	}

	// Valkey down: refused, and nothing is half done; if only the queuing fails, the scan is active with the resume
	// named, and the lost-scan check queues it.
	e = newEnv(t)
	id = seed(e, "running", "u-alice", "", queue.PhaseAwaitingPassword)
	e.fail["SetPhase"] = errors.New("down")
	if a := send(e, "session", good); a.status != 503 || e.jobs[id].Phase != queue.PhaseAwaitingPassword {
		t.Errorf("SetPhase down: %d %s", a.status, a.body)
	}
	delete(e.fail, "SetPhase")
	e.fail["Enqueue"] = errors.New("down")
	if a := send(e, "session", good); a.status != 503 || e.jobs[id].Phase != queue.PhaseActive || e.jobs[id].Task != queue.KindScanResume {
		t.Errorf("Enqueue down: %d %s", a.status, a.body)
	}
}

// endless is a body that never stops, and counts what was read of it.
type endless struct {
	prefix string
	n      int64
}

func (b *endless) Read(p []byte) (int, error) {
	if b.n > 64<<20 {
		return 0, io.ErrUnexpectedEOF
	}
	for i := range p {
		if int(b.n)+i < len(b.prefix) {
			p[i] = b.prefix[int(b.n)+i]
		} else {
			p[i] = 'a'
		}
	}
	b.n += int64(len(p))
	return len(p), nil
}

// A password request is read only as far as a password could go.
func TestPasswordBodyIsBounded(t *testing.T) {
	e := newEnv(t)
	seed(e, "running", "u-alice", "", queue.PhaseAwaitingPassword)
	body := &endless{prefix: `{"password": "`}
	req := httptest.NewRequestWithContext(t.Context(), "POST", "https://scan.test/v1/scans/019389a6-6e8f-7c3a-9a35-5f0d2c1b7e44/password", body)
	req.AddCookie(&http.Cookie{Name: identity.CookieName, Value: "session"}) //nolint:gosec // as a client sends it
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	e.s.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest || body.n > maxPasswordBody+64<<10 {
		t.Errorf("%d after reading %d bytes", w.Code, body.n)
	}
}

func TestSessions(t *testing.T) {
	cookie := func(who, path string) request {
		r := stream(who, path, []byte("x"))
		r.cookie = true
		return r
	}
	crossSite := cookie("session", "?storage=x")
	crossSite.header = map[string]string{"Sec-Fetch-Site": "cross-site"}
	otherOrigin := cookie("session", "?storage=x")
	otherOrigin.header = map[string]string{"Origin": "https://elsewhere.test"}
	tokenCrossSite := stream("alice", "?async=true", []byte("x"))
	tokenCrossSite.header = map[string]string{"Sec-Fetch-Site": "cross-site"}
	for _, tt := range []struct {
		name   string
		r      request
		status int
		code   string
	}{
		{"cross-site", crossSite, 403, problem.CSRF},
		{"another origin", otherOrigin, 403, problem.CSRF},
		{"no storage", cookie("session", ""), 400, problem.StorageRequired},
		{"storage", cookie("session", "?storage=x"), 403, problem.StorageNotOffered},
		{"password to change", cookie("change", "?storage=x"), 403, problem.PasswordChangeRequired},
		{"second factor", cookie("mfa", "?storage=x"), 401, problem.MFARequired},
		{"unknown session", cookie("nobody", ""), 401, problem.InvalidCredentials},
		{"a token is not a forgery", tokenCrossSite, 202, ""},
	} {
		e := newEnv(t)
		a := e.do(t, tt.r)
		if a.status != tt.status || tt.code != "" && a.code(t) != tt.code {
			t.Errorf("%s: %d %s", tt.name, a.status, a.body)
		}
	}
}

func TestUnservedPaths(t *testing.T) {
	e := newEnv(t)
	for _, r := range []request{
		{method: "GET", path: "/v1/scans", who: "alice"},
		{method: "POST", path: "/v1/scans/019389a6-6e8f-7c3a-9a35-5f0d2c1b7e44/other", who: "alice"},
		{method: "GET", path: "/"},
	} {
		if a := e.do(t, r); a.status != 404 || a.code(t) != problem.NotFound {
			t.Errorf("%s %s: %d %s", r.method, r.path, a.status, a.body)
		}
	}
}

// Over TCP, where a body can be slow and a server can stop.

func listen(t *testing.T, e *env) (base string, stop context.CancelFunc, done chan error) {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	srv := e.s.server()
	done = make(chan error, 1)
	go func() { done <- e.s.serve(ctx, srv, func() error { return srv.Serve(ln) }) }()
	t.Cleanup(func() {
		cancel()
		_ = srv.Close()
	})
	return "http://" + ln.Addr().String(), cancel, done
}

// slow starts an upload whose body the test writes as it likes.
func slow(t *testing.T, base string) (*io.PipeWriter, chan answer) {
	t.Helper()
	body, w := io.Pipe()
	req, err := http.NewRequestWithContext(t.Context(), "POST", base+"/v1/scans?async=true", body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Authorization", "Bearer alice")
	got := make(chan answer, 1)
	go func() { got <- send(req) }()
	t.Cleanup(func() { _ = w.Close() })
	return w, got
}

func send(req *http.Request) answer {
	res, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}}).Do(req)
	if err != nil {
		return answer{body: []byte(err.Error())}
	}
	defer func() { _ = res.Body.Close() }()
	b, _ := io.ReadAll(res.Body)
	return answer{status: res.StatusCode, header: res.Header, body: b}
}

func await(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for range 500 {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("waited for %s", what)
}

func receive[T any](t *testing.T, what string, c chan T) T {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-time.After(5 * time.Second):
		t.Fatalf("waited for %s", what)
		panic("unreachable")
	}
}

func TestSlowUploadTimesOut(t *testing.T) {
	e := newEnv(t)
	e.s.uploadTimeout = 200 * time.Millisecond
	base, _, _ := listen(t, e)
	w, got := slow(t, base)
	_, _ = w.Write([]byte("a start"))
	a := receive(t, "the refusal", got)
	if a.status != 408 || a.code(t) != problem.UploadTimeout {
		t.Fatalf("%d %s", a.status, a.body)
	}
	await(t, "the upload to be given up", func() bool { return e.left() == [4]int{} })
}

func TestTheDeadlineDoesNotOutliveTheUpload(t *testing.T) {
	e := newEnv(t)
	e.s.uploadTimeout = 100 * time.Millisecond
	e.settings.APISyncWait = config.Duration(400 * time.Millisecond)
	e.onEnqueue = func(f *fake, id string) {
		go func() {
			time.Sleep(250 * time.Millisecond)
			f.complete(id)
		}()
	}
	base, _, _ := listen(t, e)
	req := stream("alice", "", []byte("x")).build(base)
	if a := send(req); a.status != 200 {
		t.Errorf("%d %s", a.status, a.body)
	}
}

// A refused request's body is not waited for.
func TestARefusalDoesNotWaitForTheBody(t *testing.T) {
	e := newEnv(t)
	e.s.unreadTimeout = 200 * time.Millisecond
	base, _, _ := listen(t, e)
	for name, request := range map[string]string{ //nolint:gosec // G101: not a credential
		"no credentials": "POST /v1/scans HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n", //nolint:gosec // G101: not a credential
		"no such scan": "GET /v1/scans/nonsense HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer alice\r\n" +
			"Content-Length: 100\r\n\r\n",
	} {
		c, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", strings.TrimPrefix(base, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = io.WriteString(c, request)
		b, err := io.ReadAll(c)
		_ = c.Close()
		if err != nil || !strings.HasPrefix(string(b), "HTTP/1.1 4") {
			t.Errorf("%s: %q, %v", name, b, err)
		}
	}
}

func TestUploadsPerPod(t *testing.T) {
	e := newEnv(t)
	base, _, _ := listen(t, e)
	first, one := slow(t, base)
	second, two := slow(t, base)
	await(t, "two uploads", func() bool { return len(e.s.uploads) == 2 })
	a := e.do(t, stream("alice", "?async=true", []byte("x")))
	if a.status != 503 || a.code(t) != problem.Uploads {
		t.Errorf("the third: %d %s", a.status, a.body)
	}
	_ = first.Close()
	_ = second.Close()
	for _, c := range []chan answer{one, two} {
		if a := receive(t, "an upload", c); a.status != 202 {
			t.Errorf("%d %s", a.status, a.body)
		}
	}
	if a := e.do(t, stream("alice", "?async=true", []byte("x"))); a.status != 202 {
		t.Errorf("afterwards: %d %s", a.status, a.body)
	}
}

func TestStopping(t *testing.T) {
	e := newEnv(t)
	e.s.stopDelay, e.s.drainTimeout = 100*time.Millisecond, 100*time.Millisecond
	e.settings.APISyncWait = config.Duration(time.Minute)
	base, stop, done := listen(t, e)

	// A synchronous wait, and an upload still arriving.
	waiting := make(chan answer, 1)
	req := stream("alice", "", []byte("x")).build(base)
	go func() { waiting <- send(req) }()
	await(t, "the wait", func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		return len(e.tasks) == 1
	})
	w, uploading := slow(t, base)
	_, _ = w.Write([]byte("a start, "))
	await(t, "the upload", func() bool { return len(e.s.uploads) == 1 })
	if e.s.Ready() != nil {
		t.Error("not ready before stopping")
	}
	stop()
	await(t, "unready", func() bool { return e.s.Ready() != nil })

	if a := receive(t, "the wait to end", waiting); a.status != 202 {
		t.Errorf("synchronous: %d %s", a.status, a.body)
	}
	time.Sleep(3 * e.s.drainTimeout)
	select {
	case err := <-done:
		t.Fatalf("stopped with an upload arriving: %v", err)
	default:
	}
	_, _ = w.Write([]byte("and the end"))
	_ = w.Close()
	a := receive(t, "the upload to end", uploading)
	if a.status != 202 {
		t.Fatalf("the upload: %d %s", a.status, a.body)
	}
	if got := string(e.objects["artefacts/"+a.scan(t).ScanID+"/original"]); got != "a start, and the end" {
		t.Errorf("stored %q", got)
	}
	if err := receive(t, "the server to stop", done); err != nil {
		t.Error(err)
	}
}

// Other requests get drain_timeout.
func TestStoppingEndsOtherRequests(t *testing.T) {
	e := newEnv(t)
	e.s.stopDelay, e.s.drainTimeout = 0, 200*time.Millisecond
	entered := make(chan struct{})
	ended := make(chan time.Time, 1)
	e.s.Records = blocking{e.fake, entered, ended}
	base, stop, done := listen(t, e)
	go send(request{method: "GET", path: "/v1/scans/019389a6-6e8f-7c3a-9a35-5f0d2c1b7e44", who: "alice"}.build(base))
	receive(t, "the request", entered)
	start := time.Now()
	stop()
	if d := receive(t, "the request to end", ended).Sub(start); d < e.s.drainTimeout {
		t.Errorf("ended after %v", d)
	}
	if err := receive(t, "the server to stop", done); err != nil {
		t.Error(err)
	}
}

// blocking is Records whose Get waits for its context to end.
type blocking struct {
	*fake
	entered chan struct{}
	ended   chan time.Time
}

func (b blocking) Get(ctx context.Context, _ string) (*records.Scan, error) {
	close(b.entered)
	<-ctx.Done()
	b.ended <- time.Now()
	return nil, ctx.Err()
}

// Outermost wraps the whole API: it sees an unauthenticated request, which the API refuses, and one for a route the
// API does not have, before anything else does.
func TestOutermostSeesEveryRequest(t *testing.T) {
	e := newEnv(t)
	var seen []string
	s := New(Deps{Auth: e.fake, Queue: e.fake, Records: e.fake, Store: e.fake, Addresses: e.fake, UploadsMax: 2,
		Config: func() *config.Snapshot { return &config.Snapshot{Settings: e.settings} },
		Outermost: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				seen = append(seen, r.Method+" "+r.URL.Path)
				next.ServeHTTP(w, r)
			})
		}})
	for _, path := range []string{"/v1/scans/x", "/nothing"} {
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
		if rec.Code < 400 {
			t.Errorf("%s answered %d, want a refusal", path, rec.Code)
		}
	}
	if len(seen) != 2 {
		t.Errorf("Outermost saw %v, want both requests", seen)
	}
}
