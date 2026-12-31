package mdcompat

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/identity"
	"github.com/chitonscan/chitonscan/internal/obs"
	"github.com/chitonscan/chitonscan/internal/problem"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/records"
)

const scanUUID = "019389a6-6e8f-7c3a-9a35-5f0d2c1b7e44"

// fake is the ingress: it records what it is asked, and answers what it is told to.
type fake struct {
	mu sync.Mutex

	corrected records.Corrected // what is recorded for any content

	auth     *http.Request // the request Authenticate was given
	subs     []Submission
	bodies   []string
	submit   func(Submission) error // the answer to the n-th Submit, by its submission
	cancels  []string
	row      *records.Scan
	progress queue.Progress
	latest   *records.Scan
	hashes   []string
	err      error // returned by Result, Cancel and LatestBySHA256
	status   Status
}

func (f *fake) Authenticate(r *http.Request) (identity.Principal, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.auth = r
	if r.Header.Get("Authorization") == "Bearer csp_session" { // a key that is a session's: it is no key
		return identity.Principal{Kind: identity.KindSession, UserID: "u1"}, nil
	}
	if r.Header.Get("Authorization") != "Bearer csp_good" {
		if r.Header.Get("Authorization") == "" {
			return identity.Principal{}, problem.New(problem.MissingCredentials)
		}
		return identity.Principal{}, problem.New(problem.InvalidCredentials)
	}
	return identity.Principal{Kind: identity.KindPersonal, UserID: "u1", TokenID: "t1"}, nil
}

func (f *fake) Submit(_ context.Context, _ identity.Principal, s Submission) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	body := ""
	if s.Body != nil {
		b, _ := io.ReadAll(s.Body)
		body = string(b)
		s.Body = nil
	}
	f.subs, f.bodies = append(f.subs, s), append(f.bodies, body)
	if f.submit != nil {
		if err := f.submit(s); err != nil {
			return "", err
		}
	}
	return scanUUID, nil
}

func (f *fake) Result(context.Context, identity.Principal, string) (*records.Scan, queue.Progress, error) {
	return f.row, f.progress, f.err
}

func (f *fake) Cancel(_ context.Context, _ identity.Principal, id string) error {
	f.cancels = append(f.cancels, id)
	return f.err
}

func (f *fake) Corrections(context.Context, string) (records.Corrected, error) {
	return f.corrected, nil
}

func (f *fake) LatestBySHA256(_ context.Context, _ identity.Principal, h string) (*records.Scan, error) {
	f.hashes = append(f.hashes, h)
	if f.err != nil {
		return nil, f.err
	}
	if f.latest == nil {
		return nil, problem.New(problem.NotFound)
	}
	return f.latest, nil
}

func (f *fake) Status(context.Context) Status { return f.status }

func settings() config.Settings {
	return config.Settings{ScanMaxWait: config.Duration(time.Hour)}
}

type answer struct {
	status int
	header http.Header
	body   []byte
}

func (a answer) json(t *testing.T) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(a.body, &m); err != nil {
		t.Fatalf("not a JSON object: %s", a.body)
	}
	return m
}

func serve(f *fake, method, path string, body string, headers ...string) answer {
	h := Handler(f, settings)
	r := httptest.NewRequestWithContext(context.Background(), method, path, strings.NewReader(body))
	for i := 0; i+1 < len(headers); i += 2 {
		r.Header.Add(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return answer{w.Code, w.Header(), w.Body.Bytes()}
}

// key is the header of a caller who may submit.
var key = []string{"apikey", "csp_good"}

func TestAuthenticateReadsTheApikeyOnly(t *testing.T) {
	f := &fake{}
	a := serve(f, "GET", "/version", "", "apikey", "csp_good", "Cookie", "chiton_session=abc", "Authorization", "Bearer csp_other")
	if a.status != 200 {
		t.Fatalf("%d %s", a.status, a.body)
	}
	if got := f.auth.Header.Get("Authorization"); got != "Bearer csp_good" {
		t.Errorf("Authorization is %q: the apikey is the key", got)
	}
	if f.auth.Header.Get("Cookie") != "" {
		t.Errorf("the session cookie reached the authentication")
	}

	// A bearer token, or a cookie, with no apikey is no credential.
	f = &fake{}
	for _, headers := range [][]string{
		{"Authorization", "Bearer csp_good"}, {"Cookie", "chiton_session=abc"}, nil,
	} {
		a := serve(f, "GET", "/version", "", headers...)
		if a.status != 401 || a.header.Get("ChitonScan-Error") != problem.MissingCredentials {
			t.Errorf("%v: %d %s, %q", headers, a.status, a.body, a.header.Get("ChitonScan-Error"))
		}
		if a.json(t)["err"] == nil {
			t.Errorf("%v: the body is not {\"err\": …}: %s", headers, a.body)
		}
	}
	// A session is never a caller of the emulation, whatever the authentication says of the key.
	if a := serve(f, "GET", "/version", "", "apikey", "csp_session"); a.status != 401 ||
		a.header.Get("ChitonScan-Error") != problem.InvalidCredentials || len(f.subs) != 0 {
		t.Errorf("a session: %d %s", a.status, a.body)
	}
	// A key that is wrong.
	if a := serve(f, "GET", "/version", "", "apikey", "csp_bad"); a.status != 401 ||
		a.header.Get("ChitonScan-Error") != problem.InvalidCredentials {
		t.Errorf("%d %s", a.status, a.body)
	}
}

func TestUploadTranslation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		headers []string
		want    func(t *testing.T, s Submission)
	}{
		{"the file name is URL-decoded", []string{"filename", "my%20file%C3%A9.zip"}, func(t *testing.T, s Submission) {
			if s.Name != "my fileé.zip" {
				t.Errorf("name %q", s.Name)
			}
		}},
		{"the passwords are decoded and in order, archivepwd first", []string{
			"archivepwd2", "c%20c", "archivepwd", "a", "archivepwd10", "j", "archivepwd1", "b%2Fb", "archivepwd3", "",
		}, func(t *testing.T, s Submission) {
			if got := strings.Join(s.Passwords, "|"); got != "a|b/b|c c|j" {
				t.Errorf("passwords %q", got)
			}
		}},
		{"the metadata header as it came, to be checked and kept", []string{"metadata", `{"repository":"example/app"}`}, func(t *testing.T, s Submission) {
			if s.Metadata != `{"repository":"example/app"}` {
				t.Errorf("metadata %q", s.Metadata)
			}
		}},
		{"no metadata header is no metadata", []string{}, func(t *testing.T, s Submission) {
			if s.Metadata != "" {
				t.Errorf("metadata %q", s.Metadata)
			}
		}},
		{"the callback address", []string{"callbackurl", "https://hook.example/x"}, func(t *testing.T, s Submission) {
			if s.CallbackURL != "https://hook.example/x" || s.DownloadFrom != "" {
				t.Errorf("%+v", s)
			}
		}},
		{"a group by the header", []string{"ChitonScan-Group", "team", "rule", "other"}, func(t *testing.T, s Submission) {
			if s.Group != "team" {
				t.Errorf("group %q", s.Group)
			}
		}},
		{"a group by rule", []string{"rule", "team"}, func(t *testing.T, s Submission) {
			if s.Group != "team" {
				t.Errorf("group %q", s.Group)
			}
		}},
		{"a group by workflow", []string{"workflow", "team"}, func(t *testing.T, s Submission) {
			if s.Group != "team" {
				t.Errorf("group %q", s.Group)
			}
		}},
		{"other headers are ignored", []string{"user_agent", "x", "engines", "y", "global", "z"}, func(t *testing.T, s Submission) {
			if s.Group != "" || len(s.Passwords) != 0 || s.Name != "" {
				t.Errorf("%+v", s)
			}
		}},
	} {
		f := &fake{}
		a := serve(f, "POST", "/file", "the bytes", append(key, tc.headers...)...)
		if a.status != 200 || a.json(t)["data_id"] != strings.ReplaceAll(scanUUID, "-", "") {
			t.Errorf("%s: %d %s", tc.name, a.status, a.body)
			continue
		}
		if len(f.subs) != 1 || f.bodies[0] != "the bytes" {
			t.Errorf("%s: %d submissions, bodies %q", tc.name, len(f.subs), f.bodies)
			continue
		}
		tc.want(t, f.subs[0])
	}
}

// Two headers that name the same number are in the same order every time.
func TestUploadPasswordsAreInAStableOrder(t *testing.T) {
	for range 50 {
		f := &fake{}
		serve(f, "POST", "/file", "x", append(key, "archivepwd1", "b", "archivepwd01", "a", "archivepwd", "z")...)
		if got := strings.Join(f.subs[0].Passwords, ""); got != "zab" {
			t.Fatalf("passwords %q", got)
		}
	}
}

// A metadata header given twice is passed on as the list HTTP reads it as, which is not a JSON object, so that it is
// dropped like any other metadata that breaks a rule: the upload is not refused.
func TestUploadMetadataGivenTwice(t *testing.T) {
	f := &fake{}
	a := serve(f, "POST", "/file", "x", append(key, "metadata", "{}", "metadata", "{}")...)
	if a.status != 200 || len(f.subs) != 1 || f.subs[0].Metadata != "{}, {}" {
		t.Errorf("%d %s, %+v", a.status, a.body, f.subs)
	}
}

func TestUploadByDownloadFrom(t *testing.T) {
	f := &fake{}
	before := time.Now()
	a := serve(f, "POST", "/file", "ignored", append(key, "downloadfrom", "https://repo.example/a.zip")...)
	if a.status != 200 || len(f.subs) != 1 {
		t.Fatalf("%d %s", a.status, a.body)
	}
	s := f.subs[0]
	if s.DownloadFrom != "https://repo.example/a.zip" || f.bodies[0] != "" {
		t.Errorf("%+v, body %q: the artefact is fetched, and the body is not read", s, f.bodies[0])
	}
	if d := s.ExpiresAt.Sub(before); d < 59*time.Minute || d > 61*time.Minute {
		t.Errorf("the artefact is to be fetched within %v: scan.max_wait is an hour", d)
	}
}

// A group that rule or workflow names but the caller cannot submit to is ignored; one that ChitonScan-Group names is a
// refusal.
func TestUploadGroupFromRule(t *testing.T) {
	deny := func(s Submission) error {
		if s.Group != "" {
			return problem.New(problem.GroupForbidden)
		}
		return nil
	}
	f := &fake{submit: deny}
	a := serve(f, "POST", "/file", "x", append(key, "rule", "multiscan")...)
	if a.status != 200 || len(f.subs) != 2 || f.subs[0].Group != "multiscan" || f.subs[1].Group != "" {
		t.Errorf("rule: %d %s, submissions %+v", a.status, a.body, f.subs)
	}
	// The second call is marked as the same upload again, so that its metadata is told of once.
	if f.subs[0].Again || !f.subs[1].Again {
		t.Errorf("Again on the calls: %v, %v", f.subs[0].Again, f.subs[1].Again)
	}
	f = &fake{submit: deny}
	a = serve(f, "POST", "/file", "x", append(key, "ChitonScan-Group", "nope")...)
	if a.status != 403 || len(f.subs) != 1 || a.header.Get("ChitonScan-Error") != problem.GroupForbidden {
		t.Errorf("header: %d %s, submissions %d", a.status, a.body, len(f.subs))
	}
}

func TestUploadRefusals(t *testing.T) {
	many := []string{}
	for _, h := range []string{"archivepwd", "archivepwd1", "archivepwd2", "archivepwd3", "archivepwd4", "archivepwd5",
		"archivepwd6", "archivepwd7", "archivepwd8", "archivepwd9", "archivepwd10"} {
		many = append(many, h, "p")
	}
	for _, tc := range []struct {
		name    string
		headers []string
		ct      string
		status  int
		code    string
	}{
		{"multipart", nil, "multipart/form-data; boundary=x", 400, problem.Schema},
		{"a name that is not URL-encoded", []string{"filename", "%zz"}, "", 400, problem.Schema},
		{"a password that is not URL-encoded", []string{"archivepwd", "%zz"}, "", 400, problem.Schema},
		{"eleven passwords", many, "", 400, problem.Schema},
		{"a password number that is not one", []string{"archivepwd0", "x"}, "", 400, problem.Schema},
	} {
		f := &fake{}
		headers := append(append([]string{}, key...), tc.headers...)
		if tc.ct != "" {
			headers = append(headers, "Content-Type", tc.ct)
		}
		a := serve(f, "POST", "/file", "x", headers...)
		if a.status != tc.status || a.header.Get("ChitonScan-Error") != tc.code || len(f.subs) != 0 {
			t.Errorf("%s: %d %s %q, %d submissions", tc.name, a.status, a.body, a.header.Get("ChitonScan-Error"), len(f.subs))
		}
	}
	// A body of any other type is the file.
	for _, ct := range []string{"", "application/octet-stream", "text/plain", "application/zip"} {
		f := &fake{}
		headers := key
		if ct != "" {
			headers = append(append([]string{}, key...), "Content-Type", ct)
		}
		if a := serve(f, "POST", "/file", "x", headers...); a.status != 200 {
			t.Errorf("content type %q: %d %s", ct, a.status, a.body)
		}
	}
}

func TestEndpoints(t *testing.T) {
	done := time.Date(2026, 12, 2, 10, 41, 7, 0, time.UTC)
	row := &records.Scan{ID: scanUUID, State: "completed", Outcome: ptr("clean"), ReceivedAt: done.Add(-8 * time.Second),
		CompletedAt: &done, SHA256: ptr(strings.Repeat("ab", 32)), Size: ptr(int64(5))}
	sha := strings.Repeat("ab", 32)

	f := &fake{row: row}
	for _, id := range []string{scanUUID, strings.ReplaceAll(scanUUID, "-", ""), strings.ToUpper(scanUUID)} {
		a := serve(f, "GET", "/file/"+id, "", key...)
		if a.status != 200 || a.json(t)["data_id"] != strings.ReplaceAll(scanUUID, "-", "") {
			t.Errorf("result by %s: %d %s", id, a.status, a.body)
		}
	}
	if a := serve(f, "GET", "/file/not-an-id", "", key...); a.status != 404 {
		t.Errorf("a bad id: %d %s", a.status, a.body)
	}

	f = &fake{latest: row}
	if a := serve(f, "GET", "/hash/"+strings.ToUpper(sha), "", key...); a.status != 200 || f.hashes[0] != sha {
		t.Errorf("hash: %d %s, asked for %v", a.status, a.body, f.hashes)
	}
	for _, h := range []string{strings.Repeat("0", 32), strings.Repeat("0", 40), "nothex", strings.Repeat("g", 64)} {
		f := &fake{latest: row}
		a := serve(f, "GET", "/hash/"+h, "", key...)
		if a.status != 404 || a.json(t)[strings.ToUpper(h)] != "Not Found" || len(f.hashes) != 0 {
			t.Errorf("hash %s: %d %s, asked for %v", h, a.status, a.body, f.hashes)
		}
	}
	f = &fake{}
	if a := serve(f, "GET", "/hash/"+sha, "", key...); a.status != 404 || a.json(t)[strings.ToUpper(sha)] != "Not Found" {
		t.Errorf("no scan: %d %s", a.status, a.body)
	}
	f = &fake{err: problem.New(problem.QueueFull)}
	if a := serve(f, "GET", "/hash/"+sha, "", key...); a.status != 503 || a.header.Get("Retry-After") == "" {
		t.Errorf("a failure is not Not Found: %d %s", a.status, a.body)
	}

	f = &fake{}
	a := serve(f, "POST", "/file/"+strings.ReplaceAll(scanUUID, "-", "")+"/cancel", "", key...)
	if a.status != 200 || a.json(t)[strings.ReplaceAll(scanUUID, "-", "")] != "cancelled" || f.cancels[0] != scanUUID {
		t.Errorf("cancel: %d %s %v", a.status, a.body, f.cancels)
	}
	f = &fake{err: problem.New(problem.AlreadyCompleted)}
	if a := serve(f, "POST", "/file/"+scanUUID+"/cancel", "", key...); a.status != 409 {
		t.Errorf("cancel of a completed scan: %d %s", a.status, a.body)
	}

	n := int64(3)
	f = &fake{status: Status{Up: true, Admitted: &n, SignatureVersion: "27100"}}
	if a := serve(f, "GET", "/version", "", key...); a.status != 200 || a.json(t)["product_id"] != "ChitonScan" || a.json(t)["version"] == "" {
		t.Errorf("version: %d %s", a.status, a.body)
	}
	if a := serve(f, "GET", "/status", "", key...); a.status != 200 || a.json(t)["up"] != true || a.json(t)["admitted"] != float64(3) {
		t.Errorf("status: %d %s", a.status, a.body)
	}
	a = serve(f, "GET", "/stat/engines", "", key...)
	var engines []map[string]any
	if err := json.Unmarshal(a.body, &engines); err != nil || len(engines) != 1 || engines[0]["eng_name"] != "ClamAV" ||
		engines[0]["eng_ver"] != "27100" || engines[0]["def_time"] != nil {
		t.Errorf("engines: %d %s", a.status, a.body)
	}
}

func TestEndpointsNotProvided(t *testing.T) {
	for _, tc := range [][2]string{
		{"POST", "/login"}, {"POST", "/logout"}, {"GET", "/admin/license"}, {"POST", "/file/batch"}, {"GET", "/file/x/download"},
		{"DELETE", "/file/" + scanUUID}, {"PUT", "/file"}, {"GET", "/"}, {"GET", "/file"},
	} {
		f := &fake{}
		a := serve(f, tc[0], tc[1], "", key...)
		if a.status != 404 || a.json(t)["err"] != "Endpoint not supported by this server" {
			t.Errorf("%s %s: %d %s", tc[0], tc[1], a.status, a.body)
		}
	}
}

// Refusals counted: each kind of refusal the emulation writes is counted once in requests_refused_total, with via
// metadefender and the native code, and a refusal that is not counted fails here.
func TestRefusalsCounted(t *testing.T) {
	for _, tc := range []struct {
		name    string
		f       *fake
		method  string
		path    string
		headers []string
		ct      string
		status  int
		code    string
	}{
		{"401 with no key", &fake{}, "POST", "/file", nil, "", 401, problem.MissingCredentials},
		{"401 with a wrong key", &fake{}, "POST", "/file", []string{"apikey", "csp_bad"}, "", 401, problem.InvalidCredentials},
		{"401 on another endpoint", &fake{}, "GET", "/status", nil, "", 401, problem.MissingCredentials},
		{"403 for a group", &fake{submit: func(Submission) error { return problem.New(problem.GroupForbidden) }},
			"POST", "/file", append([]string{"ChitonScan-Group", "g"}, key...), "", 403, problem.GroupForbidden},
		{"403 for a session's upload", &fake{submit: func(Submission) error { return problem.New(problem.PermissionInsufficient) }},
			"POST", "/file", key, "", 403, problem.PermissionInsufficient},
		{"400 for multipart", &fake{}, "POST", "/file", key, "multipart/form-data; boundary=x", 400, problem.Schema},
		{"400 for an address", &fake{submit: func(Submission) error { return problem.New(problem.BadAddress) }},
			"POST", "/file", append([]string{"callbackurl", "http://x"}, key...), "", 400, problem.BadAddress},
		{"413", &fake{submit: func(Submission) error { return problem.New(problem.TooLarge) }},
			"POST", "/file", key, "", 413, problem.TooLarge},
		{"503 queue full", &fake{submit: func(Submission) error { return problem.New(problem.QueueFull) }},
			"POST", "/file", key, "", 503, problem.QueueFull},
		{"503 dependency", &fake{submit: func(Submission) error { return problem.Down(problem.DepValkey, io.EOF) }},
			"POST", "/file", key, "", 503, problem.DependencyUnavailable},
		{"429 owner share", &fake{submit: func(Submission) error { return problem.New(problem.OwnerShare) }},
			"POST", "/file", key, "", 429, problem.OwnerShare},
		{"404 for an endpoint not provided", &fake{}, "POST", "/login", key, "", 404, problem.NotFound},
		{"404 for another one, with no key", &fake{}, "GET", "/admin/config", nil, "", 404, problem.NotFound},
	} {
		counter := obs.RequestsRefused.WithLabelValues("metadefender", tc.code)
		before := testutil.ToFloat64(counter)
		headers := tc.headers
		if tc.ct != "" {
			headers = append(append([]string{}, headers...), "Content-Type", tc.ct)
		}
		a := serve(tc.f, tc.method, tc.path, "x", headers...)
		if a.status != tc.status || a.header.Get("ChitonScan-Error") != tc.code {
			t.Errorf("%s: %d %s %q", tc.name, a.status, a.body, a.header.Get("ChitonScan-Error"))
		}
		if got := testutil.ToFloat64(counter) - before; got != 1 {
			t.Errorf("%s: requests_refused_total{via=metadefender,code=%s} rose by %v, want 1", tc.name, tc.code, got)
		}
		if a.status == 503 && a.header.Get("Retry-After") == "" {
			t.Errorf("%s: no Retry-After", tc.name)
		}
	}
}

// An answer that is not a refusal is not counted: a hash that is not found, and a result that is not there.
func TestAnswersNotCounted(t *testing.T) {
	var before float64
	count := func() float64 {
		return testutil.ToFloat64(obs.RequestsRefused.WithLabelValues("metadefender", problem.NotFound))
	}
	before = count()
	f := &fake{err: problem.New(problem.NotFound)}
	serve(f, "GET", "/hash/"+strings.Repeat("a", 64), "", key...)
	serve(f, "GET", "/hash/"+strings.Repeat("a", 32), "", key...)
	serve(f, "GET", "/file/"+scanUUID, "", key...)
	if got := count() - before; got != 0 {
		t.Errorf("not_found rose by %v for answers that are no refusals of a request", got)
	}
}

// problem classifies once: the emulation and the native writer give every code the same status, and the emulation the
// same Retry-After, whatever the code.
func TestStatusOfEveryCodeIsTheNativeOne(t *testing.T) {
	for _, code := range problem.Codes() {
		f := &fake{submit: func(Submission) error { return problem.New(code) }}
		a := serve(f, "POST", "/file", "x", key...)
		native := httptest.NewRecorder()
		problem.Write(native, problem.New(code), config.RetryAfter)
		if a.status != native.Code || a.header.Get("ChitonScan-Error") != code ||
			a.header.Get("Retry-After") != native.Header().Get("Retry-After") {
			t.Errorf("%s: %d %q %q, native %d %q", code, a.status, a.header.Get("ChitonScan-Error"),
				a.header.Get("Retry-After"), native.Code, native.Header().Get("Retry-After"))
		}
		if a.json(t)["err"] == "" {
			t.Errorf("%s: no text in %s", code, a.body)
		}
	}
}

// A request that fails inside is a 500 that tells nothing of why.
func TestInternalErrorsTellNothing(t *testing.T) {
	f := &fake{submit: func(Submission) error { return io.ErrUnexpectedEOF }}
	a := serve(f, "POST", "/file", "x", key...)
	if a.status != 500 || bytes.Contains(a.body, []byte("EOF")) {
		t.Errorf("%d %s", a.status, a.body)
	}
}

func ptr[T any](v T) *T { return &v }
