package app

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/clamd/clamdtest"
	"github.com/chitonscan/chitonscan/internal/console"
	"github.com/chitonscan/chitonscan/internal/frontdoor"
	"github.com/chitonscan/chitonscan/internal/obs"
	"github.com/chitonscan/chitonscan/internal/scanclient"
	"github.com/chitonscan/chitonscan/internal/worker"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"gopkg.in/yaml.v3"
)

// NFR-14: the HTTP interfaces are described by api/openapi.yaml, kept with the code, and these tests fail
// when the code and the document differ on a route, a status code or a field. That the document itself is a
// valid OpenAPI document is checked by scripts/check.sh with an OpenAPI validator.

type apiDoc struct {
	raw     map[string]any
	schemas *jsonschema.Compiler
}

func loadAPI(t *testing.T) *apiDoc {
	t.Helper()
	b, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var y any
	if err := yaml.Unmarshal(b, &y); err != nil {
		t.Fatal(err)
	}
	// A schema is checked as JSON is, so go through JSON: YAML's integers are not JSON's numbers.
	j, err := json.Marshal(y)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(j, &doc); err != nil {
		t.Fatal(err)
	}
	var res any
	_ = json.Unmarshal(j, &res)
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	c.AssertFormat()
	if err := c.AddResource("openapi.json", res); err != nil {
		t.Fatal(err)
	}
	if v, _ := doc["openapi"].(string); !strings.HasPrefix(v, "3.") {
		t.Fatalf("openapi = %v", doc["openapi"])
	}
	return &apiDoc{raw: doc, schemas: c}
}

func (d *apiDoc) schema(t *testing.T, name string) *jsonschema.Schema {
	t.Helper()
	s, err := d.schemas.Compile("openapi.json#/components/schemas/" + name)
	if err != nil {
		t.Fatalf("schema %s: %v", name, err)
	}
	return s
}

// check validates JSON text against a schema of the document.
func (d *apiDoc) check(t *testing.T, name, body string) {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		t.Fatalf("%s: not JSON: %v: %s", name, err, body)
	}
	if err := d.schema(t, name).Validate(v); err != nil {
		t.Errorf("%s does not match the document: %v\n%s", name, err, body)
	}
}

func (d *apiDoc) paths() map[string]map[string]any {
	out := map[string]map[string]any{}
	for p, item := range d.raw["paths"].(map[string]any) {
		out[p] = item.(map[string]any)
	}
	return out
}

// routes are the documented operations, as "METHOD /path".
func (d *apiDoc) routes() []string {
	var out []string
	for p, item := range d.paths() {
		for m := range item {
			switch m {
			case "get", "post", "put", "delete", "patch", "head", "options":
				out = append(out, strings.ToUpper(m)+" "+p)
			}
		}
	}
	sort.Strings(out)
	return out
}

func (d *apiDoc) operation(method, path string) map[string]any {
	return d.paths()[path][strings.ToLower(method)].(map[string]any)
}

// codes are the status codes an operation documents.
func (d *apiDoc) codes(method, path string) []string {
	var out []string
	for c := range d.operation(method, path)["responses"].(map[string]any) {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

func (d *apiDoc) contentTypes(method, path, code string) []string {
	r := d.operation(method, path)["responses"].(map[string]any)[code].(map[string]any)
	var out []string
	if c, ok := r["content"].(map[string]any); ok {
		for ct := range c {
			out = append(out, ct)
		}
	}
	return out
}

// Every route the code serves is documented, and every documented route is served.
func TestOpenAPIRoutes(t *testing.T) {
	d := loadAPI(t)
	want := append([]string{frontdoor.WebhookRoute}, obs.Routes...)
	want = append(want, worker.APIRoutes...)
	for _, r := range console.Routes {
		want = append(want, strings.Replace(r, "/{$}", "/", 1))
	}
	sort.Strings(want)
	if got := d.routes(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("the document lists %v, the code serves %v", got, want)
	}

	e := newEnv(t)
	ing, wk := e.start("ingress", nil), e.start("worker", nil)
	eventually(t, "ready", 10*time.Second, func() bool {
		a, _ := ing.get("/readyz")
		b, _ := wk.get("/readyz")
		return a == 200 && b == 200
	})
	for name, p := range map[string]*proc{"ingress": ing, "worker": wk} {
		for _, route := range obs.Routes {
			path := strings.TrimPrefix(route, "GET ")
			resp, err := http.Get("http://" + p.addr + path)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			ct := strings.TrimSpace(strings.SplitN(resp.Header.Get("Content-Type"), ";", 2)[0])
			documented := false
			for _, c := range d.contentTypes("GET", path, strconv.Itoa(resp.StatusCode)) {
				documented = documented || c == ct
			}
			if !documented {
				t.Errorf("%s %s answered %d %s, which the document does not list", name, path, resp.StatusCode, ct)
			}
		}
		// Nothing else is served.
		if c, _ := p.get("/v1/nothing"); c != 404 {
			t.Errorf("%s serves /v1/nothing: %d", name, c)
		}
	}
	// The webhook is ingress's alone.
	resp, err := post(wk.addr, e.job("x", "/clean"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode == 202 {
		t.Fatal("a worker accepted a job")
	}
}

// The webhook answers with the status codes the document lists, and no others.
func TestOpenAPIWebhookResponses(t *testing.T) {
	d := loadAPI(t)
	e := newEnv(t)
	ing := e.start("ingress", map[string]string{"CHITOND_QUEUE_LIMIT": "1"}) // no worker: the first job stays queued
	eventually(t, "ready", 10*time.Second, func() bool { c, _ := ing.get("/readyz"); return c == 200 })

	do := func(body []byte, sign string) (int, string, http.Header) {
		t.Helper()
		req, _ := http.NewRequest("POST", "http://"+ing.addr+"/v1/webhook", bytes.NewReader(body))
		if sign != "" {
			req.Header.Set("X-Entrepot-Signature", sign)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, strings.TrimSpace(string(b)), resp.Header
	}
	signed := func(body []byte) string {
		m := hmac.New(sha256.New, []byte(secret))
		m.Write(body)
		return "sha256=" + hex.EncodeToString(m.Sum(nil))
	}

	seen := map[string]string{}
	record := func(code int, text string) { seen[strconv.Itoa(code)] = text }

	ping := []byte(`{"type":"ping","scanner":"chitonscan"}`)
	code, text, hdr := do(ping, signed(ping))
	record(code, text)
	if code != 200 || !strings.HasPrefix(hdr.Get("Content-Type"), "application/json") {
		t.Fatalf("ping: %d %v", code, hdr)
	}
	d.check(t, "PingReply", text)

	job := e.job("first", "/clean")
	d.check(t, "Job", string(job))
	d.check(t, "Job", string(ping))
	code, text, _ = do(job, signed(job))
	record(code, text)
	bad := []byte("{")
	code, text, _ = do(bad, signed(bad))
	record(code, text)
	code, text, _ = do(job, "sha256="+strings.Repeat("0", 64))
	record(code, text)
	huge := bytes.Repeat([]byte("x"), 2<<20)
	code, text, _ = do(huge, signed(huge))
	record(code, text)
	second := e.job("second", "/clean")
	code, text, hdr = do(second, signed(second))
	record(code, text)
	if code != 503 || hdr.Get("Retry-After") == "" {
		t.Fatalf("a full queue: %d, Retry-After %q", code, hdr.Get("Retry-After"))
	}
	if _, err := strconv.Atoi(hdr.Get("Retry-After")); err != nil {
		t.Fatalf("Retry-After %q is not seconds", hdr.Get("Retry-After"))
	}
	if h := d.operation("POST", "/v1/webhook")["responses"].(map[string]any)["503"].(map[string]any)["headers"].(map[string]any); h["Retry-After"] == nil {
		t.Fatal("the document does not list Retry-After")
	}

	var got []string
	for c := range seen {
		got = append(got, c)
	}
	sort.Strings(got)
	if want := d.codes("POST", "/v1/webhook"); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("the webhook answered with %v; the document lists %v", got, want)
	}
	// The text of each refusal is the one the document gives.
	for code, want := range map[string]string{"401": "bad signature", "413": "too large", "503": "busy"} {
		if seen[code] != want {
			t.Errorf("%s answered %q, want %q", code, seen[code], want)
		}
	}
	reasons := map[string]bool{"bad json": true, "incomplete scan job": true, "bad address": true, "host not allowed": true, "expired": true, "bad expiry": true, "bad option": true}
	if !reasons[seen["400"]] {
		t.Errorf("400 answered %q", seen["400"])
	}
	// The refusal texts and the reasons are what the document enumerates.
	doc := d.operation("POST", "/v1/webhook")["responses"].(map[string]any)["400"].(map[string]any)["content"].(map[string]any)["text/plain"].(map[string]any)["schema"].(map[string]any)["enum"].([]any)
	if len(doc) != len(reasons) {
		t.Errorf("the document lists %d reasons for a 400, the code has %d", len(doc), len(reasons))
	}
	for _, r := range doc {
		if !reasons[r.(string)] {
			t.Errorf("the document lists the reason %q, which the code does not have", r)
		}
	}
}

// The callback bodies and the status objects the processes produce match the document's schemas.
func TestOpenAPIBodies(t *testing.T) {
	d := loadAPI(t)
	e := newEnv(t)
	ing, wk := e.start("ingress", nil), e.start("worker", nil)
	eventually(t, "ready", 10*time.Second, func() bool {
		a, _ := ing.get("/readyz")
		b, _ := wk.get("/readyz")
		return a == 200 && b == 200
	})
	ids := map[string]string{"good": "/clean", "bad": "/bad", "gone": "/gone", "enc": "/enc"}
	for id, path := range ids {
		resp, err := post(ing.addr, e.job(id, path))
		if err != nil || resp.StatusCode != 202 {
			t.Fatalf("post %s: %v %v", id, resp, err)
		}
	}
	eventually(t, "the callbacks", 20*time.Second, func() bool { return len(e.callbacks()) == len(ids) })
	var shapes []string
	for _, c := range e.callbacks() {
		d.check(t, "Callback", c.body)
		if !strings.HasPrefix(c.auth, "Bearer tok-") {
			t.Errorf("the callback's credential is %q, not a bearer token", c.auth)
		}
		shapes = append(shapes, c.path)
	}
	// A clean result, a detection, a failure and a rejection are four different bodies, all of them documented.
	for _, c := range e.callbacks() {
		switch c.path {
		case "/cb/enc":
			if !strings.Contains(c.body, "ChitonScan.EncryptedArchive") {
				t.Errorf("the rejection: %s", c.body)
			}
		case "/cb/gone":
			if !strings.Contains(c.body, `"error"`) {
				t.Errorf("the failure: %s", c.body)
			}
		}
	}
	d.check(t, "Callback", `{"unsupported":true}`) // shape C, which this run does not produce

	// The schemas mean something: a body that is not one of the shapes does not match.
	if err := d.schema(t, "Callback").Validate(map[string]any{"format": "other", "findings": []any{}}); err == nil {
		t.Error("the Callback schema accepts a body of no shape")
	}
	if err := d.schema(t, "Status").Validate(map[string]any{"role": "worker", "version": "x", "startedAt": "2026-11-28T00:00:00Z", "extra": 1}); err == nil {
		t.Error("the Status schema accepts a field it does not list")
	}

	for name, p := range map[string]*proc{"ingress": ing, "worker": wk} {
		code, body := p.get("/status")
		if code != 200 {
			t.Fatalf("%s /status: %d", name, code)
		}
		d.check(t, "Status", body)
		var st map[string]any
		_ = json.Unmarshal([]byte(body), &st)
		if st["role"] != name {
			t.Errorf("%s reports the role %v", name, st["role"])
		}
		// The sections each role serves are the ones the document makes available to it.
		for _, section := range []string{"queue"} {
			if _, has := st[section]; has != (name == "ingress") {
				t.Errorf("%s: section %s present = %v", name, section, has)
			}
		}
		for _, section := range []string{"valkey", "cache", "engine", "slots", "limits", "workDir", "stopping", "draining"} {
			if _, has := st[section]; has != (name == "worker") {
				t.Errorf("%s: section %s present = %v", name, section, has)
			}
		}
	}
}

type noIdentity struct{}

func (noIdentity) AuthURL(state, _, _ string, _ bool) string {
	return "https://idp.example/auth?state=" + state
}
func (noIdentity) Exchange(context.Context, string, string, string) (console.Claims, error) {
	return nil, errors.New("no")
}

// The console answers with the status codes its document lists, and its status is the document's.
func TestOpenAPIConsole(t *testing.T) {
	d := loadAPI(t)
	e := newEnv(t)
	e.identity = noIdentity{}
	vars := map[string]string{
		"CHITOND_WAIVERS": "true", "CHITOND_OIDC_ISSUER": "https://idp.example", "CHITOND_OIDC_CLIENT_ID": "console",
		"CHITOND_OIDC_CLIENT_SECRET_FILE": e.file("oidc-secret", "secret"), "CHITOND_OIDC_REDIRECT_URL": "https://console.example/auth/callback",
		"CHITOND_APPROVER_VALUE": "approvers", "CHITOND_SESSION_KEY_FILE": e.file("session-key", strings.Repeat("k", 32)),
	}
	con := e.start("console", vars)
	eventually(t, "ready", 10*time.Second, func() bool { c, _ := con.get("/readyz"); return c == 200 })

	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	do := func(method, path string) int {
		req, _ := http.NewRequest(method, "http://"+con.addr+path, strings.NewReader(""))
		if method == "POST" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	// An anonymous caller: every page sends it to sign in, a change is refused, and a callback that was not started here is a 400.
	for _, tc := range []struct{ method, route, path string }{
		{"GET", "/", "/"}, {"GET", "/static/console.css", "/static/console.css"}, {"GET", "/auth/login", "/auth/login"},
		{"GET", "/auth/callback", "/auth/callback?code=x&state=y"}, {"POST", "/auth/logout", "/auth/logout"},
		{"GET", "/rejected", "/rejected"}, {"GET", "/rejected/{scope}/{sha}", "/rejected/entrepot/" + strings.Repeat("a", 64)},
		{"GET", "/exceptions", "/exceptions"}, {"POST", "/exceptions", "/exceptions"},
		{"GET", "/exceptions/revoke", "/exceptions/revoke?scope=entrepot&sha=" + strings.Repeat("a", 64)}, {"POST", "/exceptions/revoke", "/exceptions/revoke"},
		{"GET", "/audit", "/audit"},
	} {
		code := strconv.Itoa(do(tc.method, tc.path))
		ok := false
		for _, c := range d.codes(tc.method, tc.route) {
			ok = ok || c == code
		}
		if !ok {
			t.Errorf("%s %s answered %s, which the document does not list (%v)", tc.method, tc.route, code, d.codes(tc.method, tc.route))
		}
	}
	code, body := con.get("/status")
	if code != 200 {
		t.Fatalf("/status: %d", code)
	}
	d.check(t, "Status", body)
}

// The direct scan API answers with the status codes and bodies its document lists.
func TestOpenAPIDirectScan(t *testing.T) {
	d := loadAPI(t)
	e := newEnv(t)
	token := "cht_" + strings.Repeat("c", 43)
	sum := sha256.Sum256([]byte(token))
	tokens := e.file("tokens.json", `[{"name":"ci","sha256":"`+hex.EncodeToString(sum[:])+`"}]`)
	wk := e.start("worker", map[string]string{"CHITOND_API_TOKENS_FILE": tokens, "CHITOND_API_SYNC_MAX": "1M"})
	eventually(t, "ready", 10*time.Second, func() bool { c, _ := wk.get("/readyz"); return c == 200 })

	seen := map[string]bool{}
	do := func(method, path, tok string, body []byte) (int, []byte) {
		req, _ := http.NewRequest(method, "http://"+wk.addr+path, bytes.NewReader(body))
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		if body == nil {
			req.Body = nil
			req.ContentLength = 0
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		route := method + " /v1/scan"
		if strings.HasPrefix(path, "/v1/results/") {
			route = "GET /v1/results/{id}"
		}
		code := strconv.Itoa(resp.StatusCode)
		seen[route+" "+code] = true
		documented := false
		for _, c := range d.codes(strings.Fields(route)[0], strings.Fields(route)[1]) {
			documented = documented || c == code
		}
		if !documented {
			t.Errorf("%s answered %s, which the document does not list", route, code)
		}
		return resp.StatusCode, b
	}

	do("POST", "/v1/scan", "", []byte("x"))                              // 401
	do("POST", "/v1/scan?bogus=1", token, []byte("x"))                   // 400
	code, b := do("POST", "/v1/scan?name=a.txt", token, []byte("hello")) // 200
	if code != 200 {
		t.Fatalf("scan: %d %s", code, b)
	}
	d.check(t, "ScanResult", string(b))
	_, b = do("POST", "/v1/scan?name=bad.bin", token, []byte("pad "+clamdtest.Marker))
	d.check(t, "ScanResult", string(b))
	_, b = do("POST", "/v1/scan?name=locked.zip", token, encryptedZip())
	d.check(t, "ScanResult", string(b))
	do("POST", "/v1/scan", token, make([]byte, 2<<20))            // 413: over the synchronous limit
	do("GET", "/v1/results/"+strings.Repeat("a", 32), token, nil) // 404
	// An asynchronous scan, polled to its end.
	req, _ := http.NewRequest("POST", "http://"+wk.addr+"/v1/scan?async=1", strings.NewReader("hello"))
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 202 || resp.Header.Get("Location") == "" {
		t.Fatalf("async: %v %v", resp, err)
	}
	_ = resp.Body.Close()
	seen["POST /v1/scan 202"] = true
	loc := resp.Header.Get("Location")
	eventually(t, "the result", 10*time.Second, func() bool {
		code, b = do("GET", loc, token, nil)
		return code == 200
	})
	d.check(t, "ScanResult", string(b))
	for _, want := range []string{"POST /v1/scan 200", "POST /v1/scan 202", "POST /v1/scan 400", "POST /v1/scan 401", "POST /v1/scan 413", "GET /v1/results/{id} 200", "GET /v1/results/{id} 404"} {
		if !seen[want] {
			t.Errorf("the test did not exercise %s", want)
		}
	}
}

// chitonscan against a real worker: the exit codes of clamscan, a rejected archive being a find.
func TestChitonscanAgainstAWorker(t *testing.T) {
	e := newEnv(t)
	token := "cht_" + strings.Repeat("d", 43)
	sum := sha256.Sum256([]byte(token))
	tokens := e.file("tokens.json", `[{"name":"cli","sha256":"`+hex.EncodeToString(sum[:])+`"}]`)
	wk := e.start("worker", map[string]string{"CHITOND_API_TOKENS_FILE": tokens})
	eventually(t, "ready", 10*time.Second, func() bool { c, _ := wk.get("/readyz"); return c == 200 })
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	env := map[string]string{"CHITONSCAN_SERVER": "http://" + wk.addr, "CHITONSCAN_TOKEN": token}
	scan := func(args ...string) (int, string) {
		var out, errOut bytes.Buffer
		code := scanclient.Run(args, func(k string) string { return env[k] }, strings.NewReader(""), &out, &errOut)
		return code, out.String() + errOut.String()
	}
	if code, out := scan(write("ok.txt", []byte("hello"))); code != 0 || !strings.Contains(out, "ok.txt: OK") {
		t.Fatalf("clean: %d\n%s", code, out)
	}
	if code, out := scan(write("bad.bin", []byte("pad "+clamdtest.Marker))); code != 1 || !strings.Contains(out, "FOUND") {
		t.Fatalf("infected: %d\n%s", code, out)
	}
	if code, out := scan(write("locked.zip", encryptedZip())); code != 1 || !strings.Contains(out, "REJECTED") {
		t.Fatalf("rejected: %d\n%s", code, out)
	}
	env["CHITONSCAN_TOKEN"] = "cht_wrong"
	if code, out := scan(write("x", []byte("x"))); code != 2 || !strings.Contains(out, "401") {
		t.Fatalf("a wrong token: %d\n%s", code, out)
	}
}
