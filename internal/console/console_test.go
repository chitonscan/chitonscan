package console

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/obs"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/redis/go-redis/v9"
)

// These tests need a real Valkey: set CHITOND_TEST_VALKEY to its host:port. They use database 4 and the console's own
// account, created with the rules the queue package documents for it.

const digest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

type fakeIdentity struct {
	mu     sync.Mutex
	claims map[string]Claims // by code
	last   struct{ state, nonce, verifier string }
	reauth bool
}

func (f *fakeIdentity) AuthURL(state, nonce, verifier string, reauth bool) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.last.state, f.last.nonce, f.last.verifier, f.reauth = state, nonce, verifier, reauth
	return "https://idp.example/auth?state=" + url.QueryEscape(state)
}

func (f *fakeIdentity) Exchange(_ context.Context, code, verifier, nonce string) (Claims, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if verifier != f.last.verifier || nonce != f.last.nonce {
		return nil, io.ErrUnexpectedEOF
	}
	c, ok := f.claims[code]
	if !ok {
		return nil, io.ErrUnexpectedEOF
	}
	return c, nil
}

type rig struct {
	t      *testing.T
	admin  *redis.Client
	srv    *httptest.Server
	client *http.Client
	id     *fakeIdentity
	logs   *bytes.Buffer
	now    time.Time
	nowMu  sync.Mutex
	cfg    config.Console
}

func (r *rig) clock() time.Time { r.nowMu.Lock(); defer r.nowMu.Unlock(); return r.now }
func (r *rig) advance(d time.Duration) {
	r.nowMu.Lock()
	r.now = r.now.Add(d)
	r.nowMu.Unlock()
}

func newRig(t *testing.T) *rig {
	t.Helper()
	addr := os.Getenv("CHITOND_TEST_VALKEY")
	if addr == "" {
		t.Skip("CHITOND_TEST_VALKEY is not set")
	}
	ctx := context.Background()
	admin := redis.NewClient(&redis.Options{Addr: addr, DB: 4, Protocol: 2, DisableIdentity: true})
	t.Cleanup(func() { _ = admin.Close() })
	if err := admin.FlushDB(ctx).Err(); err != nil {
		t.Fatalf("cannot reach the test Valkey: %v", err)
	}
	args := []any{"ACL", "SETUSER", "chitonscan-console-itest", "reset", "on", ">pw"}
	for _, f := range strings.Fields(queue.ConsoleACLRules + " +select") {
		args = append(args, f)
	}
	if err := admin.Do(ctx, args...).Err(); err != nil {
		t.Fatal(err)
	}
	rdb := redis.NewClient(&redis.Options{Addr: addr, DB: 4, Username: "chitonscan-console-itest", Password: "pw", Protocol: 2, DisableIdentity: true})
	t.Cleanup(func() { _ = rdb.Close() })

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	r := &rig{t: t, admin: admin, logs: &bytes.Buffer{}, now: time.Now(), id: &fakeIdentity{claims: map[string]Claims{
		"approver": {"email": "alice@example.com", "groups": []any{"staff", "chitonscan-approvers"}},
		"outsider": {"email": "mallory@example.com", "groups": []any{"staff"}},
		"noname":   {"groups": []any{"chitonscan-approvers"}},
	}}}
	r.cfg = config.Console{ApproverClaim: "groups", ApproverValue: "chitonscan-approvers", ApproverNameClaim: "email", Session: 30 * time.Minute, FreshAuth: 5 * time.Minute, Waivers: true, WaiverMaxDays: 30}
	s, err := New(Deps{Cfg: r.cfg, Store: NewValkeyStore(rdb), Identity: r.id, SessionKey: key, Now: r.clock,
		Log: slog.New(slog.NewJSONHandler(r.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))})
	if err != nil {
		t.Fatal(err)
	}
	s.Ping(ctx)
	mux := http.NewServeMux()
	h := obs.NewHealth("console", "test", obs.New(obs.Options{Role: "console"}).Registry)
	h.Register(mux)
	s.Register(mux, h)
	r.srv = httptest.NewTLSServer(s.Handler(mux))
	t.Cleanup(r.srv.Close)
	jar, _ := cookiejar.New(nil)
	r.client = r.srv.Client()
	r.client.Jar = jar
	r.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return r
}

func (r *rig) get(path string) (*http.Response, string) {
	r.t.Helper()
	resp, err := r.client.Get(r.srv.URL + path)
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func (r *rig) post(path string, form url.Values) (*http.Response, string) {
	r.t.Helper()
	resp, err := r.client.PostForm(r.srv.URL+path, form)
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

// signIn goes through the sign-in as the person the code names, and returns the response of the callback.
func (r *rig) signIn(code string) *http.Response {
	r.t.Helper()
	resp, _ := r.get("/auth/login?next=/exceptions")
	if resp.StatusCode != http.StatusSeeOther {
		r.t.Fatalf("login: %d", resp.StatusCode)
	}
	loc, _ := url.Parse(resp.Header.Get("Location"))
	cb, _ := r.get("/auth/callback?code=" + code + "&state=" + url.QueryEscape(loc.Query().Get("state")))
	return cb
}

// csrf reads the token off a page the person is signed in to.
func (r *rig) csrf() string {
	r.t.Helper()
	_, body := r.get("/rejected")
	i := strings.Index(body, `name="csrf" value="`)
	if i < 0 {
		r.t.Fatalf("no token on the page:\n%s", body)
	}
	rest := body[i+len(`name="csrf" value="`):]
	return rest[:strings.Index(rest, `"`)]
}

func (r *rig) seedRejection(name string) {
	r.t.Helper()
	err := r.admin.HSet(context.Background(), "chitonr:entrepot:"+digest, "name", name, "repository", "npm-proxy", "format", "npm", "version", "1.0.0",
		"entry", "lib/secret.zip", "at", r.clock().Unix(), "last", r.clock().Unix(), "seen", 3).Err()
	if err != nil {
		r.t.Fatal(err)
	}
}

func TestSignInRequiresTheApproverClaim(t *testing.T) {
	r := newRig(t)
	// Without a session, a page sends the person to sign in; a change is refused.
	resp, _ := r.get("/rejected")
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(resp.Header.Get("Location"), "/auth/login?next=") {
		t.Fatalf("an anonymous page: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if resp, _ := r.post("/exceptions", url.Values{}); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("an anonymous change: %d", resp.StatusCode)
	}
	// The sign-in cookie holds only what the sign-in needs, and goes nowhere but the callback.
	resp, _ = r.get("/auth/login")
	var lc *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == loginCookie {
			lc = c
		}
	}
	if lc == nil || !lc.HttpOnly || !lc.Secure || lc.SameSite != http.SameSiteLaxMode || lc.Path != "/auth/callback" {
		t.Fatalf("the sign-in cookie: %+v", lc)
	}
	// A state that is not the one sent is refused.
	if cb, _ := r.get("/auth/callback?code=approver&state=forged"); cb.StatusCode != http.StatusBadRequest {
		t.Fatalf("a forged state: %d", cb.StatusCode)
	}
	// Someone who is not an approver gets no session, whatever the provider says of them.
	if cb := r.signIn("outsider"); cb.StatusCode != http.StatusForbidden || len(cb.Cookies()) > 1 {
		t.Fatalf("an outsider: %d %v", cb.StatusCode, cb.Cookies())
	}
	if resp, _ := r.get("/rejected"); resp.StatusCode != http.StatusSeeOther {
		t.Fatal("an outsider got a session")
	}
	// An approver with no name to put on a record is refused too: the name is taken from the token, never typed.
	if cb := r.signIn("noname"); cb.StatusCode != http.StatusForbidden {
		t.Fatalf("no name: %d", cb.StatusCode)
	}
	// An approver gets a session cookie that scripts cannot read, over HTTPS only, and not on a cross-site request.
	cb := r.signIn("approver")
	if cb.StatusCode != http.StatusSeeOther || cb.Header.Get("Location") != "/exceptions" {
		t.Fatalf("the approver: %d %s", cb.StatusCode, cb.Header.Get("Location"))
	}
	var sc *http.Cookie
	for _, c := range cb.Cookies() {
		if c.Name == sessionCookie {
			sc = c
		}
	}
	if sc == nil || !sc.HttpOnly || !sc.Secure || sc.SameSite != http.SameSiteStrictMode || sc.MaxAge != int((30*time.Minute).Seconds()) {
		t.Fatalf("the session cookie: %+v", sc)
	}
	if resp, _ := r.get("/rejected"); resp.StatusCode != http.StatusOK {
		t.Fatalf("the approver's page: %d", resp.StatusCode)
	}
	// Where to go afterwards is a path on this site and nothing else.
	for _, next := range []string{"//evil.example/", "https://evil.example/", "/\\evil.example", "evil"} {
		if got := safeNext(next); got != "/rejected" {
			t.Errorf("safeNext(%q) = %q", next, got)
		}
	}
}

func TestSessionsExpireAndCannotBeForged(t *testing.T) {
	r := newRig(t)
	r.signIn("approver")
	if resp, _ := r.get("/audit"); resp.StatusCode != http.StatusOK {
		t.Fatal("not signed in")
	}
	// A cookie that has been changed is not ours.
	u, _ := url.Parse(r.srv.URL)
	for _, c := range r.client.Jar.Cookies(u) {
		if c.Name == sessionCookie {
			c.Value = strings.Replace(c.Value, c.Value[:4], "AAAA", 1) + "x"
			r.client.Jar.SetCookies(u, []*http.Cookie{c})
		}
	}
	if resp, _ := r.get("/audit"); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("a changed cookie: %d", resp.StatusCode)
	}
	r.signIn("approver")
	r.advance(31 * time.Minute)
	if resp, _ := r.get("/audit"); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("an expired session: %d", resp.StatusCode)
	}
}

// Every value that came from a job is escaped when shown.
func TestJobValuesAreEscaped(t *testing.T) {
	r := newRig(t)
	r.seedRejection(`<script>alert("x")</script>`)
	r.signIn("approver")
	_, body := r.get("/rejected")
	if strings.Contains(body, "<script>alert") || !strings.Contains(body, "&lt;script&gt;") {
		t.Fatalf("a job's name was not escaped:\n%s", body)
	}
	_, body = r.get("/rejected/entrepot/" + digest)
	if strings.Contains(body, "<script>alert") {
		t.Fatalf("a job's name was not escaped on the review page:\n%s", body)
	}
	if resp, h := r.get("/rejected"); resp.Header.Get("Content-Security-Policy") == "" || resp.Header.Get("X-Content-Type-Options") != "nosniff" || h == "" {
		t.Fatalf("headers: %v", resp.Header)
	}
}

func (r *rig) grantForm(csrf string, mod map[string]string) url.Values {
	f := url.Values{"csrf": {csrf}, "scope": {"entrepot"}, "sha256": {digest}, "ref": {"SEC-1234"}, "reason": {"a vendor's licence file"}, "days": {"7"}}
	for k, v := range mod {
		if v == "" {
			f.Del(k)
		} else {
			f.Set(k, v)
		}
	}
	return f
}

func (r *rig) exists(key string) bool {
	n, _ := r.admin.Exists(context.Background(), key).Result()
	return n == 1
}

// Granting is two steps, each checked by the server, and writes the exception and its audit entry together.
func TestGrant(t *testing.T) {
	r := newRig(t)
	r.seedRejection("lodash")
	r.signIn("approver")
	csrf := r.csrf()
	key := "chitonw:entrepot:" + digest

	// Step one shows the risk statement with the values filled in, and writes nothing.
	resp, body := r.post("/exceptions", r.grantForm(csrf, nil))
	want := "I accept that risk, on my own account, for consumer entrepot, for 7 days, under reference SEC-1234."
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, want) || !strings.Contains(body, `name="accept" value="v1"`) {
		t.Fatalf("step one: %d\n%s", resp.StatusCode, body)
	}
	if r.exists(key) {
		t.Fatal("step one wrote an exception")
	}
	// Without the box ticked, or with another version's, nothing is written.
	for _, accept := range []string{"", "v2", "on"} {
		f := r.grantForm(csrf, map[string]string{"confirm": "1"})
		if accept != "" {
			f.Set("accept", accept)
		}
		if resp, _ := r.post("/exceptions", f); resp.StatusCode != http.StatusOK || r.exists(key) {
			t.Fatalf("accept=%q: %d, written: %v", accept, resp.StatusCode, r.exists(key))
		}
	}
	// Every field is checked again by the server, whatever the browser did.
	for name, mod := range map[string]map[string]string{
		"no reference":   {"ref": ""},
		"bad reference":  {"ref": "has space"},
		"no reason":      {"reason": " "},
		"long reason":    {"reason": strings.Repeat("r", 501)},
		"no days":        {"days": ""},
		"zero days":      {"days": "0"},
		"too many days":  {"days": "31"},
		"bad digest":     {"sha256": "abc"},
		"bad consumer":   {"scope": "Not A Name"},
		"consumer colon": {"scope": "x:y"},
	} {
		mod["accept"] = "v1"
		if resp, _ := r.post("/exceptions", r.grantForm(csrf, mod)); resp.StatusCode != http.StatusBadRequest || r.exists(key) || len(r.keys("chitonw:*")) != 0 {
			t.Errorf("%s: %d, keys %v", name, resp.StatusCode, r.keys("chitonw:*"))
		}
	}
	// A request with no token, or another session's, is refused.
	for _, token := range []string{"", "forged"} {
		f := r.grantForm(token, map[string]string{"accept": "v1"})
		if resp, _ := r.post("/exceptions", f); resp.StatusCode != http.StatusForbidden || r.exists(key) {
			t.Fatalf("token %q: %d", token, resp.StatusCode)
		}
	}

	// Step two, with the box ticked: the exception and the audit entry.
	resp, _ = r.post("/exceptions", r.grantForm(csrf, map[string]string{"accept": "v1", "confirm": "1"}))
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/exceptions" {
		t.Fatalf("step two: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	ctx := context.Background()
	f, _ := r.admin.HGetAll(ctx, key).Result()
	at, expires := f["at"], f["expires"]
	if f["ref"] != "SEC-1234" || f["reason"] != "a vendor's licence file" || f["ack"] != "v1" || f["by"] != "alice@example.com" || at == "" || expires == "" {
		t.Fatalf("the exception: %v", f)
	}
	if ttl, _ := r.admin.TTL(ctx, key).Result(); ttl < 6*24*time.Hour || ttl > 7*24*time.Hour+time.Minute {
		t.Fatalf("the exception's lifetime is %s", ttl)
	}
	// What a worker reads from it honours it.
	w, ok := queue.ParseWaiver(f)
	if !ok || !w.Honoured(time.Now(), 30*24*time.Hour) {
		t.Fatalf("a worker would not honour it: %+v", w)
	}
	msgs, _ := r.admin.XRange(ctx, queue.WaiverAuditKey, "-", "+").Result()
	if len(msgs) != 1 || msgs[0].Values["action"] != "grant" || msgs[0].Values["by"] != "alice@example.com" || msgs[0].Values["ref"] != "SEC-1234" || msgs[0].Values["sha256"] != digest {
		t.Fatalf("the audit stream: %+v", msgs)
	}
	logs := r.logs.String()
	if !strings.Contains(logs, `"event":"waiver.granted"`) || strings.Contains(logs, "licence file") {
		t.Fatalf("logs:\n%s", logs)
	}
	// The pages show it.
	if _, body := r.get("/exceptions"); !strings.Contains(body, "SEC-1234") || !strings.Contains(body, "alice@example.com") {
		t.Fatalf("the exceptions page:\n%s", body)
	}
	if _, body := r.get("/audit"); !strings.Contains(body, "grant") || !strings.Contains(body, "alice@example.com") {
		t.Fatalf("the audit page:\n%s", body)
	}
	// And the console account could not have written anything of the queue's.
	if r.exists("chiton:job:x") {
		t.Fatal("something under chiton:")
	}
}

func (r *rig) keys(pattern string) []string {
	ks, _ := r.admin.Keys(context.Background(), pattern).Result()
	var out []string
	for _, k := range ks {
		if k != queue.WaiverAuditKey {
			out = append(out, k)
		}
	}
	return out
}

// A grant or a revocation needs a recent sign-in.
func TestFreshSignInForChanges(t *testing.T) {
	r := newRig(t)
	r.signIn("approver")
	csrf := r.csrf()
	r.advance(10 * time.Minute) // the session lasts 30 minutes, the sign-in counts for 5
	resp, _ := r.post("/exceptions", r.grantForm(csrf, map[string]string{"accept": "v1", "confirm": "1"}))
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(resp.Header.Get("Location"), "/auth/login?reauth=1") || len(r.keys("chitonw:*")) != 0 {
		t.Fatalf("a stale sign-in: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	// Signing in again asks the provider for a fresh sign-in, and then the change goes through.
	login, _ := r.get(resp.Header.Get("Location"))
	if !r.id.reauth || login.StatusCode != http.StatusSeeOther {
		t.Fatalf("the provider was not asked for a fresh sign-in: %v", r.id.reauth)
	}
	loc, _ := url.Parse(login.Header.Get("Location"))
	r.get("/auth/callback?code=approver&state=" + url.QueryEscape(loc.Query().Get("state")))
	resp, _ = r.post("/exceptions", r.grantForm(r.csrf(), map[string]string{"accept": "v1", "confirm": "1"}))
	if resp.StatusCode != http.StatusSeeOther || len(r.keys("chitonw:*")) != 1 {
		t.Fatalf("after signing in again: %d %v", resp.StatusCode, r.keys("chitonw:*"))
	}
}

func TestRevoke(t *testing.T) {
	r := newRig(t)
	r.signIn("approver")
	csrf := r.csrf()
	r.post("/exceptions", r.grantForm(csrf, map[string]string{"accept": "v1", "confirm": "1"}))
	key := "chitonw:entrepot:" + digest
	if !r.exists(key) {
		t.Fatal("not granted")
	}
	// A confirmation first.
	resp, body := r.get("/exceptions/revoke?scope=entrepot&sha=" + digest)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "SEC-1234") || !r.exists(key) {
		t.Fatalf("the confirmation: %d", resp.StatusCode)
	}
	if resp, _ := r.post("/exceptions/revoke", url.Values{"csrf": {"forged"}, "scope": {"entrepot"}, "sha256": {digest}}); resp.StatusCode != http.StatusForbidden || !r.exists(key) {
		t.Fatalf("a revoke with no token: %d", resp.StatusCode)
	}
	resp, _ = r.post("/exceptions/revoke", url.Values{"csrf": {csrf}, "scope": {"entrepot"}, "sha256": {digest}, "reason": {"no longer needed"}})
	if resp.StatusCode != http.StatusSeeOther || r.exists(key) {
		t.Fatalf("the revocation: %d, still there: %v", resp.StatusCode, r.exists(key))
	}
	msgs, _ := r.admin.XRange(context.Background(), queue.WaiverAuditKey, "-", "+").Result()
	if len(msgs) != 2 || msgs[1].Values["action"] != "revoke" || msgs[1].Values["by"] != "alice@example.com" || msgs[1].Values["reason"] != "no longer needed" {
		t.Fatalf("the audit stream: %+v", msgs)
	}
	if !strings.Contains(r.logs.String(), `"event":"waiver.revoked"`) || strings.Contains(r.logs.String(), "no longer needed") {
		t.Fatalf("logs:\n%s", r.logs.String())
	}
}

// A request from another site is refused by the standard library's protection, before the console sees it.
func TestCrossSiteRequestsAreRefused(t *testing.T) {
	r := newRig(t)
	r.signIn("approver")
	csrf := r.csrf()
	req, _ := http.NewRequest("POST", r.srv.URL+"/exceptions", strings.NewReader(r.grantForm(csrf, map[string]string{"accept": "v1", "confirm": "1"}).Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	resp, err := r.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || len(r.keys("chitonw:*")) != 0 {
		t.Fatalf("a cross-site request: %d", resp.StatusCode)
	}
}

func TestReadiness(t *testing.T) {
	r := newRig(t)
	if resp, _ := r.get("/readyz"); resp.StatusCode != http.StatusOK {
		t.Fatalf("ready: %d", resp.StatusCode)
	}
	if resp, body := r.get("/healthz"); resp.StatusCode != http.StatusOK || body != "ok" {
		t.Fatalf("healthz: %d %s", resp.StatusCode, body)
	}
}

func TestRiskStatementIsFixed(t *testing.T) {
	got := RiskStatement("entrepot", 7, "SEC-1")
	want := "This archive is password-protected. It will be passed on without being inspected, and it may contain malware that ChitonScan cannot detect. I accept that risk, on my own account, for consumer entrepot, for 7 days, under reference SEC-1."
	if got != want || RiskVersion != "v1" {
		t.Fatalf("%q", got)
	}
}
