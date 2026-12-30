//go:build integration

package web

import (
	"net/http"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/chitonscan/chitonscan/internal/identity"
	"github.com/chitonscan/chitonscan/internal/obs"
	"github.com/chitonscan/chitonscan/internal/problem"
)

type route struct {
	method, path string
	body         any
	need         need
}

const anID = "00000000-0000-4000-8000-000000000001"

// routesNeeding is every route of /ui/api that is behind a session, with what it needs.
func routesNeeding() []route {
	return []route{
		{"GET", "/ui/api/me", nil, needSession},
		{"POST", "/ui/api/me/mfa/enrol", nil, needSession},
		{"POST", "/ui/api/me/mfa/confirm", map[string]string{"code": "000000"}, needSession},
		{"DELETE", "/ui/api/me/mfa", nil, needSession},
		{"GET", "/ui/api/me/sessions", nil, needSession},
		{"DELETE", "/ui/api/me/sessions/" + anID, nil, needSession},
		{"DELETE", "/ui/api/me/sessions", nil, needSession},
		{"GET", "/ui/api/storage", nil, needSession},
		{"GET", "/ui/api/scans", nil, needSession},
		{"GET", "/ui/api/scans/" + anID, nil, needSession},
		{"POST", "/ui/api/scans/" + anID + "/cancel", nil, needSession},
		{"GET", "/ui/api/tokens", nil, needSession},
		{"POST", "/ui/api/tokens", map[string]any{"label": "x", "expiresAt": "2099-01-01T00:00:00Z"}, needSession},
		{"DELETE", "/ui/api/tokens/" + anID, nil, needSession},

		{"GET", "/ui/api/ops/groups", nil, needAdmin},
		{"GET", "/ui/api/ops/queue", nil, needAdmin},
		{"GET", "/ui/api/ops/workers", nil, needAdmin},
		{"GET", "/ui/api/ops/signatures", nil, needAdmin},
		{"GET", "/ui/api/admin/settings", nil, needAdmin},
		{"PATCH", "/ui/api/admin/settings", map[string]any{}, needAdmin},
		{"GET", "/ui/api/admin/storage", nil, needAdmin},
		{"PUT", "/ui/api/admin/storage/a", map[string]any{"config": map[string]any{"kind": "volume", "path": "/x"}}, needAdmin},
		{"DELETE", "/ui/api/admin/storage/a", nil, needAdmin},
		// A location of a group is changed by its administrators; one that does not exist is made by an administrator only.
		{"PUT", "/ui/api/storage/a", map[string]any{"config": map[string]any{"flow": "tag"}}, needAdmin},
		{"GET", "/ui/api/admin/blocklists", nil, needAdmin},
		{"PUT", "/ui/api/admin/blocklists/a", "", needAdmin},
		{"DELETE", "/ui/api/admin/blocklists/a", nil, needAdmin},

		{"GET", "/ui/api/admin/oidc-map", nil, needEitherAdmin},
		{"PUT", "/ui/api/admin/oidc-map", map[string]any{"rows": []any{}}, needEitherAdmin},

		{"GET", "/ui/api/admin/users", nil, needAccountAdmin},
		{"POST", "/ui/api/admin/users", map[string]any{"username": "x", "displayName": "x"}, needAccountAdmin},
		{"PATCH", "/ui/api/admin/users/" + anID, map[string]any{"disabled": true}, needAccountAdmin},
		{"DELETE", "/ui/api/admin/users/" + anID, nil, needAccountAdmin},
		{"POST", "/ui/api/admin/users/" + anID + "/password-reset", nil, needAccountAdmin},
		{"POST", "/ui/api/admin/users/" + anID + "/mfa-reset", nil, needAccountAdmin},
		{"GET", "/ui/api/admin/groups", nil, needAccountAdmin},
		{"POST", "/ui/api/admin/groups", map[string]any{"name": "x"}, needAccountAdmin},
		{"PATCH", "/ui/api/admin/groups/" + anID, map[string]any{"membersMustAssign": true}, needAccountAdmin},
		{"DELETE", "/ui/api/admin/groups/" + anID, nil, needAccountAdmin},
		{"GET", "/ui/api/admin/groups/" + anID + "/members", nil, needAccountAdmin},
		{"PUT", "/ui/api/admin/groups/" + anID + "/members/" + anID, map[string]any{"permission": "view"}, needAccountAdmin},
		{"DELETE", "/ui/api/admin/groups/" + anID + "/members/" + anID, nil, needAccountAdmin},
		{"GET", "/ui/api/admin/tokens", nil, needAccountAdmin},
		{"DELETE", "/ui/api/admin/tokens/" + anID, nil, needAccountAdmin},
		{"GET", "/ui/api/admin/audit", nil, needAccountAdmin},
	}
}

// allowed says whether a user with the flags may use a route that needs n.
func allowed(n need, admin, accountAdmin bool) bool {
	switch n {
	case needAdmin:
		return admin
	case needAccountAdmin:
		return accountAdmin
	case needEitherAdmin:
		return admin || accountAdmin
	}
	return true
}

// Every route refuses a request with no session, and a session without what the route needs, before it does
// anything; and a request that is let in is not refused for authority.
func TestEveryRouteChecksAuthority(t *testing.T) {
	h := newHarness(t)
	users := []struct {
		name                string
		admin, accountAdmin bool
		who                 who
	}{
		{"plain", false, false, h.as()},
		{"admin", true, false, h.as("is_admin = true")},
		{"account admin", false, true, h.as("is_account_admin = true")},
		{"both", true, true, h.as("is_admin = true", "is_account_admin = true")},
	}
	for _, r := range routesNeeding() {
		a := h.do(nil, r.method, r.path, r.body)
		if a.status != http.StatusUnauthorized || a.problem(t) != problem.MissingCredentials {
			t.Errorf("%s %s without a session: %d %s", r.method, r.path, a.status, a.body)
		}
		// A cookie that names no session is invalid credentials, not missing.
		a = h.do(&who{cookie: "nonsense"}, r.method, r.path, r.body)
		if a.status != http.StatusUnauthorized || a.problem(t) != problem.InvalidCredentials {
			t.Errorf("%s %s with a bad cookie: %d %s", r.method, r.path, a.status, a.body)
		}
		for _, u := range users {
			u := u
			a := h.do(&u.who, r.method, r.path, r.body)
			refused := a.status == http.StatusForbidden && a.problem(t) == problem.PermissionInsufficient
			if allowed(r.need, u.admin, u.accountAdmin) == refused {
				t.Errorf("%s %s as %s: %d %s", r.method, r.path, u.name, a.status, a.body)
			}
		}
	}
}

// A session that owes a password change reaches the password route and nothing else; one that owes its second factor
// reaches sign-in's second step and nothing else; and either may sign out.
func TestGatedSessions(t *testing.T) {
	h := newHarness(t)
	owes := h.user("password_change_required = true", "is_admin = true", "is_account_admin = true")
	pw := who{owes, h.session(owes, true)}
	pending := h.user("is_admin = true", "is_account_admin = true")
	mfa := who{pending, h.session(pending, false)}

	for _, r := range routesNeeding() {
		if a := h.do(&pw, r.method, r.path, r.body); a.status != http.StatusForbidden || a.problem(t) != problem.PasswordChangeRequired {
			t.Errorf("%s %s with a password change owed: %d %s", r.method, r.path, a.status, a.body)
		}
		if a := h.do(&mfa, r.method, r.path, r.body); a.status != http.StatusUnauthorized || a.problem(t) != problem.MFARequired {
			t.Errorf("%s %s with a second factor owed: %d %s", r.method, r.path, a.status, a.body)
		}
	}
	// The password route is for a session that owes it; a second factor still comes first.
	if a := h.do(&mfa, "POST", "/ui/api/me/password", map[string]string{"current": "a", "new": "b"}); a.problem(t) != problem.MFARequired {
		t.Errorf("password with a second factor owed: %d %s", a.status, a.body)
	}
	if a := h.do(&pw, "POST", "/ui/api/me/password", map[string]string{"current": "wrong", "new": "short"}); a.status == http.StatusForbidden &&
		a.problem(t) == problem.PasswordChangeRequired {
		t.Errorf("the password route is gated: %s", a.body)
	}
	// The second-factor routes are for a session that owes it, and not for a complete one.
	for _, p := range []string{"/auth/mfa", "/auth/mfa/enrol", "/auth/mfa/confirm"} {
		a := h.do(&pw, "POST", p, map[string]string{"code": "000000"})
		if a.status != http.StatusForbidden || a.problem(t) != problem.PermissionInsufficient {
			t.Errorf("%s with a complete session: %d %s", p, a.status, a.body)
		}
		if a := h.do(nil, "POST", p, map[string]string{"code": "000000"}); a.status != http.StatusUnauthorized {
			t.Errorf("%s with none: %d %s", p, a.status, a.body)
		}
	}
	if a := h.do(&mfa, "POST", "/auth/mfa/enrol", nil); a.status != http.StatusOK {
		t.Errorf("enrolling with a second factor owed: %d %s", a.status, a.body)
	}
	if a := h.do(&mfa, "POST", "/auth/mfa", map[string]string{"code": "000000"}); a.status != http.StatusUnauthorized {
		t.Errorf("a wrong code: %d %s", a.status, a.body)
	}
	for name, s := range map[string]who{"password": pw, "second factor": mfa} {
		a := h.do(&s, "POST", "/auth/logout", nil)
		if a.status != http.StatusNoContent {
			t.Errorf("signing out with a %s owed: %d %s", name, a.status, a.body)
		}
		if n := h.count("SELECT count(*) FROM sessions WHERE revoked_at IS NULL AND user_id = '" + s.id + "'"); n != 0 {
			t.Errorf("signing out with a %s owed left %d sessions", name, n)
		}
	}
}

// A personal token and a group token are for /v1, not for the dashboard's API.
func TestTokensAreNotSessions(t *testing.T) {
	h := newHarness(t)
	u := h.user()
	value, _, err := h.ids.CreatePersonalToken(t.Context(), u, "t", h.srv.Now().Add(3600e9))
	if err != nil {
		t.Fatal(err)
	}
	group := h.group()
	h.member(u, group, "view")
	gtoken, _, err := h.ids.CreateGroupToken(t.Context(), identity.Actor{Principal: identity.Principal{Kind: identity.KindSession, UserID: u}},
		group, "g", h.srv.Now().Add(3600e9), "view")
	if err != nil {
		t.Fatal(err)
	}
	// /scans is one that identity would answer for a personal token; the route must refuse it first.
	for _, v := range []string{value, gtoken} {
		for _, path := range []string{"/ui/api/me", "/ui/api/scans", "/ui/api/tokens"} {
			a := h.doAs(nil, "GET", path, nil, map[string]string{"Authorization": "Bearer " + v})
			if a.status != http.StatusForbidden || a.problem(t) != problem.PermissionInsufficient {
				t.Errorf("%s with a token: %d %s", path, a.status, a.body)
			}
		}
	}
}

// With proxies trusted, the address in the audit log is the client's; from a peer that is not one, the header is
// not believed.
func TestClientAddressInTheAuditLog(t *testing.T) {
	h := newHarness(t, func(h *harness) { h.dep.TrustedNets = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")} })
	boss := h.as("is_account_admin = true")
	post := func(remote, forwarded, name string) {
		t.Helper()
		h.remote = remote
		a := h.doAs(&boss, "POST", "/ui/api/admin/groups", map[string]string{"name": name}, map[string]string{"X-Forwarded-For": forwarded})
		if a.status != http.StatusCreated {
			t.Fatalf("%d %s", a.status, a.body)
		}
	}
	sourceOf := func(name string) string {
		var ip string
		h.one("SELECT host(source_ip) FROM audit_log WHERE action = 'group.create' AND target LIKE 'group:%' AND detail->>'name' = '"+name+"'", &ip)
		return ip
	}
	n1, n2 := h.name("viaproxy"), h.name("direct")
	post("10.1.2.3", "198.51.100.77, 10.9.9.9", n1)
	post("203.0.113.9", "198.51.100.77", n2)
	if got := sourceOf(n1); got != "198.51.100.77" {
		t.Errorf("through a trusted proxy: %s", got)
	}
	if got := sourceOf(n2); got != "203.0.113.9" {
		t.Errorf("from a peer that is not a proxy: %s", got)
	}
}

// Sign-in: a password, the change that a new account owes, the cookie, and signing out.
func TestSignInAndOut(t *testing.T) {
	h := newHarness(t)
	boss := h.as("is_account_admin = true")
	name := h.name("new")
	var created UserCreated
	a := h.do(&boss, "POST", "/ui/api/admin/users", map[string]string{"username": name, "displayName": "New"})
	if a.status != http.StatusCreated || a.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %v %s", a.status, a.header, a.body)
	}
	a.into(t, &created)

	if a := h.do(nil, "POST", "/auth/local", map[string]string{"username": name, "password": "wrong-password-here"}); a.status != http.StatusUnauthorized ||
		a.problem(t) != problem.InvalidCredentials || a.header.Get("Set-Cookie") != "" {
		t.Errorf("a wrong password: %d %s", a.status, a.body)
	}
	a = h.do(nil, "POST", "/auth/local", map[string]string{"username": name, "password": created.Password})
	if a.status != http.StatusOK {
		t.Fatalf("%d %s", a.status, a.body)
	}
	var in SignedIn
	a.into(t, &in)
	if !in.PasswordChange || in.MfaPending {
		t.Errorf("a new account owes a password change: %+v", in)
	}
	cookies := (&http.Response{Header: a.header}).Cookies()
	if len(cookies) != 1 || cookies[0].Name != identity.CookieName || !cookies[0].Secure || !cookies[0].HttpOnly ||
		cookies[0].SameSite != http.SameSiteLaxMode || cookies[0].Path != "/" || cookies[0].Value == "" {
		t.Fatalf("cookie %+v", cookies)
	}
	me := who{cookie: cookies[0].Value}
	if a := h.do(&me, "GET", "/ui/api/me", nil); a.problem(t) != problem.PasswordChangeRequired {
		t.Errorf("before the change: %d %s", a.status, a.body)
	}
	if a := h.do(&me, "POST", "/ui/api/me/password", map[string]string{"current": created.Password, "new": "short"}); a.status != http.StatusBadRequest ||
		a.problem(t) != problem.BadPassword {
		t.Errorf("a short password: %d %s", a.status, a.body)
	}
	if a := h.do(&me, "POST", "/ui/api/me/password", map[string]string{"current": created.Password, "new": "a-new-long-password"}); a.status != http.StatusNoContent {
		t.Fatalf("the change: %d %s", a.status, a.body)
	}
	var got Me
	h.do(&me, "GET", "/ui/api/me", nil).into(t, &got)
	if got.Username != name || got.PasswordChange || !got.Local || got.Version != obs.Version() {
		t.Errorf("%+v", got)
	}
	// Sign out ends this session only, and clears the cookie.
	other := who{cookie: h.session(got.Id, true)}
	a = h.do(&me, "POST", "/auth/logout", nil)
	cleared := (&http.Response{Header: a.header}).Cookies()
	if a.status != http.StatusNoContent || len(cleared) != 1 || cleared[0].Value != "" || cleared[0].MaxAge > 0 && cleared[0].Expires.Year() > 1970 {
		t.Errorf("%d %v", a.status, a.header)
	}
	if a := h.do(&me, "GET", "/ui/api/me", nil); a.status != http.StatusUnauthorized {
		t.Errorf("after signing out: %d", a.status)
	}
	if a := h.do(&other, "GET", "/ui/api/me", nil); a.status != http.StatusOK {
		t.Errorf("another session of the user: %d", a.status)
	}
	// Signing out with no session is not an error.
	if a := h.do(nil, "POST", "/auth/logout", nil); a.status != http.StatusNoContent {
		t.Errorf("with none: %d", a.status)
	}
}

// Too many wrong passwords are throttled, with the time to wait.
func TestSignInThrottle(t *testing.T) {
	h := newHarness(t)
	name := h.name("thr")
	var last answer
	for range 100 {
		last = h.do(nil, "POST", "/auth/local", map[string]string{"username": name, "password": "wrong-password-here"})
		if last.status == http.StatusTooManyRequests {
			break
		}
	}
	if last.status != http.StatusTooManyRequests || last.problem(t) != problem.TooManyAttempts || last.header.Get("Retry-After") == "" {
		t.Errorf("%d %v %s", last.status, last.header, last.body)
	}
}

// What a request body may be.
func TestRequestBodies(t *testing.T) {
	h := newHarness(t)
	cases := []struct {
		name, body, want string
	}{
		{"not JSON", "{", problem.InvalidJSON},
		{"an unknown field", `{"username":"a","password":"b","extra":1}`, problem.InvalidJSON},
		{"two values", `{"username":"a","password":"b"}{}`, problem.InvalidJSON},
		{"too large", `{"username":"` + strings.Repeat("a", 70<<10) + `"}`, problem.TooLarge},
	}
	for _, c := range cases {
		a := h.do(nil, "POST", "/auth/local", c.body)
		if a.status < 400 || a.status > 499 || a.problem(t) != c.want {
			t.Errorf("%s: %d %s", c.name, a.status, a.body)
		}
	}
}

// Every response carries the headers, the pages too; and a request from another site is refused before it reaches a
// handler, while one from this site, or from no browser, is not.
func TestHeadersAndCrossSite(t *testing.T) {
	h := newHarness(t)
	a := h.as()
	for _, r := range []struct {
		method, path string
		who          *who
	}{{"GET", "/ui/api/me", &a}, {"GET", "/ui/api/me", nil}, {"GET", "/", nil}, {"GET", "/ui/api/nothing", nil}, {"POST", "/auth/local", nil}} {
		got := h.do(r.who, r.method, r.path, nil)
		for k, v := range map[string]string{"Content-Security-Policy": "default-src 'self'", "X-Frame-Options": "DENY",
			"Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff"} {
			if got.header.Get(k) != v {
				t.Errorf("%s %s: %s is %q", r.method, r.path, k, got.header.Get(k))
			}
		}
	}
	cross := h.doAs(&a, "DELETE", "/ui/api/me/sessions", nil, map[string]string{"Sec-Fetch-Site": "cross-site"})
	if cross.status != http.StatusForbidden || cross.problem(t) != problem.CSRF {
		t.Errorf("cross-site: %d %s", cross.status, cross.body)
	}
	if n := h.count("SELECT count(*) FROM sessions WHERE revoked_at IS NOT NULL"); n != 0 {
		t.Error("a cross-site request ended sessions")
	}
	if got := h.doAs(&a, "DELETE", "/ui/api/me/sessions", nil, map[string]string{"Sec-Fetch-Site": "same-origin"}); got.status != http.StatusNoContent {
		t.Errorf("same-origin: %d %s", got.status, got.body)
	}
	if got := h.doAs(&a, "GET", "/ui/api/me", nil, map[string]string{"Sec-Fetch-Site": "cross-site"}); got.status != http.StatusOK {
		t.Errorf("a cross-site read: %d", got.status)
	}
}

// A path that is not served is a problem, never the page; the page's routes answer 503 while there is no build, and the
// page when there is one (a build of the application in ui/dist is embedded in this test's binary).
func TestUnknownPathsAndNoBuild(t *testing.T) {
	h := newHarness(t)
	want := http.StatusServiceUnavailable
	if _, err := os.Stat("ui/dist/index.html"); err == nil {
		want = http.StatusOK
	}
	for _, p := range []string{"/ui/api/nothing", "/auth/nothing"} {
		if a := h.do(nil, "GET", p, nil); a.status != http.StatusNotFound || a.problem(t) != problem.NotFound {
			t.Errorf("%s: %d %s", p, a.status, a.body)
		}
	}
	for _, p := range []string{"/", "/dashboard", "/assets/x.js"} {
		if a := h.do(nil, "GET", p, nil); a.status != want {
			t.Errorf("%s: %d, want %d", p, a.status, want)
		}
	}
	if a := h.do(nil, "POST", "/dashboard", nil); a.status != http.StatusNotFound && a.status != http.StatusMethodNotAllowed {
		t.Errorf("POST to a page: %d", a.status)
	}
}
