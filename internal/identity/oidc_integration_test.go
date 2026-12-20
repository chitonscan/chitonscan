//go:build integration

package identity

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/db/dbtest"
)

type fakeScans struct {
	list []RunningScan
	err  error
}

func (f *fakeScans) RunningInteractive(context.Context) ([]RunningScan, error) { return f.list, f.err }

type fakeCancel struct {
	mu  sync.Mutex
	got [][2]string
	err error
}

func (f *fakeCancel) Cancel(_ context.Context, id, reason string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.got = append(f.got, [2]string{id, reason})
	return f.err
}

// oidcWeb is a web Service whose provider is issuer, with the groups claim named groupsClaim.
func (e *env) oidcWeb(t *testing.T, issuer, groupsClaim, secret string, scans Scans, cancel Canceller) *Service {
	t.Helper()
	dep := &config.Deployment{}
	dep.OIDC.Issuer, dep.OIDC.ClientID, dep.OIDC.GroupsClaim = issuer, "chitonscan", groupsClaim
	dep.Web.PublicURL = "http://localhost:8080"
	if secret != "" {
		f := filepath.Join(t.TempDir(), "secret")
		if err := os.WriteFile(f, []byte(secret+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		dep.OIDC.ClientSecretFile = f
	}
	return New(Deps{Pool: dbtest.Open(t, "chitond_web", e.name), Valkey: e.vk, Crypt: e.crypt, Role: config.RoleWeb,
		Config: func() *config.Snapshot { return e.snap }, Now: e.now, Deployment: dep, Scans: scans, Canceller: cancel})
}

// signIn plays one sign-in: the service's redirect, the provider's code, and the callback with the cookies the
// browser would have kept.
func signIn(t *testing.T, svc *Service, idp *fakeIDP) *httptest.ResponseRecorder {
	t.Helper()
	start := httptest.NewRecorder()
	svc.OIDCStart(start, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/auth/oidc/login", nil))
	if start.Code != http.StatusFound {
		t.Fatalf("OIDCStart: %d %s", start.Code, start.Body)
	}
	code, state := idp.authorize(start.Header().Get("Location"))
	return callback(t, svc, start.Result().Cookies(), code, state)
}

func callback(t *testing.T, svc *Service, cookies []*http.Cookie, code, state string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet,
		"/auth/oidc/callback?"+url.Values{"code": {code}, "state": {state}}.Encode(), nil)
	for _, c := range cookies {
		if c.MaxAge > 0 {
			r.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value}) //nolint:gosec // a request cookie
		}
	}
	rec := httptest.NewRecorder()
	svc.OIDCCallback(rec, r)
	return rec
}

// sessionOf is the session cookie a callback set, or "".
func sessionOf(rec *httptest.ResponseRecorder) string {
	for _, c := range rec.Result().Cookies() {
		if c.Name == CookieName {
			return c.Value
		}
	}
	return ""
}

// signedIn is a sign-in that must succeed: it returns the session cookie and the user's id.
func (e *env) signedIn(t *testing.T, svc *Service, idp *fakeIDP) (string, string) {
	t.Helper()
	rec := signIn(t, svc, idp)
	c := sessionOf(rec)
	if rec.Code != http.StatusSeeOther || c == "" {
		t.Fatalf("sign-in: %d %q, want a redirect with a session", rec.Code, rec.Body)
	}
	var id string
	idp.mu.Lock()
	sub := idp.sub
	idp.mu.Unlock()
	e.one(t, fmt.Sprintf("SELECT id FROM users WHERE oidc_subject = '%s'", sub), &id)
	return c, id
}

func (e *env) auditCount(t *testing.T, action string) int {
	return e.count(t, fmt.Sprintf("SELECT count(*) FROM audit_log WHERE action = '%s'", action))
}

func (e *env) permissionOf(t *testing.T, user, group string) (perm, source string) {
	t.Helper()
	conn := e.count(t, fmt.Sprintf("SELECT count(*) FROM memberships WHERE user_id = '%s' AND group_id = '%s'", user, group))
	if conn == 0 {
		return "", ""
	}
	e.one(t, fmt.Sprintf("SELECT permission FROM memberships WHERE user_id = '%s' AND group_id = '%s'", user, group), &perm)
	e.one(t, fmt.Sprintf("SELECT source FROM memberships WHERE user_id = '%s' AND group_id = '%s'", user, group), &source)
	return perm, source
}

func (e *env) mapClaim(claim, group, permission string) {
	e.snap.GroupMap = append(e.snap.GroupMap, config.GroupMapping{ClaimValue: claim, GroupID: group, Permission: permission})
}

func TestOIDCSignIn(t *testing.T) {
	e := newEnv(t)
	idp := newFakeIDP(t)
	idp.set(func(p *fakeIDP) { p.scopes = []string{"openid", "profile", "email", "offline_access", "groups"} })
	svc := e.oidcWeb(t, idp.srv.URL, "groups", "test-secret", nil, nil)
	g1, g2 := e.group(t, uniq("g1")), e.group(t, uniq("g2"))
	e.mapClaim("staff", g1, "submit")
	e.mapClaim("readers", g1, "view")
	e.mapClaim("ops", g2, "view")
	idp.set(func(p *fakeIDP) { p.groups, p.groupsSet = []any{"readers", "staff", "unmapped"}, true })

	cookie, id := e.signedIn(t, svc, idp)
	host := strings.TrimPrefix(idp.srv.URL, "http://")
	var username, display, email string
	e.one(t, fmt.Sprintf("SELECT username FROM users WHERE id = '%s'", id), &username)
	e.one(t, fmt.Sprintf("SELECT display_name FROM users WHERE id = '%s'", id), &display)
	e.one(t, fmt.Sprintf("SELECT email FROM users WHERE id = '%s'", id), &email)
	if username != "alice@"+host || display != "Alice A" || email != "alice@example.org" {
		t.Errorf("the new user is %q %q %q", username, display, email)
	}
	if strings.Contains(idp.lastScope, "groups") == false || !strings.Contains(idp.lastScope, "offline_access") {
		t.Errorf("scope %q: want groups (the claim is set) and offline_access", idp.lastScope)
	}

	// The session works, with no second factor asked for: the provider's concern.
	p, err := svc.Authenticate(cookie2(cookie))
	if err != nil || p.UserID != id || p.MFAPending || p.IsAdmin || p.IsAccountAdmin {
		t.Errorf("Authenticate with the new session: %+v, %v", p, err)
	}
	// The highest rank wins where two claim values give one group; the unmapped value does nothing.
	if perm, src := e.permissionOf(t, id, g1); perm != "submit" || src != "oidc" {
		t.Errorf("group 1: %q from %q, want submit from oidc", perm, src)
	}
	if perm, _ := e.permissionOf(t, id, g2); perm != "" {
		t.Errorf("group 2: %q, want none: the provider did not give ops", perm)
	}
	// The refresh token is kept encrypted.
	var enc []byte
	e.one(t, fmt.Sprintf("SELECT refresh FROM oidc_grants WHERE user_id = '%s'", id), &enc)
	if plain, err := e.crypt.Decrypt(enc); err != nil || string(plain) != idp.refreshTokenOf(idp.sub) || strings.Contains(string(enc), "refresh-") {
		t.Errorf("the stored grant is not the provider's refresh token, encrypted: %v", err)
	}
	if n := e.auditCount(t, "user.create"); n != 1 {
		t.Errorf("user.create rows: %d", n)
	}
	var actor string
	e.one(t, "SELECT actor_name FROM audit_log WHERE action = 'membership.set'", &actor)
	if actor != "oidc" || e.auditCount(t, "membership.set") != 1 {
		t.Errorf("membership.set rows: %d by %q", e.auditCount(t, "membership.set"), actor)
	}

	// A second sign-in finds the same user by issuer and subject, whatever the provider now calls them: the username
	// stays, the display name and email follow, and nothing is audited, as nothing changed.
	idp.set(func(p *fakeIDP) { p.username, p.name = "alice.renamed", "Alice B" })
	_, id2 := e.signedIn(t, svc, idp)
	e.one(t, fmt.Sprintf("SELECT username FROM users WHERE id = '%s'", id), &username)
	e.one(t, fmt.Sprintf("SELECT display_name FROM users WHERE id = '%s'", id), &display)
	if id2 != id || username != "alice@"+host || display != "Alice B" {
		t.Errorf("second sign-in: user %s (was %s), username %q, display %q", id2, id, username, display)
	}
	if e.auditCount(t, "user.create") != 1 || e.auditCount(t, "membership.set") != 1 || e.auditCount(t, "membership.remove") != 0 {
		t.Error("a sign-in that changed nothing wrote audit rows")
	}
	if n := e.count(t, "SELECT count(*) FROM oidc_grants"); n != 1 {
		t.Errorf("grants: %d, want one per user", n)
	}
}

func cookie2(v string) *http.Request { return cookie(v) }

// TestOIDCGroupsScope: the groups scope is asked for only when a claim is set and the provider's discovery document
// lists it, since a provider that does not know a scope may refuse the whole sign-in.
func TestOIDCGroupsScope(t *testing.T) {
	e := newEnv(t)
	for _, c := range []struct {
		name, claim string
		scopes      []string
		want        bool
	}{
		{"offered and wanted", "groups", []string{"openid", "groups"}, true},
		{"not offered", "groups", []string{"openid", "profile"}, false},
		{"no list at all", "groups", nil, false},
		{"offered, no claim set", "", []string{"openid", "groups"}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			idp := newFakeIDP(t)
			idp.set(func(p *fakeIDP) { p.scopes = c.scopes })
			svc := e.oidcWeb(t, idp.srv.URL, c.claim, "test-secret", nil, nil)
			idp.set(func(p *fakeIDP) { p.sub = uniq("sub") })
			if rec := signIn(t, svc, idp); rec.Code != http.StatusSeeOther {
				t.Fatalf("sign-in: %d", rec.Code)
			}
			if got := slices.Contains(strings.Fields(idp.lastScope), "groups"); got != c.want {
				t.Errorf("scope %q: groups asked for = %v, want %v", idp.lastScope, got, c.want)
			}
			if !slices.Contains(strings.Fields(idp.lastScope), "offline_access") {
				t.Errorf("scope %q lacks offline_access", idp.lastScope)
			}
		})
	}
}

func TestOIDCSignInUsernameWithoutClaim(t *testing.T) {
	e := newEnv(t)
	idp := newFakeIDP(t)
	svc := e.oidcWeb(t, idp.srv.URL, "", "test-secret", nil, nil)
	idp.set(func(p *fakeIDP) { p.username = "" })
	_, id := e.signedIn(t, svc, idp)
	var username string
	e.one(t, fmt.Sprintf("SELECT username FROM users WHERE id = '%s'", id), &username)
	if want := idp.sub + "@" + strings.TrimPrefix(idp.srv.URL, "http://"); username != want {
		t.Errorf("username %q, want the subject in place of the missing claim: %q", username, want)
	}
	if strings.Contains(idp.lastScope, "groups") {
		t.Errorf("scope %q asks for groups though no claim is set", idp.lastScope)
	}
}

func TestOIDCRefusals(t *testing.T) {
	e := newEnv(t)
	idp := newFakeIDP(t)
	svc := e.oidcWeb(t, idp.srv.URL, "groups", "test-secret", nil, nil)
	users := func() int { return e.count(t, "SELECT count(*) FROM users WHERE oidc_issuer IS NOT NULL") }
	refused := func(name string, rec *httptest.ResponseRecorder) {
		t.Helper()
		if rec.Code != http.StatusForbidden && rec.Code != http.StatusBadRequest || sessionOf(rec) != "" {
			t.Errorf("%s: %d with session %q, want a refusal", name, rec.Code, sessionOf(rec))
		}
		if users() != 0 || e.count(t, "SELECT count(*) FROM oidc_grants") != 0 || e.count(t, "SELECT count(*) FROM sessions") != 0 {
			t.Errorf("%s: left a user, a grant or a session behind", name)
		}
	}

	t.Run("state", func(t *testing.T) {
		start := httptest.NewRecorder()
		svc.OIDCStart(start, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/auth/oidc/login", nil))
		code, _ := idp.authorize(start.Header().Get("Location"))
		refused("a state that is not the cookie's", callback(t, svc, start.Result().Cookies(), code, "another-state"))
		refused("no cookies", callback(t, svc, nil, code, "x"))
	})
	t.Run("nonce", func(t *testing.T) {
		idp.set(func(p *fakeIDP) { p.badNonce = true })
		defer idp.set(func(p *fakeIDP) { p.badNonce = false })
		refused("a nonce that is not the cookie's", signIn(t, svc, idp))
	})
	t.Run("audience", func(t *testing.T) {
		idp.set(func(p *fakeIDP) { p.badAudience = true })
		defer idp.set(func(p *fakeIDP) { p.badAudience = false })
		refused("an ID token for another client", signIn(t, svc, idp))
	})
	t.Run("no refresh token", func(t *testing.T) {
		idp.set(func(p *fakeIDP) { p.noRefresh = true })
		defer idp.set(func(p *fakeIDP) { p.noRefresh = false })
		refused("a provider that issues no refresh token", signIn(t, svc, idp))
	})
	t.Run("userinfo of another subject", func(t *testing.T) {
		idp.set(func(p *fakeIDP) { p.userinfoSub = "someone-else" })
		defer idp.set(func(p *fakeIDP) { p.userinfoSub = "" })
		refused("userinfo for a subject that is not the ID token's", signIn(t, svc, idp))
	})
	t.Run("provider refusal", func(t *testing.T) {
		start := httptest.NewRecorder()
		svc.OIDCStart(start, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/auth/oidc/login", nil))
		_, state := idp.authorize(start.Header().Get("Location"))
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet,
			"/auth/oidc/callback?error=access_denied&state="+state, nil)
		for _, c := range start.Result().Cookies() {
			r.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value}) //nolint:gosec // a request cookie
		}
		rec := httptest.NewRecorder()
		svc.OIDCCallback(rec, r)
		refused("the provider's own refusal", rec)
	})
	t.Run("wrong client secret", func(t *testing.T) {
		wrong := e.oidcWeb(t, idp.srv.URL, "groups", "not-the-secret", nil, nil)
		refused("a client secret the provider does not know", signIn(t, wrong, idp))
	})
	t.Run("disabled user", func(t *testing.T) {
		_, id := e.signedIn(t, svc, idp)
		e.sql(t, fmt.Sprintf("UPDATE users SET disabled_at = now() WHERE id = '%s'", id))
		sessions := e.count(t, "SELECT count(*) FROM sessions")
		rec := signIn(t, svc, idp)
		if rec.Code != http.StatusForbidden || sessionOf(rec) != "" || e.count(t, "SELECT count(*) FROM sessions") != sessions {
			t.Errorf("a disabled user: %d with session %q", rec.Code, sessionOf(rec))
		}
	})
	t.Run("username already taken", func(t *testing.T) {
		idp.set(func(p *fakeIDP) { p.sub, p.username = uniq("sub"), "bob" })
		taken := "bob@" + strings.TrimPrefix(idp.srv.URL, "http://")
		e.user(t, taken)
		before := users()
		rec := signIn(t, svc, idp)
		if rec.Code != http.StatusForbidden || sessionOf(rec) != "" || users() != before {
			t.Errorf("a label that is another user's: %d, session %q, users %d (was %d)", rec.Code, sessionOf(rec), users(), before)
		}
	})
}

func TestOIDCOff(t *testing.T) {
	e := newEnv(t)
	for _, call := range []func(*Service, http.ResponseWriter, *http.Request){(*Service).OIDCStart, (*Service).OIDCCallback} {
		rec := httptest.NewRecorder()
		call(e.web, rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/auth/oidc/login", nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("without an issuer: %d, want 404", rec.Code)
		}
	}
	if err := e.web.RefreshGrants(t.Context()); err != nil {
		t.Errorf("RefreshGrants without OIDC: %v", err)
	}
}

func TestOIDCProviderDown(t *testing.T) {
	e := newEnv(t)
	idp := newFakeIDP(t)
	svc := e.oidcWeb(t, idp.srv.URL, "", "test-secret", nil, nil)
	idp.srv.Close()
	rec := httptest.NewRecorder()
	svc.OIDCStart(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/auth/oidc/login", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("provider down: %d, want 503", rec.Code)
	}
}

func TestOIDCGroupClaim(t *testing.T) {
	e := newEnv(t)
	idp := newFakeIDP(t)
	svc := e.oidcWeb(t, idp.srv.URL, "groups", "test-secret", nil, nil)
	mapped, unmapped, retired := e.group(t, uniq("mapped")), e.group(t, uniq("unmapped")), e.group(t, uniq("retired"), "deleted_at = now()")
	local := e.group(t, uniq("local-mapped"))
	e.mapClaim("m", mapped, "submit")
	e.mapClaim("r", retired, "view")
	e.mapClaim("l", local, "view")
	_, id := e.signedIn(t, svc, idp) // no claim yet: the provider gave none, so nothing is applied
	if perm, _ := e.permissionOf(t, id, mapped); perm != "" {
		t.Fatalf("a missing claim gave %q", perm)
	}
	e.member(t, id, unmapped, "view") // a local row in an unmapped group
	refresh := func() {
		t.Helper()
		e.advance(config.OIDCRefresh + time.Second)
		if err := svc.RefreshGrants(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	set := func(v any) { idp.set(func(p *fakeIDP) { p.groups, p.groupsSet = v, true }) }
	state := func() string {
		a, _ := e.permissionOf(t, id, mapped)
		b, _ := e.permissionOf(t, id, retired)
		c, src := e.permissionOf(t, id, local)
		d, _ := e.permissionOf(t, id, unmapped)
		return fmt.Sprintf("mapped=%s retired=%s local=%s/%s unmapped=%s", a, b, c, src, d)
	}

	set([]any{"m", "r"}) // the claim gives the retired group too
	refresh()
	if got, want := state(), "mapped=submit retired= local=/ unmapped=view"; got != want {
		t.Errorf("a claim that gives a retired group: %s, want %s (a retired group is never given)", got, want)
	}
	sets := e.auditCount(t, "membership.set")
	refresh()
	if e.auditCount(t, "membership.set") != sets {
		t.Error("a refresh that changed nothing wrote an audit row")
	}

	// A local row in a mapped group is overwritten when the claim gives the group, and kept when it does not.
	e.member(t, id, local, "submit")
	set("m") // a string is a list of one
	refresh()
	if got, want := state(), "mapped=submit retired= local=submit/local unmapped=view"; got != want {
		t.Errorf("a local row the claim does not give: %s, want %s", got, want)
	}
	set([]any{"m", "l"})
	refresh()
	if got, want := state(), "mapped=submit retired= local=view/oidc unmapped=view"; got != want {
		t.Errorf("a local row the claim gives: %s, want %s", got, want)
	}

	// A claim that is missing, null or malformed changes nothing, so a fault at the provider never wipes access.
	removes := e.auditCount(t, "membership.remove")
	for name, v := range map[string]any{"null": nil, "number": 7, "array of numbers": []any{1, 2}, "object": map[string]any{"a": 1}} {
		set(v)
		refresh()
		if got, want := state(), "mapped=submit retired= local=view/oidc unmapped=view"; got != want {
			t.Errorf("a %s claim: %s, want no change", name, got)
		}
	}
	idp.set(func(p *fakeIDP) { p.groupsSet = false })
	refresh()
	if got, want := state(), "mapped=submit retired= local=view/oidc unmapped=view"; got != want || e.auditCount(t, "membership.remove") != removes {
		t.Errorf("a missing claim: %s, want no change", got)
	}

	// An empty array is authoritative: every oidc row in a mapped group goes, with audit rows; local rows in
	// unmapped groups stay.
	set([]any{})
	refresh()
	if got, want := state(), "mapped= retired= local=/ unmapped=view"; got != want {
		t.Errorf("an empty array: %s, want %s", got, want)
	}
	if e.auditCount(t, "membership.remove")-removes != 2 {
		t.Errorf("membership.remove rows: %d new, want 2", e.auditCount(t, "membership.remove")-removes)
	}

	// The map's permission is looked up: a permission that is not a level is skipped, not applied.
	e.mapClaim("bad", local, "no-such-level")
	set([]any{"bad"})
	refresh()
	if got, want := state(), "mapped= retired= local=/ unmapped=view"; got != want {
		t.Errorf("a mapping to an unknown level: %s, want %s", got, want)
	}
}

// When the sign-in asks for the groups scope, a claim the provider leaves out is its answer that the user has none, as
// with Dex for a user in no group; without the scope it is no answer (TestOIDCGroupClaim). Anything that is not a string
// or an array of strings is no answer either way.
func TestOIDCGroupClaimAsked(t *testing.T) {
	e := newEnv(t)
	idp := newFakeIDP(t)
	idp.set(func(p *fakeIDP) { p.scopes = []string{"openid", "profile", "email", "offline_access", "groups"} })
	svc := e.oidcWeb(t, idp.srv.URL, "groups", "test-secret", nil, nil)
	mapped, other := e.group(t, uniq("mapped")), e.group(t, uniq("other"))
	e.mapClaim("m", mapped, "submit")
	idp.set(func(p *fakeIDP) { p.groups, p.groupsSet = []any{"m"}, true })
	_, id := e.signedIn(t, svc, idp)
	if !strings.Contains(idp.lastScope, "groups") {
		t.Fatalf("the sign-in asked for %q, want the groups scope", idp.lastScope)
	}
	e.member(t, id, other, "view") // a local row: the provider's silence does not touch it
	refresh := func() {
		t.Helper()
		e.advance(config.OIDCRefresh + time.Second)
		if err := svc.RefreshGrants(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	held := func() string { p, _ := e.permissionOf(t, id, mapped); return p }
	if held() != "submit" {
		t.Fatalf("the claim gave %q", held())
	}

	// Malformed: no answer.
	idp.set(func(p *fakeIDP) { p.groups, p.groupsSet = 7, true })
	refresh()
	if held() != "submit" {
		t.Errorf("a claim that is a number: %q, want no change", held())
	}
	// Null and missing: no groups.
	for name, set := range map[string]func(*fakeIDP){
		"null":    func(p *fakeIDP) { p.groups, p.groupsSet = nil, true },
		"missing": func(p *fakeIDP) { p.groupsSet = false },
	} {
		idp.set(func(p *fakeIDP) { p.groups, p.groupsSet = []any{"m"}, true })
		refresh()
		if held() != "submit" {
			t.Fatalf("%s: the claim gave %q", name, held())
		}
		removes := e.auditCount(t, "membership.remove")
		idp.set(set)
		refresh()
		if held() != "" {
			t.Errorf("a %s claim with the scope asked for: %q, want the group gone", name, held())
		}
		if got := e.auditCount(t, "membership.remove") - removes; got != 1 {
			t.Errorf("a %s claim: %d membership.remove rows, want 1", name, got)
		}
		if p, _ := e.permissionOf(t, id, other); p != "view" {
			t.Errorf("a %s claim removed a local row: %q", name, p)
		}
	}
}

func TestRefreshGrants(t *testing.T) {
	e := newEnv(t)
	idp := newFakeIDP(t)
	svc := e.oidcWeb(t, idp.srv.URL, "groups", "test-secret", nil, nil)
	group := e.group(t, uniq("team"))
	e.mapClaim("team", group, "submit")
	idp.set(func(p *fakeIDP) { p.groups, p.groupsSet, p.rotate = []any{"team"}, true, true })
	cookieValue, id := e.signedIn(t, svc, idp)
	sub := idp.sub

	dueAt := func() time.Time {
		var d time.Time
		e.one(t, fmt.Sprintf("SELECT due_at FROM oidc_grants WHERE user_id = '%s'", id), &d)
		return d
	}
	if err := svc.RefreshGrants(t.Context()); err != nil || idp.refreshes() != 0 {
		t.Fatalf("before the interval: %v, %d refreshes; a grant is asked about only when due", err, idp.refreshes())
	}

	t.Run("a refresh applies a changed claim and stores the rotated token", func(t *testing.T) {
		before := idp.refreshTokenOf(sub)
		idp.set(func(p *fakeIDP) { p.groups = []any{} })
		e.advance(config.OIDCRefresh + time.Second)
		if err := svc.RefreshGrants(t.Context()); err != nil {
			t.Fatal(err)
		}
		if perm, _ := e.permissionOf(t, id, group); perm != "" {
			t.Errorf("after the claim emptied: %q", perm)
		}
		after := idp.refreshTokenOf(sub)
		var enc []byte
		e.one(t, fmt.Sprintf("SELECT refresh FROM oidc_grants WHERE user_id = '%s'", id), &enc)
		plain, err := e.crypt.Decrypt(enc)
		if err != nil || after == before || string(plain) != after {
			t.Errorf("the rotated token was not stored: stored %q, provider's %q (was %q), %v", plain, after, before, err)
		}
		if !dueAt().After(e.now()) {
			t.Error("the next refresh was not scheduled")
		}
		// The rotated token works at the next refresh.
		e.advance(config.OIDCRefresh + time.Second)
		if err := svc.RefreshGrants(t.Context()); err != nil || idp.refreshes() != 2 {
			t.Errorf("second refresh: %v, %d refreshes", err, idp.refreshes())
		}
		if _, err := svc.Authenticate(cookie(cookieValue)); err != nil {
			t.Errorf("a refresh ended the session: %v", err)
		}
	})

	t.Run("userinfo for someone else changes nothing", func(t *testing.T) {
		e.sql(t, fmt.Sprintf("DELETE FROM memberships WHERE user_id = '%s'", id))
		e.member(t, id, group, "submit")
		idp.set(func(p *fakeIDP) { p.userinfoSub = "someone-else"; p.groups = []any{} })
		e.advance(config.OIDCRefresh + time.Second)
		due := dueAt()
		if err := svc.RefreshGrants(t.Context()); err != nil {
			t.Fatal(err)
		}
		if perm, _ := e.permissionOf(t, id, group); perm != "submit" || !dueAt().Equal(due) {
			t.Errorf("another subject's groups were applied: membership %q", perm)
		}
		idp.set(func(p *fakeIDP) { p.userinfoSub = "" })
	})

	t.Run("an answer that is not an answer changes nothing", func(t *testing.T) {
		e.sql(t, fmt.Sprintf("DELETE FROM memberships WHERE user_id = '%s'", id))
		e.member(t, id, group, "submit")
		idp.set(func(p *fakeIDP) { p.refreshFails = http.StatusInternalServerError })
		e.advance(config.OIDCRefresh + time.Second)
		due := dueAt()
		calls := idp.refreshes()
		if err := svc.RefreshGrants(t.Context()); err != nil {
			t.Fatalf("a provider that is failing is not an error of ours: %v", err)
		}
		// The client library may try its other way of sending the client's credentials once; the run must not go
		// round again for a grant it has already tried.
		if n := idp.refreshes() - calls; n < 1 || n > 2 {
			t.Errorf("the grant was asked about %d times in one run, want it tried once (at most twice by the library)", n)
		}
		if _, err := svc.Authenticate(cookie(cookieValue)); err != nil || !dueAt().Equal(due) {
			t.Errorf("the session or the due time changed: %v", err)
		}
		if perm, _ := e.permissionOf(t, id, group); perm != "submit" {
			t.Errorf("the membership became %q", perm)
		}
		// And a provider that is not there at all.
		idp.srv.Close()
		if err := svc.RefreshGrants(t.Context()); err != nil {
			t.Fatalf("an unreachable provider: %v", err)
		}
		if _, err := svc.Authenticate(cookie(cookieValue)); err != nil {
			t.Errorf("an unreachable provider ended the session: %v", err)
		}
	})
}

func TestRefreshGrantInvalid(t *testing.T) {
	e := newEnv(t)
	idp := newFakeIDP(t)
	svc := e.oidcWeb(t, idp.srv.URL, "groups", "test-secret", nil, nil)
	oidcGroup, localGroup := e.group(t, uniq("o")), e.group(t, uniq("l"))
	e.mapClaim("team", oidcGroup, "submit")
	idp.set(func(p *fakeIDP) { p.groups, p.groupsSet = []any{"team"}, true })
	cookieValue, id := e.signedIn(t, svc, idp)
	e.member(t, id, localGroup, "view")
	tok := e.personalToken(t, id)
	if _, err := svc.Authenticate(bearer(tok)); err != nil {
		t.Fatalf("the token before: %v", err)
	}

	idp.set(func(p *fakeIDP) { p.invalidGrant = true })
	e.advance(config.OIDCRefresh + time.Second)
	if err := svc.RefreshGrants(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Authenticate(cookie(cookieValue)); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("the session after invalid_grant: %v", err)
	}
	if _, err := svc.Authenticate(bearer(tok)); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("the personal token after invalid_grant: %v", err)
	}
	if n := e.count(t, "SELECT count(*) FROM oidc_grants"); n != 0 {
		t.Errorf("grants left: %d", n)
	}
	if perm, _ := e.permissionOf(t, id, oidcGroup); perm != "" {
		t.Errorf("the oidc membership stayed: %q", perm)
	}
	if perm, src := e.permissionOf(t, id, localGroup); perm != "view" || src != "local" {
		t.Errorf("the local membership: %q from %q, want it kept", perm, src)
	}
	if n := e.count(t, fmt.Sprintf("SELECT count(*) FROM users WHERE id = '%s' AND disabled_at IS NULL", id)); n != 1 {
		t.Error("the user was disabled: the provider may reinstate them")
	}
	if e.auditCount(t, "session.revoke_all") != 1 || e.auditCount(t, "membership.remove") != 1 {
		t.Errorf("audit rows: session.revoke_all %d, membership.remove %d", e.auditCount(t, "session.revoke_all"), e.auditCount(t, "membership.remove"))
	}
	// Signing in again brings everything back.
	idp.set(func(p *fakeIDP) { p.invalidGrant = false })
	if c, _ := e.signedIn(t, svc, idp); c == "" {
		t.Error("no sign-in after reinstatement")
	}
	if _, err := svc.Authenticate(bearer(tok)); err != nil {
		t.Errorf("the token after signing in again: %v", err)
	}
}

func TestRefreshGrantKept(t *testing.T) {
	e := newEnv(t)
	idp := newFakeIDP(t)
	svc := e.oidcWeb(t, idp.srv.URL, "", "test-secret", nil, nil)
	grants := func() int { return e.count(t, "SELECT count(*) FROM oidc_grants") }
	login := func(name string) (string, string) {
		idp.set(func(p *fakeIDP) { p.sub, p.username = uniq("sub"), name })
		return e.signedIn(t, svc, idp)
	}
	run := func() {
		t.Helper()
		e.advance(config.OIDCRefresh + time.Second)
		if err := svc.RefreshGrants(t.Context()); err != nil {
			t.Fatal(err)
		}
	}

	// Nothing needs this grant: the session is revoked and there is no token or scan.
	c, id := login("nothing")
	e.sql(t, fmt.Sprintf("UPDATE sessions SET revoked_at = now() WHERE user_id = '%s'", id))
	_ = c
	run()
	if grants() != 0 || idp.refreshes() != 0 {
		t.Errorf("a grant nothing needs: %d left, %d refreshes; it is dropped without asking the provider", grants(), idp.refreshes())
	}

	// Each of the three things keeps a grant.
	_, id = login("by-token")
	e.sql(t, fmt.Sprintf("UPDATE sessions SET revoked_at = now() WHERE user_id = '%s'", id))
	tok := e.personalToken(t, id)
	run()
	if grants() != 1 {
		t.Error("a personal token did not keep its grant")
	}
	e.sql(t, fmt.Sprintf("UPDATE api_tokens SET revoked_at = now() WHERE owner_id = '%s'", id))
	e.sql(t, fmt.Sprintf(`INSERT INTO scans (id, via, state, submitter, user_id, received_at)
		VALUES (gen_random_uuid(), 'ui', 'running', 'x', '%s', now())`, id))
	run()
	if grants() != 1 {
		t.Error("a running interactive scan did not keep its grant; or the revoked token did")
	}
	e.sql(t, fmt.Sprintf("UPDATE scans SET state = 'completed', outcome = 'clean', completed_at = now() WHERE user_id = '%s'", id))
	run()
	if grants() != 0 {
		t.Error("a grant with a revoked token and a completed scan was kept")
	}
	_ = tok

	// A session counts only while it is live: idle past auth.session_idle it does not.
	login("idle")
	run() // the session was last seen at the sign-in, and the clock has moved 5 minutes: live
	if grants() != 1 {
		t.Fatal("a live session did not keep its grant")
	}
	e.advance(2 * time.Hour)
	if err := svc.RefreshGrants(t.Context()); err != nil {
		t.Fatal(err)
	}
	if grants() != 0 {
		t.Error("a session idle for two hours kept its grant")
	}
}

func TestRefreshGrantsShared(t *testing.T) {
	e := newEnv(t)
	idp := newFakeIDP(t)
	pods := []*Service{e.oidcWeb(t, idp.srv.URL, "", "test-secret", nil, nil), e.oidcWeb(t, idp.srv.URL, "", "test-secret", nil, nil),
		e.oidcWeb(t, idp.srv.URL, "", "test-secret", nil, nil)}
	const users = 9
	for i := range users {
		idp.set(func(p *fakeIDP) { p.sub, p.username = uniq("sub"), fmt.Sprintf("u%d", i) })
		e.signedIn(t, pods[0], idp)
	}
	e.advance(config.OIDCRefresh + time.Second)
	var wg sync.WaitGroup
	for _, pod := range pods {
		wg.Go(func() {
			if err := pod.RefreshGrants(t.Context()); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if n := idp.refreshes(); n != users {
		t.Errorf("%d refreshes for %d grants across %d pods: each is refreshed once per interval", n, users, len(pods))
	}
	if n := e.count(t, fmt.Sprintf("SELECT count(*) FROM oidc_grants WHERE due_at > '%s'", e.now().Format(time.RFC3339Nano))); n != users {
		t.Errorf("%d grants rescheduled, want %d", n, users)
	}
}

// TestRefreshGrantsSkipsLocked: a grant another pod is working on is left to it. A pod that waited for it instead
// would stand idle through the other's call to the provider.
func TestRefreshGrantsSkipsLocked(t *testing.T) {
	e := newEnv(t)
	idp := newFakeIDP(t)
	svc := e.oidcWeb(t, idp.srv.URL, "", "test-secret", nil, nil)
	var ids []string
	for i := range 3 {
		idp.set(func(p *fakeIDP) { p.sub, p.username = uniq("sub"), fmt.Sprintf("u%d", i) })
		_, id := e.signedIn(t, svc, idp)
		ids = append(ids, id)
	}
	e.advance(config.OIDCRefresh + time.Second)

	conn, err := pgx.Connect(t.Context(), dbtest.ConnString(t, "postgres", e.name))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	tx, err := conn.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(t.Context(), "SELECT 1 FROM oidc_grants WHERE user_id = $1 FOR UPDATE", ids[0]); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	start := time.Now()
	if err := svc.RefreshGrants(ctx); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 3*time.Second || idp.refreshes() != 2 {
		t.Errorf("with one grant locked: %d refreshes in %v, want the other two, without waiting", idp.refreshes(), took)
	}
	must(t, tx.Rollback(t.Context()))
	if err := svc.RefreshGrants(t.Context()); err != nil || idp.refreshes() != 3 {
		t.Errorf("once released: %v, %d refreshes, want the third", err, idp.refreshes())
	}
}

func TestRecheckScans(t *testing.T) {
	e := newEnv(t)
	group := e.group(t, uniq("team"))
	ok := e.user(t, uniq("ok"))
	e.member(t, ok, group, "submit")
	disabled := e.user(t, uniq("disabled"), "disabled_at = now()")
	viewer := e.user(t, uniq("viewer"))
	e.member(t, viewer, group, "view")
	removed := e.user(t, uniq("removed"))
	noGrant := e.user(t, uniq("nogrant"), "oidc_issuer = 'https://idp.test', oidc_subject = 'x1'")
	withGrant := e.user(t, uniq("grant"), "oidc_issuer = 'https://idp.test', oidc_subject = 'x2'")
	e.sql(t, fmt.Sprintf("INSERT INTO oidc_grants (user_id, refresh, due_at) VALUES ('%s', '\\x00', now())", withGrant))
	scans := &fakeScans{list: []RunningScan{
		{ID: "ok-no-group", UserID: ok},
		{ID: "ok-in-group", UserID: ok, GroupID: group},
		{ID: "disabled", UserID: disabled},
		{ID: "viewer", UserID: viewer, GroupID: group},
		{ID: "left-group", UserID: removed, GroupID: group},
		{ID: "no-grant", UserID: noGrant},
		{ID: "with-grant", UserID: withGrant},
		{ID: "no-submitter"},
		{ID: "deleted-user", UserID: "11111111-1111-1111-1111-111111111111"},
	}}
	cancel := &fakeCancel{}
	svc := e.oidcWeb(t, "", "", "", scans, cancel)

	if err := svc.RecheckScans(t.Context()); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range cancel.got {
		if c[1] != "permission_revoked" {
			t.Errorf("%s was cancelled with %q", c[0], c[1])
		}
		got = append(got, c[0])
	}
	slices.Sort(got)
	want := []string{"deleted-user", "disabled", "left-group", "no-grant", "no-submitter", "viewer"}
	if !slices.Equal(got, want) {
		t.Errorf("cancelled %v, want %v", got, want)
	}

	// A failure to cancel one scan does not stop the others, and is reported.
	cancel.got, cancel.err = nil, errors.New("valkey is down")
	if err := svc.RecheckScans(t.Context()); err == nil || len(cancel.got) != len(want) {
		t.Errorf("a cancel failure: %v after %d attempts, want an error after %d", err, len(cancel.got), len(want))
	}
	// A failure to list is reported, and nothing is cancelled.
	cancel.got, scans.err = nil, errors.New("records are down")
	if err := svc.RecheckScans(t.Context()); err == nil || len(cancel.got) != 0 {
		t.Errorf("a list failure: %v, %d cancelled", err, len(cancel.got))
	}
}

// TestOIDCDex runs one real sign-in against the compose stack's Dex: discovery, the authorization code with PKCE, the
// ID token, userinfo, and a refresh. Its static users carry no groups; group changes at a directory are TestDeployedSignIn's.
func TestOIDCDex(t *testing.T) {
	issuer := os.Getenv("CHITOND_TEST_OIDC")
	if issuer == "" {
		t.Skip("CHITOND_TEST_OIDC is not set")
	}
	e := newEnv(t)
	svc := e.oidcWeb(t, issuer, "", "chitonscan-test-secret", nil, nil)

	start := httptest.NewRecorder()
	svc.OIDCStart(start, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/auth/oidc/login", nil))
	if start.Code != http.StatusFound {
		t.Fatalf("OIDCStart: %d %s", start.Code, start.Body)
	}
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Timeout: 20 * time.Second, CheckRedirect: func(r *http.Request, _ []*http.Request) error {
		if r.URL.Host == "localhost:8080" {
			return http.ErrUseLastResponse // the service's own redirect URI: the test plays the service
		}
		return nil
	}}
	get, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, start.Header().Get("Location"), nil)
	resp, err := client.Do(get)
	if err != nil {
		t.Fatal(err)
	}
	form, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(form), "password") {
		t.Fatalf("Dex's login page: %d %.200s", resp.StatusCode, form)
	}
	post, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, resp.Request.URL.String(),
		strings.NewReader(url.Values{"login": {"tester@example.org"}, "password": {"password"}}.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err = client.Do(post)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	back, err := resp.Location()
	if err != nil || back.Query().Get("code") == "" {
		t.Fatalf("Dex's answer to the login: %d, %v, want a redirect to the service with a code", resp.StatusCode, err)
	}
	rec := callback(t, svc, start.Result().Cookies(), back.Query().Get("code"), back.Query().Get("state"))
	c := sessionOf(rec)
	if rec.Code != http.StatusSeeOther || c == "" {
		t.Fatalf("the callback: %d %s", rec.Code, rec.Body)
	}
	var id, username string
	e.one(t, "SELECT id FROM users WHERE oidc_issuer = '"+issuer+"'", &id)
	e.one(t, "SELECT username FROM users WHERE id = '"+id+"'", &username)
	if !strings.HasSuffix(username, "@localhost:5556") {
		t.Errorf("username %q, want a label ending in the issuer's host", username)
	}
	if p, err := svc.Authenticate(cookie(c)); err != nil || p.UserID != id {
		t.Errorf("the session: %+v, %v", p, err)
	}
	var enc1, enc2 []byte
	e.one(t, fmt.Sprintf("SELECT refresh FROM oidc_grants WHERE user_id = '%s'", id), &enc1)
	e.advance(config.OIDCRefresh + time.Second)
	if err := svc.RefreshGrants(t.Context()); err != nil {
		t.Fatal(err)
	}
	e.one(t, fmt.Sprintf("SELECT refresh FROM oidc_grants WHERE user_id = '%s'", id), &enc2)
	if string(enc1) == string(enc2) {
		t.Error("the refresh did not run against Dex: the grant is as it was")
	}
	if _, err := svc.Authenticate(cookie(c)); err != nil {
		t.Errorf("the session after a refresh: %v", err)
	}
}

// A refresh that narrows a user's access checks that user's running scans in the same pass, so a removal does not wait
// for the recheck timer, which runs on its own: the test never calls RecheckScans.
func TestRefreshGrantsRecheckScans(t *testing.T) {
	e := newEnv(t)
	idp := newFakeIDP(t)
	group := e.group(t, uniq("team"))
	e.mapClaim("team", group, "submit")
	e.mapClaim("readers", group, "view")
	idp.set(func(p *fakeIDP) { p.groups, p.groupsSet, p.rotate = []any{"team"}, true, true })
	scans, cancel := &fakeScans{}, &fakeCancel{}
	svc := e.oidcWeb(t, idp.srv.URL, "groups", "test-secret", scans, cancel)
	_, id := e.signedIn(t, svc, idp)
	// Another user who is not in the group, and so would fail a recheck: the pass checks only the user it refreshed.
	stranger := e.user(t, uniq("stranger"))
	scans.list = []RunningScan{{ID: "mine", UserID: id, GroupID: group}, {ID: "mine-no-group", UserID: id},
		{ID: "strangers", UserID: stranger, GroupID: group}}
	refresh := func() {
		t.Helper()
		e.advance(config.OIDCRefresh + time.Second)
		if err := svc.RefreshGrants(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	cancelled := func() []string {
		var got []string
		for _, c := range cancel.got {
			if c[1] != "permission_revoked" {
				t.Errorf("%s was cancelled with %q", c[0], c[1])
			}
			got = append(got, c[0])
		}
		cancel.got = nil
		return got
	}

	refresh()
	if got := cancelled(); len(got) != 0 {
		t.Errorf("a refresh that changed nothing cancelled %v", got)
	}

	idp.set(func(p *fakeIDP) { p.groups = []any{"readers"} })
	refresh()
	if got := cancelled(); !slices.Equal(got, []string{"mine"}) {
		t.Errorf("after a permission lowered below submit: cancelled %v, want [mine]", got)
	}

	idp.set(func(p *fakeIDP) { p.groups = []any{"team"} })
	refresh()
	if got := cancelled(); len(got) != 0 {
		t.Errorf("after the permission came back: cancelled %v", got)
	}

	idp.set(func(p *fakeIDP) { p.groups = []any{} })
	refresh()
	if got := cancelled(); !slices.Equal(got, []string{"mine"}) {
		t.Errorf("after the group was removed: cancelled %v, want [mine] and not the stranger's", got)
	}

	// A scan that cannot be cancelled does not fail the refresh: the grant moves on, and the periodic recheck is the
	// backstop.
	idp.set(func(p *fakeIDP) { p.groups = []any{"team"} })
	refresh()
	cancelled()
	cancel.err = errors.New("valkey is down")
	idp.set(func(p *fakeIDP) { p.groups = []any{} })
	refresh()
	if len(cancel.got) != 1 {
		t.Errorf("a failing cancel: %d attempts, want 1", len(cancel.got))
	}
	var due time.Time
	e.one(t, fmt.Sprintf("SELECT due_at FROM oidc_grants WHERE user_id = '%s'", id), &due)
	if !due.After(e.now()) {
		t.Error("the grant was not scheduled again after a failed cancel")
	}
	cancel.err, cancel.got = nil, nil

	// The provider's invalid_grant ends the grant and the memberships, and the scans with them.
	idp.set(func(p *fakeIDP) { p.groups = []any{"team"} })
	refresh()
	cancelled()
	idp.set(func(p *fakeIDP) { p.invalidGrant = true })
	refresh()
	if got := cancelled(); !slices.Equal(got, []string{"mine", "mine-no-group"}) {
		t.Errorf("after invalid_grant: cancelled %v, want both of the user's scans", got)
	}
}
