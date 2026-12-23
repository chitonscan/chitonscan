//go:build integration

package identity

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/crypt"
	"github.com/chitonscan/chitonscan/internal/db/dbtest"
	"github.com/chitonscan/chitonscan/internal/token"
)

// env is a migrated database with a web and an ingress Service over it, sharing one clock, configuration and Valkey.
type env struct {
	name    string
	web     *Service
	ingress *Service
	crypt   *crypt.Crypt
	vk      *redis.Client
	snap    *config.Snapshot
	offset  atomic.Int64 // nanoseconds the clock is ahead of real time
	base    time.Time
	sleeps  []time.Duration
	mu      sync.Mutex
}

func valkey(t *testing.T) *redis.Client {
	t.Helper()
	addr := os.Getenv("CHITOND_TEST_VALKEY")
	if addr == "" {
		t.Skip("CHITOND_TEST_VALKEY is not set")
	}
	c := redis.NewClient(&redis.Options{Addr: addr, Password: "valkey"})
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{name: dbtest.Migrated(t), vk: valkey(t), snap: &config.Snapshot{Settings: config.Defaults()}, base: time.Now()}
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte("1:"+base64.StdEncoding.EncodeToString(key)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.crypt = crypt.New(keyFile)
	mk := func(user string, role config.Role) *Service {
		s := New(Deps{Pool: dbtest.Open(t, user, e.name), Valkey: e.vk, Crypt: e.crypt, Role: role,
			Config: func() *config.Snapshot { return e.snap }, Now: e.now})
		s.sleep = func(_ context.Context, d time.Duration) error {
			e.mu.Lock()
			e.sleeps = append(e.sleeps, d)
			e.mu.Unlock()
			return nil
		}
		return s
	}
	e.web, e.ingress = mk("chitond_web", config.RoleWeb), mk("chitond_ingress", config.RoleIngress)
	return e
}

func (e *env) now() time.Time { return e.base.Add(time.Duration(e.offset.Load())) }

func (e *env) advance(d time.Duration) { e.offset.Add(int64(d)) }

func (e *env) slept() []time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := slices.Clone(e.sleeps)
	e.sleeps = nil
	return out
}

func (e *env) sql(t *testing.T, stmts ...string) { t.Helper(); dbtest.AdminExec(t, e.name, stmts...) }

// one runs a query as the superuser and scans its one row into dest.
func (e *env) one(t *testing.T, query string, dest ...any) {
	t.Helper()
	conn, err := pgx.Connect(t.Context(), dbtest.ConnString(t, "postgres", e.name))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	if err := conn.QueryRow(t.Context(), query).Scan(dest...); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

func (e *env) count(t *testing.T, query string) int {
	t.Helper()
	var n int
	e.one(t, query, &n)
	return n
}

var seq atomic.Int64

// uniq is a name no other test uses, so the shared Valkey's counters do not meet.
func uniq(prefix string) string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%s-%x-%d", prefix, b, seq.Add(1))
}

const goodPassword = "a-good-long-password"

// user makes a local user with goodPassword and returns its id.
func (e *env) user(t *testing.T, username string, extra ...string) string {
	t.Helper()
	hash, err := e.web.hashPassword(t.Context(), goodPassword)
	if err != nil {
		t.Fatal(err)
	}
	var id string
	conn, err := pgx.Connect(t.Context(), dbtest.ConnString(t, "postgres", e.name))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	if err := conn.QueryRow(t.Context(), `INSERT INTO users (id, username, display_name, password_hash)
		VALUES (gen_random_uuid(), $1, $1, $2) RETURNING id`, username, hash).Scan(&id); err != nil {
		t.Fatal(err)
	}
	for _, x := range extra {
		e.sql(t, fmt.Sprintf("UPDATE users SET %s WHERE id = '%s'", x, id))
	}
	return id
}

func (e *env) group(t *testing.T, name string, extra ...string) string {
	t.Helper()
	var id string
	e.one(t, fmt.Sprintf("INSERT INTO groups (id, name) VALUES (gen_random_uuid(), '%s') RETURNING id", name), &id)
	for _, x := range extra {
		e.sql(t, fmt.Sprintf("UPDATE groups SET %s WHERE id = '%s'", x, id))
	}
	return id
}

func (e *env) member(t *testing.T, user, group, level string) {
	t.Helper()
	e.sql(t, fmt.Sprintf(`INSERT INTO memberships (user_id, group_id, permission) VALUES ('%s', '%s', '%s')
		ON CONFLICT (user_id, group_id) DO UPDATE SET permission = '%s'`, user, group, level, level))
}

// groupToken makes a group token with a level and returns its value.
func (e *env) groupToken(t *testing.T, group, level string) string {
	t.Helper()
	tok, err := token.New(token.Group)
	if err != nil {
		t.Fatal(err)
	}
	e.sql(t, fmt.Sprintf(`INSERT INTO api_tokens (id, kind, ident, token_hash, label, group_id, permission, callback_secret, expires_at)
		VALUES (gen_random_uuid(), 'group', '%s', '\x%x', 'ci', '%s', '%s', '\x00', now() + interval '1 day')`,
		tok.Ident, tok.Hash[:], group, level))
	return tok.Value
}

func (e *env) personalToken(t *testing.T, user string) string {
	t.Helper()
	v, _, err := e.web.CreatePersonalToken(t.Context(), user, "test", e.now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func bearer(value string) *http.Request {
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/scans", nil)
	if value != "" {
		r.Header.Set("Authorization", "Bearer "+value)
	}
	return r
}

func cookie(value string) *http.Request {
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/ui/api/me", nil)
	r.AddCookie(&http.Cookie{Name: CookieName, Value: value}) //nolint:gosec // a request cookie: the attributes are the response's
	return r
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestAuthenticateTokens(t *testing.T) {
	e := newEnv(t)
	alice := e.user(t, uniq("alice"))
	g := e.group(t, uniq("g"))
	valid := e.personalToken(t, alice)
	gt := e.groupToken(t, g, "submit")

	for name, svc := range map[string]*Service{"web": e.web, "ingress": e.ingress} {
		p, err := svc.Authenticate(bearer(valid))
		if err != nil || p.Kind != KindPersonal || p.UserID != alice || p.TokenID == "" || p.GroupID != "" {
			t.Errorf("%s: personal token: %+v, %v", name, p, err)
		}
		p, err = svc.Authenticate(bearer(gt))
		if err != nil || p.Kind != KindGroup || p.GroupID != g || p.TokenLevel != "submit" || p.UserID != "" {
			t.Errorf("%s: group token: %+v, %v", name, p, err)
		}
	}

	// Every cause of refusal is the same value, so the same body.
	other, _ := token.New(token.Personal)
	expiring := e.personalToken(t, alice)
	revoked := e.personalToken(t, alice)
	disabledUser := e.user(t, uniq("disabled"), "disabled_at = now()")
	_ = disabledUser
	bob := e.user(t, uniq("bob"))
	bobToken := e.personalToken(t, bob)
	oidcUser := e.user(t, uniq("oidc"), "oidc_issuer = 'https://idp.test', oidc_subject = 'sub-1'")
	oidcToken := e.personalToken(t, oidcUser)
	_, expHash, _ := token.Parse(expiring)
	_, revHash, _ := token.Parse(revoked)
	e.sql(t, fmt.Sprintf(`UPDATE api_tokens SET expires_at = now() - interval '1 minute' WHERE token_hash = '\x%x'`, expHash),
		fmt.Sprintf(`UPDATE api_tokens SET revoked_at = now() WHERE token_hash = '\x%x'`, revHash),
		fmt.Sprintf("UPDATE users SET disabled_at = now() WHERE id = '%s'", bob))
	for name, v := range map[string]string{"empty": "", "malformed": "csp_nothex", "upper case": strings.ToUpper(valid),
		"unknown": other.Value, "expired": expiring, "revoked": revoked, "disabled user": bobToken, "oidc user without a grant": oidcToken} {
		if _, err := e.web.Authenticate(bearer(v)); !errors.Is(err, ErrInvalidCredentials) {
			t.Errorf("%s: %v, want ErrInvalidCredentials", name, err)
		}
	}
	for name, h := range map[string]string{"basic": "Basic dXNlcjpwYXNz", "no scheme": valid} {
		r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
		r.Header.Set("Authorization", h)
		if _, err := e.web.Authenticate(r); !errors.Is(err, ErrInvalidCredentials) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := e.web.Authenticate(httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("no credentials: %v", err)
	}
	// An OIDC user with a grant is accepted.
	e.sql(t, fmt.Sprintf("INSERT INTO oidc_grants (user_id, refresh, due_at) VALUES ('%s', '\\x00', now())", oidcUser))
	if _, err := e.web.Authenticate(bearer(oidcToken)); err != nil {
		t.Errorf("oidc user with a grant: %v", err)
	}

	// Revoking, or disabling the user, takes effect on the next request.
	if _, err := e.web.Authenticate(bearer(valid)); err != nil {
		t.Fatal(err)
	}
	e.sql(t, fmt.Sprintf("UPDATE api_tokens SET revoked_at = now() WHERE owner_id = '%s'", alice))
	if _, err := e.web.Authenticate(bearer(valid)); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("after revoking: %v", err)
	}
	// And a token past its expiry by the clock.
	fresh := e.personalToken(t, alice)
	must(t, func() error { _, err := e.web.Authenticate(bearer(fresh)); return err }())
	e.advance(2 * time.Hour)
	if _, err := e.web.Authenticate(bearer(fresh)); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("after expiry: %v", err)
	}
}

func TestAuthenticateSessions(t *testing.T) {
	e := newEnv(t)
	name := uniq("alice")
	admin := e.user(t, name, "is_admin = true, is_account_admin = true")

	s, err := e.web.SignInLocal(t.Context(), name, goodPassword, uniq("src"))
	if err != nil || s.MFAPending || s.PasswordChange || s.Cookie == "" || !s.ExpiresAt.Equal(e.now().Add(12*time.Hour)) {
		t.Fatalf("sign-in: %+v, %v", s, err)
	}
	p, err := e.web.Authenticate(cookie(s.Cookie))
	if err != nil || p.Kind != KindSession || p.UserID != admin || !p.IsAdmin || !p.IsAccountAdmin || p.MFAPending || p.PasswordChange {
		t.Errorf("web: %+v, %v", p, err)
	}
	// Ingress has no grant on the flags: they are false there, and the session is still good.
	p, err = e.ingress.Authenticate(cookie(s.Cookie))
	if err != nil || p.UserID != admin || p.IsAdmin || p.IsAccountAdmin {
		t.Errorf("ingress: %+v, %v", p, err)
	}
	// The cookie is stored only as its hash.
	if n := e.count(t, fmt.Sprintf("SELECT count(*) FROM sessions WHERE id_hash = '\\x%x'", hashOf([]byte(s.Cookie)))); n != 1 {
		t.Errorf("%d sessions under the hash of the cookie", n)
	}
	if _, err := e.web.Authenticate(cookie("not-a-session")); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("unknown cookie: %v", err)
	}

	// Idle: 1 h without a request. The clock moves in steps shorter than that, so the session stays alive.
	for range 4 {
		e.advance(50 * time.Minute)
		if _, err := e.web.Authenticate(cookie(s.Cookie)); err != nil {
			t.Fatalf("session in use: %v", err)
		}
	}
	// 200 minutes in: past the 12 h? no, still under it, but now idle for over an hour.
	e.advance(61 * time.Minute)
	if _, err := e.web.Authenticate(cookie(s.Cookie)); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("idle session: %v", err)
	}

	// Absolute lifetime.
	s2, _ := e.web.SignInLocal(t.Context(), name, goodPassword, uniq("src"))
	for range 14 {
		e.advance(55 * time.Minute)
		_, err = e.web.Authenticate(cookie(s2.Cookie))
	}
	if !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("session past its lifetime: %v", err)
	}

	// Revoked, signed out, and a disabled user.
	s3, _ := e.web.SignInLocal(t.Context(), name, goodPassword, uniq("src"))
	must(t, e.web.SignOut(t.Context(), s3.Cookie))
	must(t, e.web.SignOut(t.Context(), s3.Cookie))
	must(t, e.web.SignOut(t.Context(), "unknown"))
	if _, err := e.web.Authenticate(cookie(s3.Cookie)); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("signed out: %v", err)
	}
	s4, _ := e.web.SignInLocal(t.Context(), name, goodPassword, uniq("src"))
	e.sql(t, fmt.Sprintf("UPDATE users SET disabled_at = now() WHERE id = '%s'", admin))
	if _, err := e.web.Authenticate(cookie(s4.Cookie)); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("disabled user's session: %v", err)
	}

	// A session still waiting for its second factor, or a password change, is returned with the flags, not refused.
	other := e.user(t, uniq("carol"), "password_change_required = true")
	e.sql(t, fmt.Sprintf(`INSERT INTO sessions (id_hash, user_id, last_seen, expires_at, mfa_done) VALUES ('\x%x', '%s', '%s', '%s', false)`,
		hashOf([]byte("pending-cookie")), other, e.now().Format(time.RFC3339Nano), e.now().Add(time.Hour).Format(time.RFC3339Nano)))
	p, err = e.web.Authenticate(cookie("pending-cookie"))
	if err != nil || !p.MFAPending || !p.PasswordChange {
		t.Errorf("pending session: %+v, %v", p, err)
	}
}

func TestLastUsed(t *testing.T) {
	e := newEnv(t)
	alice := e.user(t, uniq("alice"))
	v := e.personalToken(t, alice)
	_, hash, _ := token.Parse(v)
	lastUsed := func() time.Time {
		var at *time.Time
		e.one(t, fmt.Sprintf(`SELECT last_used_at FROM api_tokens WHERE token_hash = '\x%x'`, hash), &at)
		if at == nil {
			return time.Time{}
		}
		return *at
	}
	if !lastUsed().IsZero() {
		t.Fatal("last_used_at set before use")
	}
	// As ingress, which may update the column and, by the migration, read it.
	_, err := e.ingress.Authenticate(bearer(v))
	must(t, err)
	first := lastUsed()
	if first.IsZero() {
		t.Fatal("last_used_at not written")
	}
	e.advance(30 * time.Second)
	_, err = e.ingress.Authenticate(bearer(v))
	must(t, err)
	if got := lastUsed(); !got.Equal(first) {
		t.Errorf("written again after 30 s: %v then %v", first, got)
	}
	e.advance(31 * time.Second)
	_, err = e.ingress.Authenticate(bearer(v))
	must(t, err)
	if got := lastUsed(); !got.After(first) {
		t.Errorf("not written after 61 s: %v", got)
	}

	// The same for a session's last_seen.
	name := uniq("dave")
	e.user(t, name)
	s, _ := e.web.SignInLocal(t.Context(), name, goodPassword, uniq("src"))
	seen := func() time.Time {
		var at time.Time
		e.one(t, fmt.Sprintf(`SELECT last_seen FROM sessions WHERE id_hash = '\x%x'`, hashOf([]byte(s.Cookie))), &at)
		return at
	}
	start := seen()
	e.advance(30 * time.Second)
	_, err = e.ingress.Authenticate(cookie(s.Cookie))
	must(t, err)
	if !seen().Equal(start) {
		t.Error("last_seen written within a minute")
	}
	e.advance(31 * time.Second)
	_, err = e.ingress.Authenticate(cookie(s.Cookie))
	must(t, err)
	if !seen().After(start) {
		t.Error("last_seen not written after a minute")
	}
}

func TestLevels(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	g, other := e.group(t, uniq("g")), e.group(t, uniq("h"))
	u := e.user(t, uniq("u"))
	e.member(t, u, g, "view")
	p := Principal{Kind: KindSession, UserID: u}
	scan := ScanRef{GroupID: g}
	rank := func(p Principal, group string) int {
		t.Helper()
		r, err := e.web.Level(ctx, p, group)
		must(t, err)
		return r
	}
	if rank(p, g) != 10 || rank(p, other) != 0 || rank(p, "") != 0 {
		t.Errorf("view member: %d, %d", rank(p, g), rank(p, other))
	}
	must(t, e.web.CanView(ctx, p, scan))
	if _, err := e.web.CanSubmit(ctx, p, mustName(t, e, g)); !errors.Is(err, ErrPermissionInsufficient) {
		t.Errorf("view member submitting: %v", err)
	}

	// A new level between the two is a new row; no code names it.
	e.sql(t, "INSERT INTO permission_levels VALUES ('review', 15)")
	e.member(t, u, g, "review")
	if rank(p, g) != 15 {
		t.Errorf("review rank %d", rank(p, g))
	}
	must(t, e.web.CanView(ctx, p, scan))
	if _, err := e.web.CanSubmit(ctx, p, mustName(t, e, g)); !errors.Is(err, ErrPermissionInsufficient) {
		t.Errorf("review member submitting: %v", err)
	}
	// One above the existing ones can do everything below it.
	e.sql(t, "INSERT INTO permission_levels VALUES ('manage', 30)")
	e.member(t, u, g, "manage")
	if rank(p, g) != 30 {
		t.Errorf("manage rank %d", rank(p, g))
	}
	must(t, e.web.CanView(ctx, p, scan))
	if o, err := e.web.CanSubmit(ctx, p, mustName(t, e, g)); err != nil || o.Group != g {
		t.Errorf("manage member submitting: %+v, %v", o, err)
	}

	// A group token has its own level in its own group and nothing elsewhere; the flags give no level in a group,
	// though an administrator's session sees its scans.
	gt := Principal{Kind: KindGroup, GroupID: g, TokenLevel: "review"}
	if rank(gt, g) != 15 || rank(gt, other) != 0 {
		t.Errorf("group token: %d, %d", rank(gt, g), rank(gt, other))
	}
	adminPrincipal := Principal{Kind: KindSession, UserID: e.user(t, uniq("root"), "is_admin = true, is_account_admin = true"),
		IsAdmin: true, IsAccountAdmin: true}
	if rank(adminPrincipal, g) != 0 {
		t.Error("an administrator has a permission in a group by being one")
	}
	must(t, e.web.CanView(ctx, adminPrincipal, scan))
	if _, err := e.web.CanSubmit(ctx, adminPrincipal, mustName(t, e, g)); !errors.Is(err, ErrGroupForbidden) {
		t.Errorf("administrator submitting to a group they are not in: %v", err)
	}
}

func mustName(t *testing.T, e *env, group string) string {
	t.Helper()
	var name string
	e.one(t, fmt.Sprintf("SELECT name FROM groups WHERE id = '%s'", group), &name)
	return name
}

func TestCanSubmit(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	pay, strict, old := uniq("payments"), uniq("strict"), uniq("old")
	payID := e.group(t, pay)
	strictID := e.group(t, strict, "members_must_assign = true")
	oldID := e.group(t, old, "deleted_at = now()")
	nobody, submitter, viewer, both, strictViewer := e.user(t, uniq("a")), e.user(t, uniq("b")), e.user(t, uniq("c")),
		e.user(t, uniq("d")), e.user(t, uniq("e"))
	e.member(t, submitter, payID, "submit")
	e.member(t, submitter, oldID, "submit")
	e.member(t, viewer, payID, "view")
	e.member(t, both, payID, "submit")
	e.member(t, both, strictID, "submit")
	e.member(t, strictViewer, strictID, "view")
	sess := func(id string) Principal { return Principal{Kind: KindSession, UserID: id} }

	for _, tc := range []struct {
		name  string
		p     Principal
		group string
		want  Owner
		err   error
	}{
		{"no group, no memberships", sess(nobody), "", Owner{ID: nobody}, nil},
		{"a group the user is not in", sess(nobody), pay, Owner{}, ErrGroupForbidden},
		{"a group that does not exist", sess(nobody), "no-such-group", Owner{}, ErrGroupForbidden},
		{"a submitter", sess(submitter), pay, Owner{ID: submitter, Group: payID}, nil},
		{"a submitter, no group", sess(submitter), "", Owner{ID: submitter}, nil},
		{"a viewer", sess(viewer), pay, Owner{}, ErrPermissionInsufficient},
		{"a retired group", sess(submitter), old, Owner{}, ErrGroupForbidden},
		{"in a group that makes members assign, none given", sess(both), "", Owner{}, ErrGroupRequired},
		{"in such a group, another given", sess(both), pay, Owner{}, ErrGroupForbidden},
		{"in such a group, that one given", sess(both), strict, Owner{ID: both, Group: strictID}, nil},
		{"a viewer of such a group, none given", sess(strictViewer), "", Owner{}, ErrGroupRequired},
		{"a viewer of such a group, it given", sess(strictViewer), strict, Owner{}, ErrPermissionInsufficient},
		{"a personal token behaves as the session", Principal{Kind: KindPersonal, UserID: both}, "", Owner{}, ErrGroupRequired},
		{"a group token, no group", Principal{Kind: KindGroup, GroupID: payID, TokenLevel: "submit"}, "", Owner{Group: payID}, nil},
		{"a group token, its group", Principal{Kind: KindGroup, GroupID: payID, TokenLevel: "submit"}, pay, Owner{Group: payID}, nil},
		{"a group token, another group", Principal{Kind: KindGroup, GroupID: payID, TokenLevel: "submit"}, strict, Owner{}, ErrGroupForbidden},
		{"a group token, unknown group", Principal{Kind: KindGroup, GroupID: payID, TokenLevel: "submit"}, "no-such-group", Owner{}, ErrGroupForbidden},
		{"a view-only group token", Principal{Kind: KindGroup, GroupID: payID, TokenLevel: "view"}, "", Owner{}, ErrPermissionInsufficient},
	} {
		got, err := e.web.CanSubmit(ctx, tc.p, tc.group)
		if !errors.Is(err, tc.err) || (tc.err == nil && err != nil) || got != tc.want {
			t.Errorf("%s: %+v, %v; want %+v, %v", tc.name, got, err, tc.want, tc.err)
		}
		if tc.err != nil && errors.Is(tc.err, ErrForbidden) && !errors.Is(err, ErrForbidden) {
			t.Errorf("%s: %v is not a kind of ErrForbidden", tc.name, err)
		}
	}
}

func TestCanView(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	g, h := e.group(t, uniq("g")), e.group(t, uniq("h"))
	member, viewer, outsider := e.user(t, uniq("m")), e.user(t, uniq("v")), e.user(t, uniq("o"))
	e.member(t, member, g, "submit")
	e.member(t, viewer, g, "view")
	sess := func(id string) Principal { return Principal{Kind: KindSession, UserID: id} }
	groupToken := Principal{Kind: KindGroup, GroupID: g, TokenLevel: "view"}
	for _, tc := range []struct {
		name string
		p    Principal
		ref  ScanRef
		ok   bool
	}{
		{"own scan, no group", sess(outsider), ScanRef{UserID: outsider}, true},
		{"own scan assigned to a group the user is not in", sess(outsider), ScanRef{UserID: outsider, GroupID: g}, true},
		{"another user's scan with no group", sess(member), ScanRef{UserID: outsider}, false},
		{"another user's scan in the user's group", sess(member), ScanRef{UserID: outsider, GroupID: g}, true},
		{"a view-only member", sess(viewer), ScanRef{UserID: outsider, GroupID: g}, true},
		{"a scan in a group the user is not in", sess(outsider), ScanRef{UserID: member, GroupID: g}, false},
		{"a scan with no user, in the group", sess(member), ScanRef{GroupID: g}, true},
		{"a scan with neither", sess(member), ScanRef{}, false},
		{"a personal token", Principal{Kind: KindPersonal, UserID: viewer}, ScanRef{GroupID: g}, true},
		{"a group token, a scan in its group", groupToken, ScanRef{UserID: outsider, GroupID: g}, true},
		{"a group token, another group", groupToken, ScanRef{GroupID: h}, false},
		{"a group token, a user's unassigned scan", groupToken, ScanRef{UserID: outsider}, false},
	} {
		err := e.web.CanView(ctx, tc.p, tc.ref)
		if (err == nil) != tc.ok || (err != nil && !errors.Is(err, ErrForbidden)) {
			t.Errorf("%s: %v, want ok=%v", tc.name, err, tc.ok)
		}
	}
}

func TestSignInLocal(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	name := uniq("alice")
	e.user(t, name)
	disabled := uniq("dis")
	e.user(t, disabled, "disabled_at = now()")
	noPassword := uniq("nopw")
	e.user(t, noPassword, "password_hash = NULL")
	oidc := uniq("oidc")
	e.user(t, oidc, "oidc_issuer = 'https://idp.test', oidc_subject = 'x'")

	s, err := e.web.SignInLocal(ctx, name, goodPassword, uniq("src"))
	if err != nil || s.Cookie == "" || s.MFAPending || s.Enrol || s.PasswordChange {
		t.Fatalf("right password: %+v, %v", s, err)
	}
	// Every refusal is one value, and each costs one hash, a wrong password and an unknown name alike.
	for name, tc := range map[string]struct{ user, pw string }{
		"wrong password": {name, "not the password"}, "unknown name": {uniq("nobody"), goodPassword},
		"disabled, right password": {disabled, goodPassword}, "no password set": {noPassword, goodPassword},
		"an OIDC user": {oidc, goodPassword}, "empty": {"", ""},
	} {
		before := hashed.Load()
		if _, err := e.web.SignInLocal(ctx, tc.user, tc.pw, uniq("src")); !errors.Is(err, ErrInvalidCredentials) {
			t.Errorf("%s: %v", name, err)
		}
		if n := hashed.Load() - before; n != 1 {
			t.Errorf("%s: %d hashes, want 1", name, n)
		}
	}

	// Timing: an unknown name takes about as long as a wrong password (generous: a factor of three either way).
	timeIt := func(user string) time.Duration {
		var ds []time.Duration
		for range 5 {
			start := time.Now()
			_, _ = e.web.SignInLocal(ctx, user, "wrong password here", uniq("src"))
			ds = append(ds, time.Since(start))
		}
		sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
		return ds[2]
	}
	known, unknown := timeIt(name), timeIt(uniq("ghost"))
	if unknown*3 < known || known*3 < unknown {
		t.Errorf("a wrong password takes %v, an unknown name %v", known, unknown)
	}

	// Local accounts off: only the default administrator may sign in, and with require_mfa off it needs no second factor.
	root := e.user(t, "admin")
	e.snap.Settings.AuthLocalAccounts = false
	if _, err := e.web.SignInLocal(ctx, name, goodPassword, uniq("src")); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("local accounts off, ordinary user: %v", err)
	}
	if s, err := e.web.SignInLocal(ctx, "admin", goodPassword, uniq("src")); err != nil || s.MFAPending || s.Enrol {
		t.Errorf("local accounts off, default administrator: %+v, %v", s, err)
	}
	e.snap.Settings.AuthLocalAccounts = true
	// A user called admin that belongs to an OIDC issuer is not the default administrator.
	e.sql(t, fmt.Sprintf("UPDATE users SET oidc_issuer = 'https://idp.test', oidc_subject = 'a' WHERE id = '%s'", root))
	e.snap.Settings.AuthLocalAccounts = false
	if _, err := e.web.SignInLocal(ctx, "admin", goodPassword, uniq("src")); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("an OIDC user named admin: %v", err)
	}
	e.snap.Settings.AuthLocalAccounts = true

	// require_mfa makes a user without a second factor enrol.
	e.snap.Settings.AuthRequireMFA = true
	if s, err := e.web.SignInLocal(ctx, name, goodPassword, uniq("src")); err != nil || !s.MFAPending || !s.Enrol {
		t.Errorf("require_mfa: %+v, %v", s, err)
	}
}

func TestThrottling(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	name := uniq("alice")
	e.user(t, name)

	// Five failures from a source, then the sixth attempt is refused, even with the right password.
	src := uniq("src")
	for i := range 5 {
		if _, err := e.web.SignInLocal(ctx, uniq("who"), "wrong password", src); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("failure %d: %v", i+1, err)
		}
	}
	before := hashed.Load()
	if _, err := e.web.SignInLocal(ctx, name, goodPassword, src); !errors.Is(err, ErrThrottled) {
		t.Errorf("sixth attempt: %v", err)
	}
	if hashed.Load() != before {
		t.Error("a throttled attempt was checked")
	}
	// Nobody is locked out: the right password from elsewhere works, however many failures the name has had.
	if _, err := e.web.SignInLocal(ctx, name, goodPassword, uniq("src")); err != nil {
		t.Errorf("another source: %v", err)
	}

	// The delay for a name doubles from 1 s to 30 s, from whichever sources the failures come; a name that does not
	// exist is delayed in just the same way.
	for _, user := range []string{name, uniq("ghost")} {
		e.slept()
		for range 8 {
			if _, err := e.web.SignInLocal(ctx, user, "wrong password", uniq("src")); !errors.Is(err, ErrInvalidCredentials) {
				t.Fatal(err)
			}
		}
		got := e.slept()
		want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 30 * time.Second, 30 * time.Second}
		if !slices.Equal(got, want) {
			t.Errorf("%s: delays %v, want %v", user, got, want)
		}
	}
	// Even at 30 s, the right password is accepted, after the delay.
	e.slept()
	if _, err := e.web.SignInLocal(ctx, name, goodPassword, uniq("src")); err != nil {
		t.Errorf("right password after many failures: %v", err)
	}
	if got := e.slept(); !slices.Equal(got, []time.Duration{30 * time.Second}) {
		t.Errorf("delay of the right password: %v", got)
	}
	// The counts are of the name as typed in any case.
	e.slept()
	_, _ = e.web.SignInLocal(ctx, strings.ToUpper(name), goodPassword, uniq("src"))
	if got := e.slept(); len(got) != 1 {
		t.Errorf("upper-case name: delays %v", got)
	}

	// Valkey unreachable: the password is not checked at all, and the answer is not a credential failure.
	dead := New(Deps{Pool: e.web.pool, Valkey: redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", DialTimeout: time.Second}),
		Crypt: e.crypt, Role: config.RoleWeb, Config: func() *config.Snapshot { return e.snap }})
	before = hashed.Load()
	_, err := dead.SignInLocal(ctx, name, goodPassword, uniq("src"))
	if !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("Valkey down: %v", err)
	}
	if hashed.Load() != before {
		t.Error("a password was checked with Valkey down")
	}
	// Tokens and sessions do not use Valkey.
	if _, err := dead.Authenticate(bearer(e.personalToken(t, e.user(t, uniq("tok"))))); err != nil {
		t.Errorf("token with Valkey down: %v", err)
	}
}

// Requests that arrive together cannot all pass the check: a source still gets only its five.
func TestThrottlingConcurrent(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	name := uniq("alice")
	e.user(t, name)

	together := func(n int, f func() error) []error {
		t.Helper()
		start := make(chan struct{})
		errs := make([]error, n)
		var wg sync.WaitGroup
		for i := range n {
			wg.Go(func() {
				<-start
				errs[i] = f()
			})
		}
		close(start)
		wg.Wait()
		return errs
	}
	count := func(errs []error, want error) (n int) {
		for _, err := range errs {
			if errors.Is(err, want) {
				n++
			}
		}
		return n
	}
	stored := func(key string) string {
		t.Helper()
		v, err := e.vk.Get(ctx, key).Result()
		if errors.Is(err, redis.Nil) {
			return ""
		}
		must(t, err)
		return v
	}

	src := uniq("src")
	before := hashed.Load()
	errs := together(40, func() error {
		_, err := e.web.SignInLocal(ctx, uniq("who"), "wrong password", src)
		return err
	})
	if got, refused := count(errs, ErrInvalidCredentials), count(errs, ErrThrottled); got != sourceLimit || refused != 35 {
		t.Errorf("%d attempts evaluated and %d refused, want %d and 35: %v", got, refused, sourceLimit, errs)
	}
	if n := hashed.Load() - before; n != sourceLimit {
		t.Errorf("%d passwords hashed", n)
	}
	// What was refused is not counted.
	if got := stored(srcKey(src)); got != "5" {
		t.Errorf("source count %q", got)
	}

	// Attempts on one name each see those before them, so each is delayed longer.
	e.slept()
	ghost := uniq("ghost")
	together(8, func() error {
		_, err := e.web.SignInLocal(ctx, ghost, "wrong password", uniq("src"))
		return err
	})
	got := e.slept()
	slices.Sort(got)
	want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second,
		30 * time.Second, 30 * time.Second}
	if !slices.Equal(got, want) {
		t.Errorf("delays %v, want %v", got, want)
	}

	// An attempt that does not fail is taken back, so a source may sign in as often as it likes.
	src = uniq("src")
	for range 2 * sourceLimit {
		if _, err := e.web.SignInLocal(ctx, name, goodPassword, src); err != nil {
			t.Fatal(err)
		}
	}
	if s, u := stored(srcKey(src)), stored(userKey(name)); s != "0" || u != "0" {
		t.Errorf("counts after good sign-ins: source %q, user %q", s, u)
	}
	if ttl := e.vk.TTL(ctx, srcKey(src)).Val(); ttl <= 0 || ttl > window {
		t.Errorf("source count expires in %v", ttl)
	}
	// A count that has expired meanwhile is not made anew.
	gone := srcKey(uniq("src"))
	must(t, takeBack.Run(ctx, e.vk, []string{gone}).Err())
	if n := e.vk.Exists(ctx, gone).Val(); n != 0 {
		t.Error("taking back made a count")
	}

	// One that could not be judged is taken back too.
	pool, err := pgxpool.New(ctx, "postgres://chitond_web:x@127.0.0.1:1/none?sslmode=disable&connect_timeout=2")
	must(t, err)
	defer pool.Close()
	down := New(Deps{Pool: pool, Valkey: e.vk, Crypt: e.crypt, Role: config.RoleWeb,
		Config: func() *config.Snapshot { return e.snap }})
	src = uniq("src")
	if _, err := down.SignInLocal(ctx, name, goodPassword, src); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	if got := stored(srcKey(src)); got != "0" {
		t.Errorf("source count with the database down %q", got)
	}

	// Codes are limited in the same way, for a user with a second factor.
	secret, err := e.crypt.Encrypt(make([]byte, 20))
	must(t, err)
	e.sql(t, fmt.Sprintf("UPDATE users SET totp_secret = '\\x%x' WHERE username = '%s'", secret, name))
	s, err := e.web.SignInLocal(ctx, name, goodPassword, uniq("src"))
	must(t, err)
	src = uniq("src")
	errs = together(40, func() error { return e.web.VerifyMFA(ctx, s.Cookie, "not a code", src) })
	if got, refused := count(errs, ErrInvalidCredentials), count(errs, ErrThrottled); got != sourceLimit || refused != 35 {
		t.Errorf("codes: %d evaluated and %d refused: %v", got, refused, errs)
	}
}

// Guessing the old password with a held session is limited as signing in is.
func TestThrottlingSetPassword(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	name := uniq("alice")
	id := e.user(t, name)
	const next = "a brand new password"

	src := uniq("src")
	before := hashed.Load()
	errs := make([]error, 40)
	var wg sync.WaitGroup
	for i := range errs {
		wg.Go(func() { errs[i] = e.web.SetPassword(ctx, id, "wrong old password", next, src) })
	}
	wg.Wait()
	evaluated := 0
	for _, err := range errs {
		switch {
		case errors.Is(err, ErrInvalidCredentials):
			evaluated++
		case !errors.Is(err, ErrThrottled):
			t.Fatal(err)
		}
	}
	if n := hashed.Load() - before; evaluated != sourceLimit || n != sourceLimit {
		t.Errorf("%d attempts evaluated and %d passwords hashed, want %d", evaluated, n, sourceLimit)
	}
	// Each was delayed by those before it.
	got := e.slept()
	slices.Sort(got)
	want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second}
	if !slices.Equal(got, want) {
		t.Errorf("delays %v, want %v", got, want)
	}
	// The source is refused even with the right password; elsewhere it works, after the delay, and is not counted.
	if err := e.web.SetPassword(ctx, id, goodPassword, next, src); !errors.Is(err, ErrThrottled) {
		t.Errorf("after five wrong: %v", err)
	}
	elsewhere := uniq("src")
	must(t, e.web.SetPassword(ctx, id, goodPassword, next, elsewhere))
	if got := e.slept(); !slices.Equal(got, []time.Duration{16 * time.Second}) {
		t.Errorf("delay of the right password: %v", got)
	}
	for key, n := range map[string]string{srcKey(elsewhere): "0", userKey(name): "5"} {
		if v := e.vk.Get(ctx, key).Val(); v != n {
			t.Errorf("%s holds %q, want %s", key, v, n)
		}
	}
}

// A source's count lasts from its first failure, and a username's from its last.
func TestThrottlingExpiry(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	name := uniq("alice")
	e.user(t, name)
	src := uniq("src")
	soon := func() {
		t.Helper()
		must(t, e.vk.Expire(ctx, srcKey(src), time.Minute).Err())
		must(t, e.vk.Expire(ctx, userKey(name), time.Minute).Err())
	}
	wrong := func() {
		t.Helper()
		if _, err := e.web.SignInLocal(ctx, name, "wrong password", src); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatal(err)
		}
	}
	ttl := func(key string) time.Duration { return e.vk.TTL(ctx, key).Val() }

	wrong()
	soon()
	// A sign-in that does not fail extends neither.
	if _, err := e.web.SignInLocal(ctx, name, goodPassword, src); err != nil {
		t.Fatal(err)
	}
	if s, u := ttl(srcKey(src)), ttl(userKey(name)); s > time.Minute || u > time.Minute {
		t.Errorf("after a good sign-in: source %v, user %v", s, u)
	}
	wrong()
	if s, u := ttl(srcKey(src)), ttl(userKey(name)); s > time.Minute || u <= window-time.Minute {
		t.Errorf("after another failure: source %v, user %v", s, u)
	}
	// Where a code is confirmed nothing is checked first, and its failure extends the count too.
	soon()
	must(t, e.web.failed(ctx, name))
	if u := ttl(userKey(name)); u <= window-time.Minute {
		t.Errorf("after a failure counted alone: %v", u)
	}
	// A count that expired while the attempt was judged still records the failure.
	gone := uniq("gone")
	must(t, e.web.lastFailure(ctx, gone))
	if v, u := e.vk.Get(ctx, userKey(gone)).Val(), ttl(userKey(gone)); v != "1" || u <= window-time.Minute {
		t.Errorf("made anew as %q expiring in %v", v, u)
	}
}

// code is the TOTP code of a Base32 seed at a time.
func code(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	seed, err := b32.DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	return hotp(seed, totpStep(at.Unix()), totpDigits)
}

func TestDefaultAdministratorAndSecondFactor(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	pwFile := filepath.Join(t.TempDir(), "initial")
	must(t, os.WriteFile(pwFile, []byte("initial-admin-password\n"), 0o600))
	must(t, e.web.Bootstrap(ctx, pwFile))

	s, err := e.web.SignInLocal(ctx, "admin", "initial-admin-password", uniq("src"))
	if err != nil || s.MFAPending || s.Enrol || !s.PasswordChange {
		t.Fatalf("first sign-in: %+v, %v", s, err)
	}
	p, err := e.web.Authenticate(cookie(s.Cookie))
	if err != nil || !p.IsAdmin || !p.IsAccountAdmin || p.MFAPending || !p.PasswordChange {
		t.Fatalf("first session: %+v, %v", p, err)
	}

	// The password first.
	if err := e.web.SetPassword(ctx, p.UserID, "wrong old password", "a brand new password", uniq("src")); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("wrong old password: %v", err)
	}
	if err := e.web.SetPassword(ctx, p.UserID, "initial-admin-password", "short", uniq("src")); !errors.Is(err, ErrPasswordTooShort) {
		t.Errorf("short new password: %v", err)
	}
	must(t, e.web.SetPassword(ctx, p.UserID, "initial-admin-password", "a brand new password", uniq("src")))
	if p, _ = e.web.Authenticate(cookie(s.Cookie)); p.PasswordChange {
		t.Error("password_change_required not cleared")
	}
	if _, err := e.web.SignInLocal(ctx, "admin", "initial-admin-password", uniq("src")); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("the old password after the change: %v", err)
	}

	// Then, as the administrator's own choice, a second factor. The seed waits in Valkey; PostgreSQL has none until a right code is shown.
	secret, uri, err := e.web.EnrolTOTP(ctx, p.UserID)
	if err != nil || !strings.HasPrefix(uri, "otpauth://totp/ChitonScan:admin?") || !strings.Contains(uri, "secret="+secret) {
		t.Fatalf("enrol: %q %q %v", secret, uri, err)
	}
	if ttl := e.vk.TTL(ctx, enrolKey(p.UserID)).Val(); ttl <= 9*time.Minute || ttl > 10*time.Minute {
		t.Errorf("pending seed expires in %v", ttl)
	}
	if n := e.count(t, fmt.Sprintf("SELECT count(*) FROM users WHERE id = '%s' AND totp_secret IS NOT NULL", p.UserID)); n != 0 {
		t.Error("the seed was stored before it was confirmed")
	}
	if _, err := e.web.ConfirmTOTP(ctx, p.UserID, s.Cookie, "000000"); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("wrong code: %v", err)
	}
	if n := e.count(t, fmt.Sprintf("SELECT count(*) FROM users WHERE id = '%s' AND totp_secret IS NOT NULL", p.UserID)); n != 0 {
		t.Error("the seed was stored after a wrong code")
	}
	codes, err := e.web.ConfirmTOTP(ctx, p.UserID, s.Cookie, code(t, secret, e.now()))
	if err != nil || len(codes) != 10 {
		t.Fatalf("confirm: %v, %v", codes, err)
	}
	for _, c := range codes {
		if len(c) != 11 || c[5] != '-' {
			t.Errorf("recovery code %q", c)
		}
	}
	var stored []byte
	e.one(t, fmt.Sprintf("SELECT totp_secret FROM users WHERE id = '%s'", p.UserID), &stored)
	if plain, err := e.crypt.Decrypt(stored); err != nil || b32.EncodeToString(plain) != secret {
		t.Errorf("stored seed: %v", err)
	}
	if p, _ = e.web.Authenticate(cookie(s.Cookie)); p.MFAPending {
		t.Error("the session is still waiting for its second factor")
	}
	if e.vk.Exists(ctx, enrolKey(p.UserID)).Val() != 0 {
		t.Error("the pending seed was kept")
	}
	if _, _, err := e.web.EnrolTOTP(ctx, p.UserID); !errors.Is(err, ErrAlreadyEnrolled) {
		t.Errorf("enrolling twice: %v", err)
	}
	// Only the hashes of the codes are stored.
	if n := e.count(t, fmt.Sprintf("SELECT count(*) FROM recovery_codes WHERE user_id = '%s' AND used_at IS NULL", p.UserID)); n != 10 {
		t.Errorf("%d recovery codes stored", n)
	}

	// Signing in again: the code is checked, and a code is used once.
	s2, err := e.web.SignInLocal(ctx, "admin", "a brand new password", uniq("src"))
	if err != nil || !s2.MFAPending || s2.Enrol || s2.PasswordChange {
		t.Fatalf("second sign-in: %+v, %v", s2, err)
	}
	if err := e.web.VerifyMFA(ctx, s2.Cookie, code(t, secret, e.now()), uniq("src")); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("the code used to confirm, again: %v", err)
	}
	if err := e.web.VerifyMFA(ctx, s2.Cookie, "abc", uniq("src")); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("a malformed code: %v", err)
	}
	// One step either side is accepted: the next step's code works, once.
	next := code(t, secret, e.now().Add(30*time.Second))
	must(t, e.web.VerifyMFA(ctx, s2.Cookie, next, uniq("src")))
	if p, _ = e.web.Authenticate(cookie(s2.Cookie)); p.MFAPending {
		t.Error("still pending after a right code")
	}
	s3, _ := e.web.SignInLocal(ctx, "admin", "a brand new password", uniq("src"))
	if err := e.web.VerifyMFA(ctx, s3.Cookie, next, uniq("src")); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("a code used twice: %v", err)
	}
	// Two steps away is refused.
	if err := e.web.VerifyMFA(ctx, s3.Cookie, code(t, secret, e.now().Add(-90*time.Second)), uniq("src")); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("a code from three steps ago: %v", err)
	}

	// Recovery codes work once each, with or without the hyphen.
	must(t, e.web.VerifyMFA(ctx, s3.Cookie, codes[0], uniq("src")))
	s4, _ := e.web.SignInLocal(ctx, "admin", "a brand new password", uniq("src"))
	if err := e.web.VerifyMFA(ctx, s4.Cookie, codes[0], uniq("src")); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("a recovery code used twice: %v", err)
	}
	must(t, e.web.VerifyMFA(ctx, s4.Cookie, strings.ReplaceAll(codes[1], "-", ""), uniq("src")))
	if n := e.count(t, fmt.Sprintf("SELECT count(*) FROM recovery_codes WHERE user_id = '%s' AND used_at IS NOT NULL", p.UserID)); n != 2 {
		t.Errorf("%d recovery codes marked used", n)
	}

	// A wrong code counts against the source like a wrong password.
	s5, _ := e.web.SignInLocal(ctx, "admin", "a brand new password", uniq("src"))
	src := uniq("src")
	for range 5 {
		if err := e.web.VerifyMFA(ctx, s5.Cookie, "123456", src); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatal(err)
		}
	}
	if err := e.web.VerifyMFA(ctx, s5.Cookie, code(t, secret, e.now()), src); !errors.Is(err, ErrThrottled) {
		t.Errorf("after five wrong codes: %v", err)
	}
	e.slept()
	if err := e.web.VerifyMFA(ctx, s5.Cookie, code(t, secret, e.now().Add(-30*time.Second)), uniq("src")); err != nil {
		t.Errorf("another source after those failures: %v", err)
	}
	if got := e.slept(); len(got) == 0 {
		t.Error("failed codes added no delay for the username")
	}

	// An enrolment that is not confirmed leaves nothing, and ends.
	u := e.user(t, uniq("erin"))
	if _, _, err := e.web.EnrolTOTP(ctx, u); err != nil {
		t.Fatal(err)
	}
	e.vk.Del(ctx, enrolKey(u))
	if _, err := e.web.ConfirmTOTP(ctx, u, "x", "123456"); !errors.Is(err, ErrNoEnrolment) {
		t.Errorf("confirming an expired enrolment: %v", err)
	}
	if n := e.count(t, fmt.Sprintf("SELECT count(*) FROM users WHERE id = '%s' AND totp_secret IS NOT NULL", u)); n != 0 {
		t.Error("an unconfirmed enrolment left a seed")
	}
	// A right code with another user's session is refused, and stores nothing.
	secret, _, _ = e.web.EnrolTOTP(ctx, u)
	if _, err := e.web.ConfirmTOTP(ctx, u, s.Cookie, code(t, secret, e.now().Add(-time.Hour))); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("a code from an hour ago: %v", err)
	}
}

func TestCreatePersonalToken(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	name := uniq("alice")
	alice := e.user(t, name)
	expires := e.now().Add(48 * time.Hour)

	value, whsec, err := e.web.CreatePersonalToken(ctx, alice, "  ci runner ", expires)
	if err != nil {
		t.Fatal(err)
	}
	kind, hash, ok := token.Parse(value)
	if !ok || kind != token.Personal || !strings.HasPrefix(whsec, "whsec_") {
		t.Fatalf("token %q, secret %q", value, whsec)
	}
	var stored, secret []byte
	var label, ident, owner, createdBy string
	e.one(t, fmt.Sprintf(`SELECT token_hash, callback_secret, label, ident, owner_id, created_by FROM api_tokens WHERE token_hash = '\x%x'`, hash),
		&stored, &secret, &label, &ident, &owner, &createdBy)
	if plain, err := e.crypt.Decrypt(secret); err != nil || string(plain) != whsec {
		t.Errorf("stored callback secret: %v", err)
	}
	if label != "ci runner" || ident != value[4:12] || owner != alice || createdBy != alice || strings.Contains(string(secret), "whsec_") {
		t.Errorf("row: label %q, ident %q, owner %s, created_by %s", label, ident, owner, createdBy)
	}
	// The audit row is there, by the user, with no token value in it.
	var action, target, actorName, detail string
	e.one(t, `SELECT action, target, actor_name, detail::text FROM audit_log WHERE action = 'token.create'`, &action, &target, &actorName, &detail)
	if target != "token:"+ident || actorName != name || strings.Contains(detail, value) || strings.Contains(detail, whsec) {
		t.Errorf("audit: %s %s %s %s", action, target, actorName, detail)
	}
	// It authenticates, on ingress.
	p, err := e.ingress.Authenticate(bearer(value))
	if err != nil || p.UserID != alice || p.Kind != KindPersonal {
		t.Errorf("new token: %+v, %v", p, err)
	}

	for name, tc := range map[string]struct {
		user, label string
		expires     time.Time
		want        error
	}{
		"past":              {alice, "x", e.now().Add(-time.Hour), ErrBadExpiry},
		"now":               {alice, "x", e.now(), ErrBadExpiry},
		"beyond the max":    {alice, "x", e.now().Add(8760*time.Hour + time.Hour), ErrBadExpiry},
		"exactly the max":   {alice, "x", e.now().Add(8760 * time.Hour), nil},
		"no label":          {alice, "  ", expires, ErrBadLabel},
		"a very long label": {alice, strings.Repeat("x", 201), expires, ErrBadLabel},
		"unknown user":      {"00000000-0000-4000-8000-000000000000", "x", expires, ErrInvalidCredentials},
	} {
		if _, _, err := e.web.CreatePersonalToken(ctx, tc.user, tc.label, tc.expires); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
	// A refused request leaves no row and no audit entry.
	if n := e.count(t, "SELECT count(*) FROM api_tokens"); n != 2 {
		t.Errorf("%d tokens", n)
	}
	if n := e.count(t, "SELECT count(*) FROM audit_log WHERE action = 'token.create'"); n != 2 {
		t.Errorf("%d audit rows", n)
	}
	// Ingress may not create tokens.
	if _, _, err := e.ingress.CreatePersonalToken(ctx, alice, "x", expires); err == nil {
		t.Error("ingress created a token")
	}
}

func TestBootstrap(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	dir := t.TempDir()
	weak := filepath.Join(dir, "weak")
	must(t, os.WriteFile(weak, []byte("short"), 0o600))
	good := filepath.Join(dir, "good")
	must(t, os.WriteFile(good, []byte("initial-admin-password\r\n"), 0o600))

	// A password that breaks the rules, and a file that is not there, create nothing.
	if err := e.web.Bootstrap(ctx, weak); !errors.Is(err, ErrPasswordTooShort) {
		t.Errorf("weak password: %v", err)
	}
	if err := e.web.Bootstrap(ctx, filepath.Join(dir, "absent")); err == nil {
		t.Error("a missing file was not an error")
	}
	if n := e.count(t, "SELECT count(*) FROM users"); n != 0 {
		t.Fatalf("%d users after refusals", n)
	}

	// Several pods starting together make one administrator.
	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := range errs {
		wg.Go(func() { errs[i] = e.web.Bootstrap(ctx, good) })
	}
	wg.Wait()
	for _, err := range errs {
		must(t, err)
	}
	if n := e.count(t, "SELECT count(*) FROM users WHERE username = 'admin' AND is_admin AND is_account_admin AND password_change_required"); n != 1 {
		t.Fatalf("%d administrators", n)
	}
	if n := e.count(t, "SELECT count(*) FROM users"); n != 1 {
		t.Errorf("%d users", n)
	}
	var actorID *string
	var actorName, target string
	e.one(t, "SELECT actor_id::text, actor_name, target FROM audit_log WHERE action = 'user.bootstrap'", &actorID, &actorName, &target)
	if actorID != nil || actorName != "system" || !strings.HasPrefix(target, "user:") {
		t.Errorf("audit: %v %s %s", actorID, actorName, target)
	}
	if _, err := e.web.SignInLocal(ctx, "admin", "initial-admin-password", uniq("src")); err != nil {
		t.Errorf("the trailing line end was kept in the password: %v", err)
	}

	// Never again: not when the password file changes, and not when the administrator has been deleted but others exist.
	must(t, os.WriteFile(good, []byte("a different password"), 0o600))
	must(t, e.web.Bootstrap(ctx, good))
	if _, err := e.web.SignInLocal(ctx, "admin", "initial-admin-password", uniq("src")); err != nil {
		t.Errorf("sign-in after a second Bootstrap: %v", err)
	}
	e.user(t, uniq("someone"))
	e.sql(t, "DELETE FROM users WHERE username = 'admin'")
	must(t, e.web.Bootstrap(ctx, filepath.Join(dir, "absent"))) // not even read
	if n := e.count(t, "SELECT count(*) FROM users WHERE username = 'admin'"); n != 0 {
		t.Error("Bootstrap made an administrator when users existed")
	}
	if n := e.count(t, "SELECT count(*) FROM audit_log WHERE action = 'user.bootstrap'"); n != 1 {
		t.Errorf("%d bootstrap audit rows", n)
	}
}

func TestAdminReset(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	root := e.user(t, "admin")
	personal := e.personalToken(t, root)
	e.sql(t, fmt.Sprintf("UPDATE users SET is_admin = false, is_account_admin = false, disabled_at = now(), totp_secret = '\\x00' WHERE id = '%s'", root),
		fmt.Sprintf("INSERT INTO recovery_codes (user_id, code_hash) VALUES ('%s', '\\x01')", root),
		fmt.Sprintf(`INSERT INTO sessions (id_hash, user_id, expires_at) VALUES ('\x02', '%s', now() + interval '1 hour')`, root))
	// Another user's sessions and tokens are left alone.
	bystander := e.user(t, uniq("bystander"))
	bystanderToken := e.personalToken(t, bystander)
	bystanderSession, _ := e.web.SignInLocal(ctx, mustUser(t, e, bystander), goodPassword, uniq("src"))

	password, err := e.web.AdminReset(ctx)
	if err != nil || len(password) != 20 || checkPassword(password) != nil {
		t.Fatalf("reset: %q, %v", password, err)
	}
	var hasTOTP, admin, accountAdmin, disabled, change bool
	e.one(t, fmt.Sprintf(`SELECT totp_secret IS NOT NULL, is_admin, is_account_admin, disabled_at IS NOT NULL, password_change_required
		FROM users WHERE id = '%s'`, root), &hasTOTP, &admin, &accountAdmin, &disabled, &change)
	if hasTOTP || !admin || !accountAdmin || disabled || !change {
		t.Errorf("totp %v, admin %v, account admin %v, disabled %v, change required %v", hasTOTP, admin, accountAdmin, disabled, change)
	}
	if n := e.count(t, fmt.Sprintf("SELECT count(*) FROM recovery_codes WHERE user_id = '%s'", root)); n != 0 {
		t.Errorf("%d recovery codes left", n)
	}
	if n := e.count(t, fmt.Sprintf("SELECT count(*) FROM sessions WHERE user_id = '%s' AND revoked_at IS NULL", root)); n != 0 {
		t.Errorf("%d live sessions left", n)
	}
	if _, err := e.web.Authenticate(bearer(personal)); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("personal token after the reset: %v", err)
	}
	if _, err := e.web.Authenticate(bearer(bystanderToken)); err != nil {
		t.Errorf("another user's token: %v", err)
	}
	if _, err := e.web.Authenticate(cookie(bystanderSession.Cookie)); err != nil {
		t.Errorf("another user's session: %v", err)
	}
	// The printed password works, and the account must change it; a second factor is not required.
	s, err := e.web.SignInLocal(ctx, "admin", password, uniq("src"))
	if err != nil || !s.PasswordChange || s.Enrol {
		t.Errorf("sign-in with the new password: %+v, %v", s, err)
	}
	if _, err := e.web.SignInLocal(ctx, "admin", goodPassword, uniq("src")); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("the old password: %v", err)
	}
	var actor *string
	var name, detail string
	e.one(t, "SELECT actor_id::text, actor_name, detail::text FROM audit_log WHERE action = 'user.bootstrap'", &actor, &name, &detail)
	if actor != nil || name != "system" || !strings.Contains(detail, "reset") || strings.Contains(detail, password) {
		t.Errorf("audit: %v %s %s", actor, name, detail)
	}

	// Two resets differ, and with no administrator at all, one is made.
	again, _ := e.web.AdminReset(ctx)
	if again == password {
		t.Error("two resets gave one password")
	}
	e.sql(t, "DELETE FROM users WHERE username = 'admin'")
	password, err = e.web.AdminReset(ctx)
	must(t, err)
	if s, err := e.web.SignInLocal(ctx, "admin", password, uniq("src")); err != nil || !s.PasswordChange {
		t.Errorf("a reset with no administrator: %+v, %v", s, err)
	}
	// With local accounts off the default administrator still signs in.
	e.snap.Settings.AuthLocalAccounts = false
	if _, err := e.web.SignInLocal(ctx, "admin", password, uniq("src")); err != nil {
		t.Errorf("local accounts off: %v", err)
	}
}

func mustUser(t *testing.T, e *env, id string) string {
	t.Helper()
	var name string
	e.one(t, fmt.Sprintf("SELECT username FROM users WHERE id = '%s'", id), &name)
	return name
}

// TestUnavailable: a database that is down is ErrUnavailable, which the caller answers as a 503, not a credential failure.
func TestUnavailable(t *testing.T) {
	e := newEnv(t)
	pool, err := pgxpool.New(t.Context(), "postgres://chitond_web:x@127.0.0.1:1/none?sslmode=disable&connect_timeout=2")
	must(t, err)
	defer pool.Close()
	s := New(Deps{Pool: pool, Valkey: e.vk, Crypt: e.crypt, Role: config.RoleWeb, Config: func() *config.Snapshot { return e.snap }})
	tok, _ := token.New(token.Personal)
	if _, err := s.Authenticate(bearer(tok.Value)); !errors.Is(err, ErrUnavailable) {
		t.Errorf("Authenticate token: %v", err)
	}
	if _, err := s.Authenticate(cookie("x")); !errors.Is(err, ErrUnavailable) {
		t.Errorf("Authenticate session: %v", err)
	}
	if _, err := s.SignInLocal(t.Context(), "x", "y", uniq("src")); !errors.Is(err, ErrUnavailable) {
		t.Errorf("SignInLocal: %v", err)
	}
	if _, err := s.CanSubmit(t.Context(), Principal{Kind: KindSession, UserID: "u"}, ""); !errors.Is(err, ErrUnavailable) {
		t.Errorf("CanSubmit: %v", err)
	}
}

// The worker reads the secret a token's callbacks are signed with: an expired token's still signs, a revoked or
// deleted one's does not.
func TestCallbackSecret(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	alice := e.user(t, uniq("alice"))
	_, whsec, err := e.web.CreatePersonalToken(ctx, alice, "test", e.now().Add(time.Hour))
	must(t, err)
	var id string
	e.one(t, "SELECT id FROM api_tokens", &id)
	worker := New(Deps{Pool: dbtest.Open(t, "chitond_worker", e.name), Valkey: e.vk, Crypt: e.crypt,
		Role: config.RoleWorker, Config: func() *config.Snapshot { return e.snap }, Now: e.now})

	check := func(what, wantSecret string, wantRevoked bool) {
		t.Helper()
		secret, revoked, err := worker.CallbackSecret(ctx, id)
		if secret != wantSecret || revoked != wantRevoked || err != nil {
			t.Errorf("%s: a secret of %d bytes, revoked %v, %v", what, len(secret), revoked, err)
		}
	}
	check("a live token", whsec, false)
	e.sql(t, "UPDATE api_tokens SET expires_at = now() - interval '1 day'")
	check("an expired token", whsec, false)
	e.sql(t, "UPDATE api_tokens SET revoked_at = now()")
	check("a revoked token", "", true)
	e.sql(t, "DELETE FROM api_tokens")
	check("a deleted token", "", true)

	// PostgreSQL out of reach is an error, never an answer about the token.
	worker.pool.Close()
	if _, revoked, err := worker.CallbackSecret(ctx, id); !errors.Is(err, ErrUnavailable) || revoked {
		t.Errorf("no database: revoked %v, %v", revoked, err)
	}
}

func TestSignInOptions(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	options := func() (oidc, local bool) {
		t.Helper()
		oidc, local, err := e.web.SignInOptions(ctx)
		must(t, err)
		return oidc, local
	}
	e.snap.Settings.AuthLocalAccounts = true
	if oidc, local := options(); oidc || !local {
		t.Errorf("local accounts on: oidc %v, local %v", oidc, local)
	}
	// The provider is on when the deployment names one.
	dep := &config.Deployment{}
	dep.OIDC.Issuer = "https://idp.test"
	e.web.dep = dep
	if oidc, _ := options(); !oidc {
		t.Error("a provider is configured: oidc is off")
	}
	e.web.dep = nil
	// With local accounts off, local sign-in is still on while the default administrator can use a password.
	e.snap.Settings.AuthLocalAccounts = false
	if _, local := options(); local {
		t.Error("local accounts off, nobody who may sign in: local is on")
	}
	root := e.user(t, "admin")
	if _, local := options(); !local {
		t.Error("local accounts off, the default administrator enabled: local is off")
	}
	e.sql(t, fmt.Sprintf("UPDATE users SET disabled_at = now() WHERE id = '%s'", root))
	if _, local := options(); local {
		t.Error("the default administrator disabled: local is on")
	}
	e.sql(t, fmt.Sprintf("UPDATE users SET disabled_at = NULL, oidc_issuer = 'https://idp.test', oidc_subject = 'a' WHERE id = '%s'", root))
	if _, local := options(); local {
		t.Error("a user named admin that belongs to a provider: local is on")
	}
}
