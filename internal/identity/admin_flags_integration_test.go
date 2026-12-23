//go:build integration

package identity

import (
	"fmt"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
)

// flagsOf is the user's flags: "admin" and "account", each with "/oidc" when the provider gave it.
func (e *env) flagsOf(t *testing.T, id string) string {
	t.Helper()
	var s string
	e.one(t, fmt.Sprintf(`SELECT concat_ws(' ', CASE WHEN is_admin THEN 'admin' || CASE WHEN is_admin_oidc THEN '/oidc' ELSE '' END END,
		CASE WHEN is_account_admin THEN 'account' || CASE WHEN is_account_admin_oidc THEN '/oidc' ELSE '' END END)
		FROM users WHERE id = '%s'`, id), &s)
	return s
}

func (e *env) refreshDue(t *testing.T, svc *Service) {
	t.Helper()
	e.advance(config.OIDCRefresh + time.Second)
	must(t, svc.RefreshGrants(t.Context()))
}

func setGroups(idp *fakeIDP, v any) {
	idp.set(func(p *fakeIDP) { p.groups, p.groupsSet = v, true })
}

func TestOIDCAdminFlags(t *testing.T) {
	e := newEnv(t)
	idp := newFakeIDP(t)
	svc := e.oidcWeb(t, idp.srv.URL, "groups", "test-secret", nil, nil)
	svc.dep.OIDC.AdminGroups, svc.dep.OIDC.AccountAdminGroups = []string{"ops", "sec"}, []string{"iam"}

	// A new user in the groups is a full administrator at first sign-in, with an empty group map.
	setGroups(idp, []any{"sec", "iam", "other"})
	c, id := e.signedIn(t, svc, idp)
	if got := e.flagsOf(t, id); got != "admin/oidc account/oidc" {
		t.Fatalf("after the first sign-in: %q", got)
	}
	if p, err := svc.Authenticate(cookie(c)); err != nil || !p.IsAdmin || !p.IsAccountAdmin || p.MFAPending {
		t.Errorf("the session: %+v, %v", p, err)
	}
	if n := e.count(t, `SELECT count(*) FROM audit_log WHERE action = 'user.role' AND actor_name = 'oidc' AND actor_id IS NULL`); n != 2 {
		t.Errorf("user.role rows by oidc: %d, want 2", n)
	}

	// The same groups, and a value that is no answer, change nothing and write nothing.
	for name, v := range map[string]any{"same": []any{"iam", "sec"}, "number": 7, "mixed array": []any{"x", 1}, "null": nil} {
		setGroups(idp, v)
		e.refreshDue(t, svc)
		if got := e.flagsOf(t, id); got != "admin/oidc account/oidc" || e.auditCount(t, "user.role") != 2 {
			t.Errorf("%s: %q, %d rows", name, got, e.auditCount(t, "user.role"))
		}
	}

	// The provider's flags are read-only, for an actor who holds both; saying what they are already is no change.
	both := e.both(t)
	isErr(t, "is_admin", e.web.SetFlags(t.Context(), actor(both), id, false, true), ErrProviderOwned)
	isErr(t, "is_account_admin", e.web.SetFlags(t.Context(), actor(both), id, true, false), ErrProviderOwned)
	must(t, e.web.SetFlags(t.Context(), actor(both), id, true, true))
	if u, err := e.web.GetUser(t.Context(), actor(both).Principal, id); err != nil || !u.AdminOIDC || !u.AccountAdminOIDC {
		t.Errorf("GetUser: %+v, %v", u, err)
	}

	// Out of one group, the flag goes at the next refresh, and the session loses it at once.
	setGroups(idp, []any{"iam"})
	e.refreshDue(t, svc)
	if got := e.flagsOf(t, id); got != "account/oidc" || e.auditCount(t, "user.role") != 3 {
		t.Errorf("out of the administrators' group: %q, %d rows", got, e.auditCount(t, "user.role"))
	}
	// The flag the provider does not give may be set by hand, and is then not the provider's.
	must(t, e.web.SetFlags(t.Context(), actor(both), id, true, true))
	setGroups(idp, []any{"ops", "iam"})
	e.refreshDue(t, svc)
	if got := e.flagsOf(t, id); got != "admin account/oidc" {
		t.Errorf("a flag set by hand, with the group: %q", got)
	}
	setGroups(idp, []any{})
	e.refreshDue(t, svc)
	if got := e.flagsOf(t, id); got != "admin" {
		t.Errorf("an empty array: %q, want only the flag set by hand", got)
	}
}

func TestOIDCAdminFlagsInvalidGrant(t *testing.T) {
	e := newEnv(t)
	idp := newFakeIDP(t)
	svc := e.oidcWeb(t, idp.srv.URL, "groups", "test-secret", nil, nil)
	svc.dep.OIDC.AdminGroups, svc.dep.OIDC.AccountAdminGroups = []string{"ops"}, []string{"ops"}
	setGroups(idp, "ops")
	_, id := e.signedIn(t, svc, idp)
	if got := e.flagsOf(t, id); got != "admin/oidc account/oidc" {
		t.Fatalf("a string claim: %q", got)
	}
	idp.set(func(p *fakeIDP) { p.invalidGrant = true })
	e.refreshDue(t, svc)
	if got := e.flagsOf(t, id); got != "" || e.auditCount(t, "user.role") != 4 {
		t.Errorf("after invalid_grant: %q, %d rows, want none and 4", got, e.auditCount(t, "user.role"))
	}
}

func TestOIDCAdminFlagsNotConfigured(t *testing.T) {
	e := newEnv(t)
	idp := newFakeIDP(t)
	svc := e.oidcWeb(t, idp.srv.URL, "groups", "test-secret", nil, nil)
	hand := e.both(t)
	setGroups(idp, []any{"", "ops", "admin", "is_admin", "is_account_admin"})
	_, id := e.signedIn(t, svc, idp)
	e.refreshDue(t, svc)
	if got := e.flagsOf(t, id); got != "" || e.auditCount(t, "user.role") != 0 {
		t.Fatalf("with neither setting: %q", got)
	}

	// Flags given while it was configured go once it is not, without the provider's answer.
	for name, off := range map[string]func(){
		"the setting":  func() { svc.dep.OIDC.AdminGroups, svc.dep.OIDC.AccountAdminGroups = nil, nil },
		"the claim":    func() { svc.dep.OIDC.GroupsClaim = "" },
		"the provider": func() { svc.dep.OIDC.Issuer = "" },
	} {
		svc.dep.OIDC.Issuer, svc.dep.OIDC.GroupsClaim = idp.srv.URL, "groups"
		svc.dep.OIDC.AdminGroups, svc.dep.OIDC.AccountAdminGroups = []string{"ops"}, []string{"ops"}
		e.signedIn(t, svc, idp)
		if got := e.flagsOf(t, id); got != "admin/oidc account/oidc" {
			t.Fatalf("%s: configured: %q", name, got)
		}
		off()
		must(t, svc.RefreshGrants(t.Context())) // no grant is due
		if got := e.flagsOf(t, id); got != "" {
			t.Errorf("without %s: %q", name, got)
		}
	}
	if got := e.flagsOf(t, hand); got != "admin account" {
		t.Errorf("flags set by hand: %q", got)
	}
}
