//go:build integration

package identity

import (
	"fmt"
	"slices"
	"testing"
)

// An administrator's session may view and act on every scan. Nothing else may: not a personal token of an
// administrator, not a group token, not an account administrator, and nobody on ingress.
func TestAdministratorsAndScans(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	owner := e.user(t, uniq("owner"))
	boss := e.user(t, uniq("boss"), "is_admin = true")
	aa := e.accountAdmin(t)
	theirs, own := e.group(t, uniq("g")), e.group(t, uniq("g"))
	e.member(t, boss, own, "submit")
	scans := map[string]ScanRef{
		"another user's":           {UserID: owner},
		"another group's":          {UserID: owner, GroupID: theirs},
		"a group token's":          {GroupID: theirs},
		"a deleted user's":         {},
		"a deleted user's grouped": {GroupID: theirs},
	}
	cookie := e.session(t, boss)
	p, err := e.web.Authenticate(cookie2(cookie))
	must(t, err)
	for name, scan := range scans {
		if err := e.web.CanView(ctx, p, scan); err != nil {
			t.Errorf("an administrator on %s: view %v", name, err)
		}
		if !e.web.CanAct(p, scan) || e.web.IsSubmitter(p, scan) {
			t.Errorf("an administrator on %s: act %v, submitter %v", name, e.web.CanAct(p, scan), e.web.IsSubmitter(p, scan))
		}
	}

	token, err := e.web.Authenticate(bearer(e.personalToken(t, boss)))
	must(t, err)
	group, err := e.web.Authenticate(bearer(e.groupToken(t, own, "submit")))
	must(t, err)
	account, err := e.web.Authenticate(cookie2(e.session(t, aa)))
	must(t, err)
	ingress, err := e.ingress.Authenticate(cookie2(cookie))
	must(t, err)
	for who, q := range map[string]Principal{
		"an administrator's personal token": token, "a group token": group, "an account administrator": account,
		"an administrator on ingress": ingress,
	} {
		for name, scan := range scans {
			isErr(t, who+" views "+name, e.web.CanView(ctx, q, scan), ErrForbidden)
			if e.web.CanAct(q, scan) {
				t.Errorf("%s may act on %s", who, name)
			}
		}
	}

	// The flag is read on each request.
	e.sql(t, fmt.Sprintf("UPDATE users SET is_admin = false WHERE id = '%s'", boss))
	p, err = e.web.SessionValid(cookie2(cookie))
	must(t, err)
	isErr(t, "after is_admin is removed", e.web.CanView(ctx, p, scans["another user's"]), ErrForbidden)
}

// What an administrator moving a held upload chooses from is its user's, disabled or not; a deleted user has nothing.
func TestOfferingOf(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	name := uniq("gone")
	u := e.user(t, name, "disabled_at = now()")
	live, retired := e.group(t, uniq("g")), e.group(t, uniq("g"), "deleted_at = now()")
	e.member(t, u, live, "submit")
	e.member(t, u, retired, "submit")

	username, groups, err := e.web.OfferingOf(ctx, u)
	must(t, err)
	if username != name || !slices.Equal(groups, []string{live}) {
		t.Errorf("a disabled user is offered as %q %v", username, groups)
	}
	for _, id := range []string{"", "00000000-0000-4000-8000-000000000009"} {
		username, groups, err := e.web.OfferingOf(ctx, id)
		must(t, err)
		if username != "" || groups != nil {
			t.Errorf("no user %q is offered as %q %v", id, username, groups)
		}
	}
}

func TestScanGroups(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	live, retired := uniq("live"), uniq("retired")
	e.group(t, live)
	e.group(t, retired, "deleted_at = now()")
	groups, err := e.web.ScanGroups(ctx, Principal{Kind: KindSession, IsAdmin: true})
	must(t, err)
	got := map[string]bool{}
	for _, g := range groups {
		got[g.Name] = g.Retired
	}
	if r, ok := got[live]; !ok || r {
		t.Errorf("the live group: %v %v", r, ok)
	}
	if r, ok := got[retired]; !ok || !r {
		t.Errorf("the retired group: %v %v", r, ok)
	}
	_, err = e.web.ScanGroups(ctx, Principal{Kind: KindSession, IsAccountAdmin: true})
	isErr(t, "an account administrator", err, ErrForbidden)
}
