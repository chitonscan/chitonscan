//go:build integration

package identity

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func asSession(id string) Principal {
	return Principal{Kind: KindSession, UserID: id, Name: "n-" + id[:4]}
}

// Every list of the console is for an account administrator; none is for a group token, a personal token, or a
// session without the flag.
func TestReadsNeedAccountAdmin(t *testing.T) {
	e := newEnv(t)
	plain := e.user(t, uniq("plain"))
	admin := e.user(t, uniq("onlyadmin"), "is_admin = true")
	ctx := t.Context()
	for name, p := range map[string]Principal{
		"plain user": asSession(plain), "administrator": asSession(admin),
		"personal token": {Kind: KindPersonal, UserID: plain}, "nobody": {},
	} {
		if _, err := e.web.ListUsers(ctx, p, "", "", 10); err == nil {
			t.Errorf("%s: ListUsers allowed", name)
		}
		if _, err := e.web.GetUser(ctx, p, plain); err == nil {
			t.Errorf("%s: GetUser allowed", name)
		}
		if _, err := e.web.ListGroups(ctx, p); err == nil {
			t.Errorf("%s: ListGroups allowed", name)
		}
		if _, err := e.web.ListMembers(ctx, p, e.group(t, uniq("g"))); err == nil {
			t.Errorf("%s: ListMembers allowed", name)
		}
		if _, err := e.web.ListAllTokens(ctx, p, "", "", "", 10); err == nil {
			t.Errorf("%s: ListAllTokens allowed", name)
		}
	}
	if _, err := e.web.ListUsers(ctx, asSession(e.accountAdmin(t)), "", "", 10); err != nil {
		t.Errorf("an account administrator: %v", err)
	}
}

// Users page by username, by prefix, with a prefix that holds LIKE's wildcards read as text.
func TestListUsers(t *testing.T) {
	e := newEnv(t)
	aa := asSession(e.accountAdmin(t))
	tag := uniq("lu")
	var names []string
	for _, n := range []string{"b", "a", "c"} {
		names = append(names, tag+n)
		e.user(t, tag+n)
	}
	e.user(t, tag+"_x")
	e.user(t, "other-"+tag)
	slices.Sort(names)

	got, err := e.web.ListUsers(t.Context(), aa, tag, "", 3)
	if err != nil || len(got) != 3 || got[0].Username != names[0] || got[2].Username != names[2] {
		t.Fatalf("first page: %+v, %v", got, err)
	}
	got, err = e.web.ListUsers(t.Context(), aa, tag, got[2].Username, 10)
	if err != nil || len(got) != 1 || got[0].Username != tag+"_x" {
		t.Errorf("second page: %+v, %v", got, err)
	}
	if got, _ = e.web.ListUsers(t.Context(), aa, tag+"%", "", 10); len(got) != 0 {
		t.Errorf("a percent sign in the prefix matched %d users", len(got))
	}
	if got, _ = e.web.ListUsers(t.Context(), aa, tag+"_", "", 10); len(got) != 1 {
		t.Errorf("an underscore in the prefix matched %d users, want 1", len(got))
	}
	if got, _ = e.web.ListUsers(t.Context(), aa, tag, "", 100000); len(got) > maxPage {
		t.Errorf("a page of %d", len(got))
	}
}

func TestGetUser(t *testing.T) {
	e := newEnv(t)
	aa := asSession(e.accountAdmin(t))
	id := e.user(t, uniq("gu"), "is_admin = true", "disabled_at = now()", "totp_secret = '\\x01'")
	u, err := e.web.GetUser(t.Context(), aa, id)
	if err != nil || u.ID != id || !u.IsAdmin || !u.Disabled || !u.MFAEnrolled || u.IsAccountAdmin {
		t.Errorf("%+v, %v", u, err)
	}
	isErr(t, "unknown", errOf(e.web.GetUser(t.Context(), aa, "00000000-0000-0000-0000-000000000000")), ErrNotFound)
	isErr(t, "not an id", errOf(e.web.GetUser(t.Context(), aa, "x")), ErrNotFound)
}

func errOf[T any](_ T, err error) error { return err }

// Groups list live ones only, with their member counts; members list by username with their source.
func TestListGroupsAndMembers(t *testing.T) {
	e := newEnv(t)
	aa := asSession(e.accountAdmin(t))
	g := e.group(t, uniq("grp"), "members_must_assign = true")
	retired := e.group(t, uniq("old"), "deleted_at = now()")
	u1, u2 := e.user(t, uniq("m-b")), e.user(t, uniq("m-a"))
	e.member(t, u1, g, "submit")
	e.member(t, u2, g, "view")
	e.sql(t, fmt.Sprintf("UPDATE memberships SET source = 'oidc' WHERE user_id = '%s'", u2))

	groups, err := e.web.ListGroups(t.Context(), aa)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, x := range groups {
		if x.ID == retired {
			t.Error("a retired group is listed")
		}
		if x.ID == g {
			found = true
			if x.Members != 2 || !x.MembersMustAssign {
				t.Errorf("%+v", x)
			}
		}
	}
	if !found {
		t.Error("the group is not listed")
	}
	members, err := e.web.ListMembers(t.Context(), aa, g)
	if err != nil || len(members) != 2 || !strings.HasPrefix(members[0].Username, "m-a") ||
		members[0].Source != "oidc" || members[0].Permission != "view" || members[1].Source != "local" {
		t.Errorf("%+v, %v", members, err)
	}
	isErr(t, "retired", errOf(e.web.ListMembers(t.Context(), aa, retired)), ErrNotFound)
}

// Tokens list newest first, in pages, for a group or an owner; a person's own list holds their tokens and their
// groups' that are not revoked, and never another's.
func TestTokenLists(t *testing.T) {
	e := newEnv(t)
	aa := asSession(e.accountAdmin(t))
	me, other := e.user(t, uniq("tl-me")), e.user(t, uniq("tl-other"))
	mine, theirs := e.group(t, uniq("mine")), e.group(t, uniq("theirs"))
	e.member(t, me, mine, "submit")
	e.member(t, other, theirs, "submit")
	p1 := e.personalToken(t, me)
	_ = e.personalToken(t, me)
	_ = e.personalToken(t, other)
	g1 := e.groupToken(t, mine, "submit")
	_ = e.groupToken(t, theirs, "submit")
	e.sql(t, fmt.Sprintf("UPDATE api_tokens SET revoked_at = now() WHERE group_id = '%s'", theirs))

	all, err := e.web.ListAllTokens(t.Context(), aa, "", "", "", 100)
	if err != nil || len(all) < 5 {
		t.Fatalf("%d, %v", len(all), err)
	}
	for i := 1; i < len(all); i++ {
		if all[i].CreatedAt.After(all[i-1].CreatedAt) {
			t.Fatal("not newest first")
		}
	}
	var seen []string
	after := ""
	for {
		page, err := e.web.ListAllTokens(t.Context(), aa, "", me, after, 1)
		if err != nil || len(page) > 1 {
			t.Fatalf("%v %d", err, len(page))
		}
		if len(page) == 0 {
			break
		}
		seen = append(seen, page[0].ID)
		after = page[0].ID
	}
	if len(seen) != 2 {
		t.Errorf("paging through the user's tokens saw %d, want 2", len(seen))
	}
	byGroup, _ := e.web.ListAllTokens(t.Context(), aa, mine, "", "", 100)
	if len(byGroup) != 1 || byGroup[0].GroupName == nil || *byGroup[0].GroupName == "" {
		t.Errorf("by group: %+v", byGroup)
	}

	own, err := e.web.ListTokens(t.Context(), asSession(me))
	if err != nil || len(own) != 3 {
		t.Fatalf("own tokens: %d, %v", len(own), err)
	}
	for _, x := range own {
		if x.OwnerID != nil && *x.OwnerID != me || x.GroupID != nil && *x.GroupID != mine {
			t.Errorf("another's token: %+v", x)
		}
	}
	e.sql(t, fmt.Sprintf("UPDATE api_tokens SET revoked_at = now() WHERE ident = '%s'", identOf(p1)))
	if own, _ = e.web.ListTokens(t.Context(), asSession(me)); len(own) != 2 {
		t.Errorf("a revoked token is listed: %d", len(own))
	}
	e.sql(t, fmt.Sprintf("DELETE FROM memberships WHERE user_id = '%s'", me))
	if own, _ = e.web.ListTokens(t.Context(), asSession(me)); len(own) != 1 {
		t.Errorf("after leaving the group: %d", len(own))
	}
	_ = g1
	isErr(t, "a token", errOf(e.web.ListTokens(t.Context(), Principal{Kind: KindPersonal, UserID: me})), ErrForbidden)
}

// identOf is the ident of a token value, which the table stores: the first 8 characters of the body.
func identOf(value string) string {
	_, body, _ := strings.Cut(value, "_")
	return body[:8]
}

// The groups a principal may view are the live ones where its level is view or above, read at the time.
func TestViewableGroups(t *testing.T) {
	e := newEnv(t)
	u := e.user(t, uniq("vg"))
	view, submit, retired, none := e.group(t, uniq("v")), e.group(t, uniq("s")), e.group(t, uniq("r"), "deleted_at = now()"), e.group(t, uniq("n"))
	e.member(t, u, view, "view")
	e.member(t, u, submit, "submit")
	e.member(t, u, retired, "view")
	// A level the deployment added below view lists nothing.
	e.sql(t, "INSERT INTO permission_levels VALUES ('listed', 5)")
	e.member(t, u, none, "listed")
	got, err := e.web.ViewableGroups(t.Context(), asSession(u))
	want := []string{view, submit}
	slices.Sort(want)
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("%v, %v; want %v", got, err, want)
	}
	e.sql(t, fmt.Sprintf("DELETE FROM memberships WHERE user_id = '%s' AND group_id = '%s'", u, view))
	if got, _ = e.web.ViewableGroups(t.Context(), asSession(u)); !slices.Equal(got, []string{submit}) {
		t.Errorf("after a removal: %v", got)
	}
	if got, _ = e.web.ViewableGroups(t.Context(), Principal{Kind: KindGroup, GroupID: view}); !slices.Equal(got, []string{view}) {
		t.Errorf("a group token: %v", got)
	}
	if got, _ = e.web.ViewableGroups(t.Context(), Principal{}); got != nil {
		t.Errorf("no principal: %v", got)
	}
}

func TestMe(t *testing.T) {
	e := newEnv(t)
	u := e.user(t, uniq("me"), "is_admin = true")
	g := e.group(t, uniq("mg"))
	retired := e.group(t, uniq("mr"), "deleted_at = now()")
	e.member(t, u, g, "submit")
	e.member(t, u, retired, "submit")
	p := asSession(u)
	p.PasswordChange = true
	e.snap.Settings.AuthRequireMFA = true
	me, err := e.web.Me(t.Context(), p)
	if err != nil || me.ID != u || !me.IsAdmin || !me.Local || !me.PasswordChange || !me.MFARequired || me.MFAEnrolled ||
		len(me.Groups) != 1 || me.Groups[0].GroupID != g || me.Groups[0].Permission != "submit" {
		t.Errorf("%+v, %v", me, err)
	}
	e.sql(t, fmt.Sprintf("UPDATE users SET disabled_at = now() WHERE id = '%s'", u))
	isErr(t, "disabled", errOf(e.web.Me(t.Context(), asSession(u))), ErrInvalidCredentials)
	isErr(t, "a token", errOf(e.web.Me(t.Context(), Principal{Kind: KindPersonal, UserID: u})), ErrForbidden)
}

// A session is named by a handle that is not its cookie; the list is the user's live sessions, and one can end only
// their own.
func TestSessions(t *testing.T) {
	e := newEnv(t)
	u, other := e.user(t, uniq("ss")), e.user(t, uniq("so"))
	c1, c2, c3 := e.session(t, u), e.session(t, u), e.session(t, other)
	e.sql(t, fmt.Sprintf(`INSERT INTO sessions (id_hash, user_id, expires_at, mfa_done)
		VALUES (sha256('expired'::bytea), '%s', now() - interval '1 hour', true),
		       (sha256('revoked'::bytea), '%s', now() + interval '1 hour', true)`, u, u))
	e.sql(t, "UPDATE sessions SET revoked_at = now() WHERE id_hash = sha256('revoked'::bytea)")

	got, err := e.web.ListSessions(t.Context(), asSession(u), c1)
	if err != nil || len(got) != 2 {
		t.Fatalf("%+v, %v", got, err)
	}
	current := 0
	var other1 string
	for _, s := range got {
		if strings.Contains(s.ID, c1) || strings.Contains(s.ID, c2) || len(s.ID) != 32 {
			t.Errorf("the handle %q is not apart from the cookie", s.ID)
		}
		if s.Current {
			current++
		} else {
			other1 = s.ID
		}
	}
	if current != 1 || other1 == "" {
		t.Errorf("current: %d", current)
	}
	// Another user's handle is not found, and the session stays.
	theirs, _ := e.web.ListSessions(t.Context(), asSession(other), c3)
	isErr(t, "another's", e.web.RevokeSession(t.Context(), asSession(u), theirs[0].ID), ErrNotFound)
	if e.count(t, fmt.Sprintf("SELECT count(*) FROM sessions WHERE user_id = '%s' AND revoked_at IS NULL", other)) != 1 {
		t.Error("another user's session was ended")
	}
	if err := e.web.RevokeSession(t.Context(), asSession(u), other1); err != nil {
		t.Fatal(err)
	}
	isErr(t, "again", e.web.RevokeSession(t.Context(), asSession(u), other1), ErrNotFound)
	isErr(t, "a token", e.web.RevokeSession(t.Context(), Principal{Kind: KindPersonal, UserID: u}, other1), ErrForbidden)
}

func TestRevokeOtherSessions(t *testing.T) {
	e := newEnv(t)
	u, other := e.user(t, uniq("ro")), e.user(t, uniq("rx"))
	mine := e.session(t, u)
	e.session(t, u)
	e.session(t, u)
	e.session(t, other)
	before := e.rows(t, "session.revoke_all")
	if err := e.web.RevokeOtherSessions(t.Context(), asSession(u), mine, actor(u)); err != nil {
		t.Fatal(err)
	}
	if n := e.count(t, fmt.Sprintf("SELECT count(*) FROM sessions WHERE user_id = '%s' AND revoked_at IS NULL", u)); n != 1 {
		t.Errorf("%d of the user's sessions are live, want 1", n)
	}
	if n := e.count(t, fmt.Sprintf("SELECT count(*) FROM sessions WHERE user_id = '%s' AND revoked_at IS NULL", other)); n != 1 {
		t.Error("another user's session was ended")
	}
	if e.rows(t, "session.revoke_all") != before+1 {
		t.Error("not recorded")
	}
	// With no other session there is nothing to end and nothing to record.
	if err := e.web.RevokeOtherSessions(t.Context(), asSession(u), mine, actor(u)); err != nil || e.rows(t, "session.revoke_all") != before+1 {
		t.Errorf("a second call: %v", err)
	}
}

// A second factor can be removed by its owner, the default administrator included, unless the deployment requires
// one; a refusal changes nothing.
func TestRemoveTOTP(t *testing.T) {
	e := newEnv(t)
	enrol := func(user string) {
		e.sql(t, fmt.Sprintf("UPDATE users SET totp_secret = '\\x01' WHERE id = '%s'", user),
			fmt.Sprintf("INSERT INTO recovery_codes (user_id, code_hash) VALUES ('%s', '\\x02')", user))
	}
	enrolled := func(user string) int {
		return e.count(t, fmt.Sprintf(`SELECT (SELECT count(*) FROM users WHERE id = '%s' AND totp_secret IS NOT NULL)
			+ (SELECT count(*) FROM recovery_codes WHERE user_id = '%s')`, user, user))
	}
	u := e.user(t, uniq("rt"))
	enrol(u)
	if err := e.web.RemoveTOTP(t.Context(), asSession(u)); err != nil || enrolled(u) != 0 {
		t.Errorf("removal: %v, %d left", err, enrolled(u))
	}
	isErr(t, "not enrolled", e.web.RemoveTOTP(t.Context(), asSession(u)), ErrNotFound)

	enrol(u)
	e.snap.Settings.AuthRequireMFA = true
	err := e.web.RemoveTOTP(t.Context(), asSession(u))
	isErr(t, "required", err, ErrMFAEnforced)
	if errors.Is(err, ErrUnavailable) {
		t.Error("a refusal is reported as PostgreSQL being down")
	}
	if enrolled(u) != 2 {
		t.Error("a refusal removed something")
	}
	e.snap.Settings.AuthRequireMFA = false

	// The default administrator, a local user named admin, is like any other user: it may remove its factor unless
	// auth.require_mfa is on.
	admin := e.defaultAdmin(t)
	enrol(admin)
	e.snap.Settings.AuthRequireMFA = true
	isErr(t, "default administrator, required", e.web.RemoveTOTP(t.Context(), asSession(admin)), ErrMFAEnforced)
	if enrolled(admin) != 2 {
		t.Error("the default administrator's factor was removed while required")
	}
	e.snap.Settings.AuthRequireMFA = false
	if err := e.web.RemoveTOTP(t.Context(), asSession(admin)); err != nil || enrolled(admin) != 0 {
		t.Errorf("default administrator, not required: %v, %d left", err, enrolled(admin))
	}
	// A provider's user named admin is not the default administrator.
	oidcAdmin := e.user(t, uniq("oa"), "oidc_issuer = 'https://idp.example'", "oidc_subject = 'x'")
	e.sql(t, fmt.Sprintf("UPDATE users SET username = 'admin@idp' WHERE id = '%s'", oidcAdmin))
	enrol(oidcAdmin)
	if err := e.web.RemoveTOTP(t.Context(), asSession(oidcAdmin)); err != nil {
		t.Errorf("a provider's user: %v", err)
	}

	for name, p := range map[string]Principal{
		"mfa pending": {Kind: KindSession, UserID: u, MFAPending: true},
		"password":    {Kind: KindSession, UserID: u, PasswordChange: true},
		"token":       {Kind: KindPersonal, UserID: u},
	} {
		isErr(t, name, e.web.RemoveTOTP(t.Context(), p), ErrForbidden)
	}
}

// defaultAdmin is the local user named admin, made if the schema has not.
func (e *env) defaultAdmin(t *testing.T) string {
	t.Helper()
	var id string
	e.one(t, `INSERT INTO users (id, username, display_name) VALUES (gen_random_uuid(), 'admin', 'admin')
		ON CONFLICT (username) DO UPDATE SET display_name = 'admin' RETURNING id`, &id)
	return id
}

// The group map is what the provider's memberships rest on: those it no longer gives go, each recorded, and the rest
// stay; it runs in the caller's transaction, so a rollback keeps them.
func TestRemoveUnmapped(t *testing.T) {
	e := newEnv(t)
	g1, g2 := e.group(t, uniq("um1")), e.group(t, uniq("um2"))
	u1, u2, local := e.user(t, uniq("u1")), e.user(t, uniq("u2")), e.user(t, uniq("loc"))
	e.member(t, u1, g1, "submit") // mapped
	e.member(t, u1, g2, "view")   // not mapped
	e.member(t, u2, g1, "view")   // the group is mapped, the level is not
	e.member(t, local, g2, "view")
	e.sql(t, fmt.Sprintf("UPDATE memberships SET source = 'oidc' WHERE user_id IN ('%s', '%s')", u1, u2),
		fmt.Sprintf("DELETE FROM oidc_group_map WHERE group_id IN ('%s', '%s')", g1, g2),
		fmt.Sprintf("INSERT INTO oidc_group_map (claim_value, group_id, permission) VALUES ('c', '%s', 'submit')", g1))

	run := func(by Actor, commit bool) int {
		t.Helper()
		var n int
		tx, err := e.web.pool.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		n, err = e.web.RemoveUnmapped(t.Context(), tx, by)
		if err != nil || !commit {
			_ = tx.Rollback(t.Context()) // a failure must not leave the transaction open
		} else {
			err = tx.Commit(t.Context())
		}
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := run(Actor{}, false); n != 2 {
		t.Errorf("a rolled back run removed %d", n)
	}
	if e.count(t, "SELECT count(*) FROM memberships WHERE source = 'oidc'") != 3 || e.auditCount(t, "membership.remove") != 0 {
		t.Error("a rollback kept the removals")
	}
	admin := e.accountAdmin(t)
	if n := run(actor(admin), true); n != 2 {
		t.Errorf("removed %d, want 2", n)
	}
	if left := e.count(t, "SELECT count(*) FROM memberships WHERE source = 'oidc'"); left != 1 {
		t.Errorf("%d provider memberships left, want 1", left)
	}
	if e.count(t, fmt.Sprintf("SELECT count(*) FROM memberships WHERE user_id = '%s'", local)) != 1 {
		t.Error("a local membership was removed")
	}
	if n := e.count(t, fmt.Sprintf(`SELECT count(*) FROM audit_log WHERE action = 'membership.remove'
		AND actor_id = '%s' AND detail->>'reason' = 'unmapped'`, admin)); n != 2 {
		t.Errorf("%d audit rows by the actor, want 2", n)
	}
	if run(Actor{}, true) != 0 {
		t.Error("a second run removed more")
	}
	// With no actor the system is.
	e.member(t, u1, g2, "view")
	e.sql(t, fmt.Sprintf("UPDATE memberships SET source = 'oidc' WHERE user_id = '%s' AND group_id = '%s'", u1, g2))
	run(Actor{}, true)
	if n := e.count(t, "SELECT count(*) FROM audit_log WHERE action = 'membership.remove' AND actor_id IS NULL AND actor_name = 'system'"); n != 1 {
		t.Errorf("%d system rows, want 1", n)
	}
}

// Offering reads who a location is offered to: the username and the live groups the user can submit in; a group
// token's group. A removed membership and a retired group are gone from the next call.
func TestOffering(t *testing.T) {
	e := newEnv(t)
	name := uniq("of")
	u := e.user(t, name)
	a, b := e.group(t, uniq("oa")), e.group(t, uniq("ob"))
	c := e.group(t, uniq("oc"))
	retired := e.group(t, uniq("or"), "deleted_at = now()")
	e.member(t, u, a, "view") // cannot submit there, so is offered nothing of it
	e.member(t, u, b, "submit")
	e.member(t, u, c, "admin")
	e.member(t, u, retired, "submit")
	for _, p := range []Principal{asSession(u), {Kind: KindPersonal, UserID: u}} {
		got, groups, err := e.web.Offering(t.Context(), p)
		want := []string{b, c}
		slices.Sort(want)
		if err != nil || got != name || !slices.Equal(groups, want) {
			t.Errorf("%v: %q %v, %v", p.Kind, got, groups, err)
		}
	}
	if got, groups, err := e.web.Offering(t.Context(), Principal{Kind: KindGroup, GroupID: a}); err != nil || got != "" ||
		!slices.Equal(groups, []string{a}) {
		t.Errorf("a group token: %q %v, %v", got, groups, err)
	}
	e.sql(t, fmt.Sprintf("DELETE FROM memberships WHERE user_id = '%s' AND group_id = '%s'", u, c))
	if _, groups, _ := e.web.Offering(t.Context(), asSession(u)); !slices.Equal(groups, []string{b}) {
		t.Errorf("after removal: %v", groups)
	}
	e.sql(t, fmt.Sprintf("UPDATE users SET disabled_at = now() WHERE id = '%s'", u))
	_, _, err := e.web.Offering(t.Context(), asSession(u))
	isErr(t, "disabled", err, ErrInvalidCredentials)
}
