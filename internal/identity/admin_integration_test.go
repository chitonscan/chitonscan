//go:build integration

package identity

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/chitonscan/chitonscan/internal/db/dbtest"
)

var testSource = netip.MustParseAddr("192.0.2.7")

// actor is user id acting from a complete session.
func actor(id string) Actor {
	return Actor{Principal: Principal{Kind: KindSession, UserID: id}, Source: testSource}
}

// accountAdmin is a user who holds is_account_admin only; both holds both flags.
func (e *env) accountAdmin(t *testing.T) string {
	return e.user(t, uniq("aa"), "is_account_admin = true")
}

func (e *env) both(t *testing.T) string {
	return e.user(t, uniq("both"), "is_account_admin = true", "is_admin = true")
}

// session makes a live session for the user, and returns its cookie.
func (e *env) session(t *testing.T, user string) string {
	t.Helper()
	c := uniq("ck")
	e.sql(t, fmt.Sprintf(`INSERT INTO sessions (id_hash, user_id, expires_at, mfa_done)
		VALUES (sha256('%s'::bytea), '%s', now() + interval '1 hour', true)`, c, user))
	return c
}

// rows is the number of audit rows, optionally of one action.
func (e *env) rows(t *testing.T, action string) int {
	if action == "" {
		return e.count(t, "SELECT count(*) FROM audit_log")
	}
	return e.auditCount(t, action)
}

func isErr(t *testing.T, what string, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Errorf("%s: %v, want %v", what, err, want)
	}
}

// state is a hash of every table the admin actions change, to show that a refused or failed action changed nothing.
func (e *env) state(t *testing.T) string {
	t.Helper()
	var h string
	e.one(t, `SELECT md5(concat(
		(SELECT string_agg(r::text, '|' ORDER BY id) FROM users r),
		(SELECT string_agg(r::text, '|' ORDER BY id) FROM groups r),
		(SELECT string_agg(r::text, '|' ORDER BY user_id, group_id) FROM memberships r),
		(SELECT string_agg(r::text, '|' ORDER BY id) FROM api_tokens r),
		(SELECT string_agg(r::text, '|' ORDER BY id_hash) FROM sessions r),
		(SELECT string_agg(r::text, '|' ORDER BY user_id, code_hash) FROM recovery_codes r),
		(SELECT string_agg(r::text, '|' ORDER BY id) FROM audit_log r)))`, &h)
	return h
}

// TestAdminAuthority: every admin action refuses an actor without the authority it needs, and changes nothing.
func TestAdminAuthority(t *testing.T) {
	e := newEnv(t)
	e.snap.Settings.AuthLocalAccounts = true
	target := e.user(t, uniq("target"))
	group := e.group(t, uniq("g"))
	e.member(t, target, group, "view")
	plain := e.user(t, uniq("plain"))
	e.member(t, plain, group, "submit")
	aa := e.accountAdmin(t)
	gone := e.accountAdmin(t) // a session was read while the flag was held; it has been removed since
	e.sql(t, fmt.Sprintf("UPDATE users SET is_account_admin = false WHERE id = '%s'", gone))
	disabled := e.accountAdmin(t)
	e.sql(t, fmt.Sprintf("UPDATE users SET disabled_at = now() WHERE id = '%s'", disabled))

	type call struct {
		name string
		do   func(a Actor) error
	}
	admin := []call{
		{"CreateUser", func(a Actor) error {
			_, _, err := e.web.CreateUser(t.Context(), a, NewUser{Username: uniq("n")})
			return err
		}},
		{"SetDisabled", func(a Actor) error { return e.web.SetDisabled(t.Context(), a, target, true) }},
		{"DeleteUser", func(a Actor) error { return e.web.DeleteUser(t.Context(), a, target) }},
		{"SetFlags", func(a Actor) error { return e.web.SetFlags(t.Context(), a, target, false, true) }},
		{"ResetPassword", func(a Actor) error { _, err := e.web.ResetPassword(t.Context(), a, target); return err }},
		{"ResetMFA", func(a Actor) error { return e.web.ResetMFA(t.Context(), a, target) }},
		{"CreateGroup", func(a Actor) error { _, err := e.web.CreateGroup(t.Context(), a, uniq("grp")); return err }},
		{"SetMembersMustAssign", func(a Actor) error { return e.web.SetMembersMustAssign(t.Context(), a, group, true) }},
		{"RetireGroup", func(a Actor) error { return e.web.RetireGroup(t.Context(), a, group) }},
		{"SetMembership", func(a Actor) error { return e.web.SetMembership(t.Context(), a, target, group, "submit") }},
		{"RemoveMembership", func(a Actor) error { return e.web.RemoveMembership(t.Context(), a, target, group) }},
		{"SetDefaultGroup", func(a Actor) error { return e.web.SetDefaultGroup(t.Context(), a, target, group) }},
	}
	flagged := func(id string, mod func(p *Principal)) Actor {
		a := actor(id)
		a.Principal.IsAdmin, a.Principal.IsAccountAdmin = true, true // what the session claims
		mod(&a.Principal)
		return a
	}
	refused := map[string]Actor{
		"a member without the flag":        actor(plain),
		"a flag removed since":             flagged(gone, func(*Principal) {}),
		"a disabled account administrator": flagged(disabled, func(*Principal) {}),
		"a session owing a second factor":  flagged(aa, func(p *Principal) { p.MFAPending = true }),
		"a session owing a new password":   flagged(aa, func(p *Principal) { p.PasswordChange = true }),
		"a personal token":                 flagged(aa, func(p *Principal) { p.Kind = KindPersonal }),
		"a group token":                    flagged(aa, func(p *Principal) { p.Kind = KindGroup; p.GroupID = group }),
		"no user at all":                   flagged("", func(*Principal) {}),
		"a user who does not exist":        flagged("11111111-1111-1111-1111-111111111111", func(*Principal) {}),
	}
	before := e.state(t)
	for who, a := range refused {
		for _, c := range admin {
			isErr(t, c.name+" by "+who, c.do(a), ErrForbidden)
		}
	}
	if e.state(t) != before {
		t.Error("a refused action changed something")
	}

	// The token actions need a user with a complete session, not a flag.
	for who, a := range refused {
		if who == "a member without the flag" || who == "a flag removed since" {
			continue // both are users with complete sessions: they may use these two
		}
		_, _, err := e.web.CreateGroupToken(t.Context(), a, group, "ci", e.now().Add(time.Hour), "view")
		isErr(t, "CreateGroupToken by "+who, err, ErrForbidden)
		isErr(t, "RevokeToken by "+who, e.web.RevokeToken(t.Context(), a, "11111111-1111-1111-1111-111111111111"), ErrForbidden)
	}
	if e.state(t) != before {
		t.Error("a refused token action changed something")
	}
}

func TestAdminFlags(t *testing.T) {
	e := newEnv(t)
	aa, both := e.accountAdmin(t), e.both(t)
	user := e.user(t, uniq("u"))

	// An account administrator sets is_account_admin, and cannot touch is_admin.
	must(t, e.web.SetFlags(t.Context(), actor(aa), user, false, true))
	if n := e.count(t, fmt.Sprintf("SELECT count(*) FROM users WHERE id = '%s' AND is_account_admin AND NOT is_admin", user)); n != 1 {
		t.Error("is_account_admin was not set")
	}
	isErr(t, "is_admin by an account administrator", e.web.SetFlags(t.Context(), actor(aa), user, true, true), ErrForbidden)
	isErr(t, "is_admin cleared by an account administrator", e.web.SetFlags(t.Context(), actor(aa), both, false, true), ErrForbidden)
	if n := e.count(t, fmt.Sprintf("SELECT count(*) FROM users WHERE id IN ('%s', '%s') AND is_admin", user, both)); n != 1 {
		t.Error("an account administrator changed is_admin")
	}
	if e.rows(t, "user.role") != 1 {
		t.Errorf("user.role rows: %d, want the one change", e.rows(t, "user.role"))
	}

	// The actor who holds both may set both; each flag that changes is a row naming the flag and both values.
	must(t, e.web.SetFlags(t.Context(), actor(both), user, true, true))
	var detail string
	e.one(t, "SELECT detail::text FROM audit_log WHERE action = 'user.role' ORDER BY id DESC LIMIT 1", &detail)
	if !strings.Contains(detail, `"flag": "is_admin"`) || !strings.Contains(detail, `"from": false`) || !strings.Contains(detail, `"to": true`) {
		t.Errorf("the row for is_admin: %s", detail)
	}
	before := e.rows(t, "user.role")
	must(t, e.web.SetFlags(t.Context(), actor(both), user, true, true)) // nothing changes
	if e.rows(t, "user.role") != before {
		t.Error("a change of nothing wrote a row")
	}
	must(t, e.web.SetFlags(t.Context(), actor(both), user, false, false)) // two flags, two rows
	if e.rows(t, "user.role") != before+2 {
		t.Errorf("two flags changed, %d new rows", e.rows(t, "user.role")-before)
	}
	isErr(t, "a user who does not exist", e.web.SetFlags(t.Context(), actor(both), "11111111-1111-1111-1111-111111111111", false, true), ErrNotFound)
	// Nothing guards the last account administrator: chitond admin reset is the way back.
	must(t, e.web.SetFlags(t.Context(), actor(aa), aa, false, false))
}

func TestAdminCreateUser(t *testing.T) {
	e := newEnv(t)
	e.snap.Settings.AuthLocalAccounts = true
	aa := e.accountAdmin(t)
	name := uniq("new")
	id, password, err := e.web.CreateUser(t.Context(), actor(aa), NewUser{Username: " " + name + " ", Email: "n@example.org"})
	must(t, err)
	var display string
	var change bool
	var email *string
	e.one(t, fmt.Sprintf("SELECT display_name FROM users WHERE id = '%s'", id), &display)
	e.one(t, fmt.Sprintf("SELECT password_change_required FROM users WHERE id = '%s'", id), &change)
	e.one(t, fmt.Sprintf("SELECT email FROM users WHERE id = '%s'", id), &email)
	if display != name || !change || email == nil || *email != "n@example.org" || len(password) != 20 {
		t.Errorf("the new user: display %q, change required %v, email %v, password of %d characters", display, change, email, len(password))
	}
	// The password works, and the session must change it first.
	sess, err := e.web.SignInLocal(t.Context(), name, password, uniq("src"))
	if err != nil || !sess.PasswordChange {
		t.Errorf("sign-in with the initial password: %+v, %v", sess, err)
	}
	var actorName, ip string
	e.one(t, "SELECT actor_name FROM audit_log WHERE action = 'user.create'", &actorName)
	e.one(t, "SELECT host(source_ip) FROM audit_log WHERE action = 'user.create'", &ip)
	if actorName == "" || ip != testSource.String() || e.rows(t, "user.create") != 1 {
		t.Errorf("user.create: actor %q from %q, %d rows", actorName, ip, e.rows(t, "user.create"))
	}

	before := e.state(t)
	for _, bad := range []string{"", strings.Repeat("a", 65), "a@b", "a b", "a/b", "é"} {
		_, _, err := e.web.CreateUser(t.Context(), actor(aa), NewUser{Username: bad})
		isErr(t, fmt.Sprintf("the name %q", bad), err, ErrBadName)
	}
	_, _, err = e.web.CreateUser(t.Context(), actor(aa), NewUser{Username: name})
	isErr(t, "a name already used", err, ErrExists)
	e.snap.Settings.AuthLocalAccounts = false
	_, _, err = e.web.CreateUser(t.Context(), actor(aa), NewUser{Username: uniq("off")})
	isErr(t, "local accounts off", err, ErrLocalAccountsOff)
	if e.state(t) != before {
		t.Error("a refused creation changed something")
	}
}

func TestAdminResets(t *testing.T) {
	e := newEnv(t)
	e.snap.Settings.AuthLocalAccounts = true
	aa := e.accountAdmin(t)
	name := uniq("victim")
	victim := e.user(t, name)
	cookie := e.session(t, victim)
	other := e.user(t, uniq("other"))
	otherCookie := e.session(t, other)

	password, err := e.web.ResetPassword(t.Context(), actor(aa), victim)
	must(t, err)
	if _, err := e.web.SignInLocal(t.Context(), name, goodPassword, uniq("src")); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("the old password after a reset: %v", err)
	}
	sess, err := e.web.SignInLocal(t.Context(), name, password, uniq("src"))
	if err != nil || !sess.PasswordChange {
		t.Errorf("the new password: %+v, %v", sess, err)
	}
	if _, err := e.web.Authenticate(cookie2(cookie)); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("a session from before the reset: %v", err)
	}
	if _, err := e.web.Authenticate(cookie2(otherCookie)); err != nil {
		t.Errorf("another user's session ended: %v", err)
	}
	if e.rows(t, "user.password_reset") != 1 || e.rows(t, "session.revoke_all") != 1 {
		t.Errorf("rows: password_reset %d, session.revoke_all %d", e.rows(t, "user.password_reset"), e.rows(t, "session.revoke_all"))
	}
	// With no session to end, no session.revoke_all.
	e.sql(t, fmt.Sprintf("UPDATE sessions SET revoked_at = now() WHERE user_id = '%s'", victim))
	_, err = e.web.ResetPassword(t.Context(), actor(aa), victim)
	must(t, err)
	if e.rows(t, "session.revoke_all") != 1 || e.rows(t, "user.password_reset") != 2 {
		t.Error("a reset with no live session wrote a session.revoke_all row")
	}

	// A second-factor reset removes the factor and the codes, and ends the sessions.
	e.sql(t, fmt.Sprintf("UPDATE users SET totp_secret = '\\x01' WHERE id = '%s'", victim),
		fmt.Sprintf("INSERT INTO recovery_codes (user_id, code_hash) VALUES ('%s', '\\x02')", victim))
	cookie = e.session(t, victim)
	must(t, e.web.ResetMFA(t.Context(), actor(aa), victim))
	if e.count(t, fmt.Sprintf("SELECT count(*) FROM users WHERE id = '%s' AND totp_secret IS NOT NULL", victim)) != 0 ||
		e.count(t, fmt.Sprintf("SELECT count(*) FROM recovery_codes WHERE user_id = '%s'", victim)) != 0 {
		t.Error("the second factor or its recovery codes remain")
	}
	if _, err := e.web.Authenticate(cookie2(cookie)); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("a session from before the second-factor reset: %v", err)
	}
	if e.rows(t, "user.mfa_reset") != 1 || e.rows(t, "session.revoke_all") != 2 {
		t.Errorf("rows: mfa_reset %d, session.revoke_all %d", e.rows(t, "user.mfa_reset"), e.rows(t, "session.revoke_all"))
	}

	// An OIDC user has neither; a user who does not exist is not found. Nothing changes.
	oidc := e.user(t, uniq("oidc"), "oidc_issuer = 'https://idp.test'", "oidc_subject = 's1'")
	before := e.state(t)
	_, err = e.web.ResetPassword(t.Context(), actor(aa), oidc)
	isErr(t, "a password reset for an OIDC user", err, ErrNotLocal)
	isErr(t, "a second-factor reset for an OIDC user", e.web.ResetMFA(t.Context(), actor(aa), oidc), ErrNotLocal)
	_, err = e.web.ResetPassword(t.Context(), actor(aa), "11111111-1111-1111-1111-111111111111")
	isErr(t, "a reset for nobody", err, ErrNotFound)
	if e.state(t) != before {
		t.Error("a refused reset changed something")
	}
}

func TestAdminDisableAndDelete(t *testing.T) {
	e := newEnv(t)
	aa := e.accountAdmin(t)
	user := e.user(t, uniq("u"))
	cookie := e.session(t, user)
	tok := e.personalToken(t, user)
	if _, err := e.web.Authenticate(bearer(tok)); err != nil {
		t.Fatal(err)
	}

	must(t, e.web.SetDisabled(t.Context(), actor(aa), user, true))
	if _, err := e.web.Authenticate(cookie2(cookie)); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("a disabled user's session: %v", err)
	}
	if _, err := e.web.Authenticate(bearer(tok)); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("a disabled user's token: %v", err)
	}
	if e.rows(t, "user.disable") != 1 || e.rows(t, "session.revoke_all") != 1 {
		t.Errorf("rows: disable %d, revoke_all %d", e.rows(t, "user.disable"), e.rows(t, "session.revoke_all"))
	}
	all := e.rows(t, "")
	must(t, e.web.SetDisabled(t.Context(), actor(aa), user, true)) // again: nothing
	if e.rows(t, "") != all {
		t.Error("disabling a disabled user wrote a row")
	}
	must(t, e.web.SetDisabled(t.Context(), actor(aa), user, false))
	if _, err := e.web.Authenticate(bearer(tok)); err != nil {
		t.Errorf("the token after enabling: %v", err)
	}
	if e.rows(t, "user.enable") != 1 {
		t.Error("no user.enable row")
	}
	must(t, e.web.SetDisabled(t.Context(), actor(aa), user, false))
	if e.rows(t, "user.enable") != 1 {
		t.Error("enabling an enabled user wrote a row")
	}
	isErr(t, "disabling nobody", e.web.SetDisabled(t.Context(), actor(aa), "11111111-1111-1111-1111-111111111111", true), ErrNotFound)

	// Deleting writes a row for each live token and each membership, keeps the scans, and removes the user.
	g1, g2 := e.group(t, uniq("g1")), e.group(t, uniq("g2"))
	e.member(t, user, g1, "view")
	e.member(t, user, g2, "submit")
	e.personalToken(t, user)
	third := e.personalToken(t, user)
	e.sql(t, fmt.Sprintf("UPDATE api_tokens SET revoked_at = now() WHERE ident = '%s'", third[4:12]))
	e.sql(t, fmt.Sprintf(`INSERT INTO scans (id, via, state, submitter, user_id, received_at, outcome, completed_at)
		VALUES (gen_random_uuid(), 'ui', 'completed', 'x', '%s', now(), 'clean', now())`, user))
	revokes, removes := e.rows(t, "token.revoke"), e.rows(t, "membership.remove")
	must(t, e.web.DeleteUser(t.Context(), actor(aa), user))
	if e.count(t, fmt.Sprintf("SELECT count(*) FROM users WHERE id = '%s'", user)) != 0 {
		t.Error("the user remains")
	}
	if got := e.rows(t, "token.revoke") - revokes; got != 2 {
		t.Errorf("token.revoke rows: %d, want 2: the three tokens less the one already revoked", got)
	}
	if got := e.rows(t, "membership.remove") - removes; got != 2 {
		t.Errorf("membership.remove rows: %d, want 2", got)
	}
	if e.rows(t, "user.delete") != 1 {
		t.Error("no user.delete row")
	}
	if e.count(t, "SELECT count(*) FROM scans WHERE user_id IS NULL AND submitter = 'x'") != 1 {
		t.Error("the user's scan did not stay, with no user")
	}
	isErr(t, "deleting again", e.web.DeleteUser(t.Context(), actor(aa), user), ErrNotFound)
}

func TestAdminGroups(t *testing.T) {
	e := newEnv(t)
	aa := e.accountAdmin(t)

	name := uniq("grp")
	id, err := e.web.CreateGroup(t.Context(), actor(aa), name)
	must(t, err)
	if e.rows(t, "group.create") != 1 {
		t.Error("no group.create row")
	}
	before := e.state(t)
	for _, bad := range []string{"", strings.Repeat("g", 65), "a b", "a@b"} {
		_, err := e.web.CreateGroup(t.Context(), actor(aa), bad)
		isErr(t, fmt.Sprintf("the group name %q", bad), err, ErrBadName)
	}
	_, err = e.web.CreateGroup(t.Context(), actor(aa), name)
	isErr(t, "a name already used", err, ErrExists)
	if e.state(t) != before {
		t.Error("a refused group changed something")
	}

	// members_must_assign: a row naming the field, and nothing when the value is as it was.
	must(t, e.web.SetMembersMustAssign(t.Context(), actor(aa), id, true))
	var detail string
	e.one(t, "SELECT detail::text FROM audit_log WHERE action = 'group.update'", &detail)
	if !strings.Contains(detail, `"field": "members_must_assign"`) || !strings.Contains(detail, `"to": true`) {
		t.Errorf("group.update detail: %s", detail)
	}
	must(t, e.web.SetMembersMustAssign(t.Context(), actor(aa), id, true))
	if e.rows(t, "group.update") != 1 {
		t.Error("setting the value it has wrote a row")
	}

	// A default group is a group the user belongs to, and writes no audit row.
	member, outsider := e.user(t, uniq("m")), e.user(t, uniq("o"))
	e.member(t, member, id, "view")
	rows := e.rows(t, "")
	must(t, e.web.SetDefaultGroup(t.Context(), actor(aa), member, id))
	isErr(t, "a default group the user is not in", e.web.SetDefaultGroup(t.Context(), actor(aa), outsider, id), ErrGroupForbidden)
	if e.count(t, fmt.Sprintf("SELECT count(*) FROM users WHERE id = '%s' AND default_group_id = '%s'", member, id)) != 1 {
		t.Error("the default group was not set")
	}
	if e.rows(t, "") != rows {
		t.Error("a default group wrote an audit row")
	}
	must(t, e.web.SetDefaultGroup(t.Context(), actor(aa), member, ""))
	if e.count(t, fmt.Sprintf("SELECT count(*) FROM users WHERE id = '%s' AND default_group_id IS NULL", member)) != 1 {
		t.Error("the default group was not cleared")
	}
	must(t, e.web.SetDefaultGroup(t.Context(), actor(aa), member, id))

	// Retiring ends the memberships and the tokens, each with a row, and clears the default group.
	e.member(t, outsider, id, "submit")
	tok := e.groupToken(t, id, "view")
	e.groupToken(t, id, "submit")
	removes, revokes := e.rows(t, "membership.remove"), e.rows(t, "token.revoke")
	must(t, e.web.RetireGroup(t.Context(), actor(aa), id))
	if e.count(t, fmt.Sprintf("SELECT count(*) FROM groups WHERE id = '%s' AND deleted_at IS NOT NULL", id)) != 1 {
		t.Error("the group is not retired")
	}
	if e.count(t, fmt.Sprintf("SELECT count(*) FROM memberships WHERE group_id = '%s'", id)) != 0 ||
		e.rows(t, "membership.remove")-removes != 2 {
		t.Errorf("memberships: %d left, %d rows", e.count(t, fmt.Sprintf("SELECT count(*) FROM memberships WHERE group_id = '%s'", id)), e.rows(t, "membership.remove")-removes)
	}
	if e.rows(t, "token.revoke")-revokes != 2 || e.rows(t, "group.retire") != 1 {
		t.Errorf("rows: token.revoke %d, group.retire %d", e.rows(t, "token.revoke")-revokes, e.rows(t, "group.retire"))
	}
	if _, err := e.web.Authenticate(bearer(tok)); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("a retired group's token: %v", err)
	}
	if e.count(t, fmt.Sprintf("SELECT count(*) FROM users WHERE id = '%s' AND default_group_id IS NULL", member)) != 1 {
		t.Error("the default group still names the retired group")
	}
	// A retired group is not found by any action, and its name stays taken.
	isErr(t, "retiring again", e.web.RetireGroup(t.Context(), actor(aa), id), ErrNotFound)
	isErr(t, "must-assign of a retired group", e.web.SetMembersMustAssign(t.Context(), actor(aa), id, false), ErrNotFound)
	isErr(t, "a membership in a retired group", e.web.SetMembership(t.Context(), actor(aa), member, id, "view"), ErrNotFound)
	isErr(t, "a default group that is retired", e.web.SetDefaultGroup(t.Context(), actor(aa), member, id), ErrGroupForbidden)
	_, err = e.web.CreateGroup(t.Context(), actor(aa), name)
	isErr(t, "the retired group's name", err, ErrExists)
}

func TestAdminRetireMappedGroup(t *testing.T) {
	e := newEnv(t)
	aa := e.accountAdmin(t)
	group := e.group(t, uniq("mapped"))
	user := e.user(t, uniq("u"))
	e.member(t, user, group, "view")
	e.sql(t, fmt.Sprintf("INSERT INTO oidc_group_map (claim_value, group_id, permission) VALUES ('staff', '%s', 'view'), ('ops', '%s', 'submit')", group, group))
	before := e.state(t)
	err := e.web.RetireGroup(t.Context(), actor(aa), group)
	isErr(t, "retiring a mapped group", err, ErrMapped)
	var m *MappedError
	if !errors.As(err, &m) || !slices.Equal(m.Claims, []string{"ops", "staff"}) {
		t.Errorf("the refusal names %v, want the mapping's claim values", err)
	}
	if e.state(t) != before {
		t.Error("a refused retirement changed something")
	}
	e.sql(t, fmt.Sprintf("DELETE FROM oidc_group_map WHERE group_id = '%s'", group))
	must(t, e.web.RetireGroup(t.Context(), actor(aa), group))
}

func TestAdminMemberships(t *testing.T) {
	e := newEnv(t)
	aa := e.accountAdmin(t)
	group, user := e.group(t, uniq("g")), e.user(t, uniq("u"))

	must(t, e.web.SetMembership(t.Context(), actor(aa), user, group, "view"))
	must(t, e.web.SetMembership(t.Context(), actor(aa), user, group, "view")) // as it is: nothing
	if e.rows(t, "membership.set") != 1 {
		t.Errorf("membership.set rows: %d", e.rows(t, "membership.set"))
	}
	must(t, e.web.SetMembership(t.Context(), actor(aa), user, group, "submit"))
	var detail string
	e.one(t, "SELECT detail::text FROM audit_log WHERE action = 'membership.set' ORDER BY id DESC LIMIT 1", &detail)
	if e.rows(t, "membership.set") != 2 || !strings.Contains(detail, `"was"`) {
		t.Errorf("a change of level: %d rows, detail %s", e.rows(t, "membership.set"), detail)
	}
	stranger := e.user(t, uniq("x"))
	before := e.state(t)
	isErr(t, "an unknown level", e.web.SetMembership(t.Context(), actor(aa), user, group, "owner"), ErrBadLevel)
	isErr(t, "an unknown user", e.web.SetMembership(t.Context(), actor(aa), "11111111-1111-1111-1111-111111111111", group, "view"), ErrNotFound)
	isErr(t, "an unknown group", e.web.SetMembership(t.Context(), actor(aa), user, "11111111-1111-1111-1111-111111111111", "view"), ErrNotFound)
	isErr(t, "removing what is not there", e.web.RemoveMembership(t.Context(), actor(aa), stranger, group), ErrNotFound)
	if e.state(t) != before {
		t.Error("a refused membership action changed something")
	}

	// A mapped group belongs to the provider: nothing by hand creates or changes a membership, nor removes the
	// provider's, but a local row there may be removed.
	mapped, other := e.group(t, uniq("mapped")), e.user(t, uniq("o"))
	e.sql(t, fmt.Sprintf("INSERT INTO oidc_group_map (claim_value, group_id, permission) VALUES ('staff', '%s', 'view')", mapped),
		fmt.Sprintf("INSERT INTO memberships (user_id, group_id, permission, source, synced_at) VALUES ('%s', '%s', 'view', 'oidc', now())", user, mapped),
		fmt.Sprintf("INSERT INTO memberships (user_id, group_id, permission, source) VALUES ('%s', '%s', 'view', 'local')", other, mapped))
	newcomer := e.user(t, uniq("n"))
	before = e.state(t)
	isErr(t, "a new membership in a mapped group", e.web.SetMembership(t.Context(), actor(aa), newcomer, mapped, "view"), ErrMapped)
	isErr(t, "a changed membership in a mapped group", e.web.SetMembership(t.Context(), actor(aa), other, mapped, "submit"), ErrMapped)
	isErr(t, "removing the provider's row", e.web.RemoveMembership(t.Context(), actor(aa), user, mapped), ErrProviderOwned)
	if e.state(t) != before {
		t.Error("a refused membership action in a mapped group changed something")
	}
	must(t, e.web.RemoveMembership(t.Context(), actor(aa), other, mapped))
	if perm, _ := e.permissionOf(t, user, mapped); perm != "view" {
		t.Error("the provider's row was removed")
	}
	if perm, _ := e.permissionOf(t, other, mapped); perm != "" {
		t.Error("the local row in a mapped group was not removed")
	}
}

func TestGroupTokens(t *testing.T) {
	e := newEnv(t)
	aa := e.accountAdmin(t)
	group := e.group(t, uniq("g"))
	submitter, viewer, outsider := e.user(t, uniq("s")), e.user(t, uniq("v")), e.user(t, uniq("o"))
	e.member(t, submitter, group, "submit")
	e.member(t, viewer, group, "view")
	exp := e.now().Add(time.Hour)

	// A member gives a level no higher than their own.
	val, secret, err := e.web.CreateGroupToken(t.Context(), actor(submitter), group, "ci", exp, "submit")
	must(t, err)
	p, err := e.web.Authenticate(bearer(val))
	if err != nil || p.Kind != KindGroup || p.GroupID != group || p.TokenLevel != "submit" {
		t.Errorf("the new token: %+v, %v", p, err)
	}
	if got, revoked, err := e.web.CallbackSecret(t.Context(), p.TokenID); err != nil || revoked || got != secret {
		t.Errorf("the callback secret: %v, revoked %v, %v", got == secret, revoked, err)
	}
	var createdBy, actorName string
	e.one(t, fmt.Sprintf("SELECT created_by FROM api_tokens WHERE id = '%s'", p.TokenID), &createdBy)
	e.one(t, "SELECT actor_name FROM audit_log WHERE action = 'token.create' ORDER BY id DESC LIMIT 1", &actorName)
	if createdBy != submitter || actorName == "" {
		t.Errorf("created_by %q, audit actor %q", createdBy, actorName)
	}
	_, _, err = e.web.CreateGroupToken(t.Context(), actor(viewer), group, "ci", exp, "view")
	must(t, err)
	_, _, err = e.web.CreateGroupToken(t.Context(), actor(viewer), group, "ci", exp, "submit")
	isErr(t, "a level above the creator's", err, ErrBadLevel)
	_, _, err = e.web.CreateGroupToken(t.Context(), actor(outsider), group, "ci", exp, "view")
	isErr(t, "a creator outside the group", err, ErrGroupForbidden)
	_, _, err = e.web.CreateGroupToken(t.Context(), actor(outsider), "11111111-1111-1111-1111-111111111111", "ci", exp, "view")
	isErr(t, "a group that does not exist, for a member", err, ErrGroupForbidden)
	_, _, err = e.web.CreateGroupToken(t.Context(), actor(submitter), group, "ci", exp, "owner")
	isErr(t, "an unknown level", err, ErrBadLevel)
	_, _, err = e.web.CreateGroupToken(t.Context(), actor(submitter), group, "", exp, "view")
	isErr(t, "no label", err, ErrBadLabel)
	_, _, err = e.web.CreateGroupToken(t.Context(), actor(submitter), group, "ci", e.now().Add(1000*24*time.Hour), "view")
	isErr(t, "an expiry beyond auth.token_max_ttl", err, ErrBadExpiry)
	_, _, err = e.web.CreateGroupToken(t.Context(), actor(submitter), group, "ci", e.now().Add(-time.Hour), "view")
	isErr(t, "an expiry in the past", err, ErrBadExpiry)

	// An account administrator who is not a member may give any level in a live group, and none in a retired one.
	val, _, err = e.web.CreateGroupToken(t.Context(), actor(aa), group, "ci", exp, "submit")
	must(t, err)
	if p, err := e.web.Authenticate(bearer(val)); err != nil || p.TokenLevel != "submit" {
		t.Errorf("an account administrator's token: %+v, %v", p, err)
	}
	_, _, err = e.web.CreateGroupToken(t.Context(), actor(aa), "11111111-1111-1111-1111-111111111111", "ci", exp, "view")
	isErr(t, "a group that does not exist, for an account administrator", err, ErrNotFound)
	e.sql(t, fmt.Sprintf("UPDATE groups SET deleted_at = now() WHERE id = '%s'", group))
	_, _, err = e.web.CreateGroupToken(t.Context(), actor(aa), group, "ci", exp, "view")
	isErr(t, "a retired group, for an account administrator", err, ErrNotFound)
	_, _, err = e.web.CreateGroupToken(t.Context(), actor(submitter), group, "ci", exp, "view")
	isErr(t, "a retired group, for a member", err, ErrGroupForbidden)
}

func TestRevokeToken(t *testing.T) {
	e := newEnv(t)
	aa := e.accountAdmin(t)
	group := e.group(t, uniq("g"))
	owner, other, viewer, submitter := e.user(t, uniq("own")), e.user(t, uniq("oth")), e.user(t, uniq("v")), e.user(t, uniq("s"))
	e.member(t, viewer, group, "view")
	e.member(t, submitter, group, "submit")
	idOf := func(value string) string {
		p, err := e.web.Authenticate(bearer(value))
		if err != nil {
			t.Fatal(err)
		}
		return p.TokenID
	}
	revoke := func(a Actor, id string) error { return e.web.RevokeToken(t.Context(), a, id) }
	works := func(value string) bool { _, err := e.web.Authenticate(bearer(value)); return err == nil }

	personal := e.personalToken(t, owner)
	isErr(t, "another user's personal token", revoke(actor(other), idOf(personal)), ErrNotFound)
	isErr(t, "a personal token by a member of nothing", revoke(actor(viewer), idOf(personal)), ErrNotFound)
	if !works(personal) {
		t.Fatal("a refused revocation revoked the token")
	}
	must(t, revoke(actor(owner), idOf(personal)))
	if works(personal) {
		t.Error("the owner's revocation did not revoke")
	}
	rows := e.rows(t, "token.revoke")
	must(t, revoke(actor(owner), idOf2(t, e, personal)))
	if e.rows(t, "token.revoke") != rows {
		t.Error("revoking a revoked token wrote a row")
	}

	// A group token: a member whose level is at least the token's, and an account administrator.
	gt := e.groupToken(t, group, "submit")
	isErr(t, "a group token by a member of lower level", revoke(actor(viewer), idOf(gt)), ErrNotFound)
	isErr(t, "a group token by an outsider", revoke(actor(other), idOf(gt)), ErrNotFound)
	if !works(gt) {
		t.Fatal("a refused revocation revoked the token")
	}
	must(t, revoke(actor(submitter), idOf(gt)))
	if works(gt) {
		t.Error("the member's revocation did not revoke")
	}
	view := e.groupToken(t, group, "view")
	must(t, revoke(actor(viewer), idOf(view))) // at least the token's level
	any := e.personalToken(t, owner)
	must(t, revoke(actor(aa), idOf(any)))
	if works(any) {
		t.Error("an account administrator's revocation did not revoke")
	}
	isErr(t, "a token that does not exist", revoke(actor(aa), "11111111-1111-1111-1111-111111111111"), ErrNotFound)
}

// idOf2 is a token's id when it is already revoked, so Authenticate cannot find it.
func idOf2(t *testing.T, e *env, value string) string {
	t.Helper()
	var id string
	e.one(t, fmt.Sprintf("SELECT id FROM api_tokens WHERE ident = '%s'", value[4:12]), &id)
	return id
}

// TestAdminAuditAtomic: with the audit write failing, no admin action changes anything, and each says
// PostgreSQL is unavailable.
func TestAdminAuditAtomic(t *testing.T) {
	e := newEnv(t)
	e.snap.Settings.AuthLocalAccounts = true
	aa, both := e.accountAdmin(t), e.both(t)
	user := e.user(t, uniq("u"))
	e.session(t, user)
	e.sql(t, fmt.Sprintf("UPDATE users SET totp_secret = '\\x01' WHERE id = '%s'", user),
		fmt.Sprintf("INSERT INTO recovery_codes (user_id, code_hash) VALUES ('%s', '\\x02')", user))
	e.personalToken(t, user)
	g1, g2 := e.group(t, uniq("g1")), e.group(t, uniq("g2"))
	e.member(t, user, g1, "view")
	e.member(t, user, g2, "view")
	groupTok := e.groupToken(t, g2, "view")
	e.personalToken(t, aa)
	var ownID string
	e.one(t, fmt.Sprintf("SELECT id FROM api_tokens WHERE owner_id = '%s'", aa), &ownID)
	groupTokID := idOf2(t, e, groupTok)

	e.sql(t, `CREATE FUNCTION refuse_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'audit is down'; END $$`,
		`CREATE TRIGGER refuse_audit BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION refuse_audit()`)
	before := e.state(t)
	exp := e.now().Add(time.Hour)
	calls := map[string]func() error{
		"CreateUser": func() error {
			_, _, err := e.web.CreateUser(t.Context(), actor(aa), NewUser{Username: uniq("n")})
			return err
		},
		"SetDisabled":          func() error { return e.web.SetDisabled(t.Context(), actor(aa), user, true) },
		"DeleteUser":           func() error { return e.web.DeleteUser(t.Context(), actor(aa), user) },
		"SetFlags":             func() error { return e.web.SetFlags(t.Context(), actor(both), user, true, true) },
		"ResetPassword":        func() error { _, err := e.web.ResetPassword(t.Context(), actor(aa), user); return err },
		"ResetMFA":             func() error { return e.web.ResetMFA(t.Context(), actor(aa), user) },
		"CreateGroup":          func() error { _, err := e.web.CreateGroup(t.Context(), actor(aa), uniq("grp")); return err },
		"SetMembersMustAssign": func() error { return e.web.SetMembersMustAssign(t.Context(), actor(aa), g1, true) },
		"RetireGroup":          func() error { return e.web.RetireGroup(t.Context(), actor(aa), g2) },
		"SetMembership":        func() error { return e.web.SetMembership(t.Context(), actor(aa), user, g1, "submit") },
		"RemoveMembership":     func() error { return e.web.RemoveMembership(t.Context(), actor(aa), user, g1) },
		"CreateGroupToken": func() error {
			_, _, err := e.web.CreateGroupToken(t.Context(), actor(aa), g1, "ci", exp, "view")
			return err
		},
		"RevokeToken":    func() error { return e.web.RevokeToken(t.Context(), actor(aa), groupTokID) },
		"RevokeOwnToken": func() error { return e.web.RevokeToken(t.Context(), actor(aa), ownID) },
	}
	for name, call := range calls {
		isErr(t, name+" with the audit down", call(), ErrUnavailable)
		if e.state(t) != before {
			t.Errorf("%s changed something though its audit row could not be written", name)
			before = e.state(t)
		}
	}
}

// An administrator cannot reset the password or the second factor of a user who holds a flag they do not: they would
// sign in as that user and so gain the flag. One who holds both flags can reset anyone's.
func TestAdminResetsRefuseAHigherFlag(t *testing.T) {
	e := newEnv(t)
	e.snap.Settings.AuthLocalAccounts = true
	aa, both := e.accountAdmin(t), e.both(t)
	adminOnly := e.user(t, uniq("adm"), "is_admin = true")
	for name, target := range map[string]string{"an administrator": adminOnly, "one who holds both": both} {
		before := e.state(t)
		_, err := e.web.ResetPassword(t.Context(), actor(aa), target)
		isErr(t, "a password reset for "+name, err, ErrForbidden)
		isErr(t, "a second-factor reset for "+name, e.web.ResetMFA(t.Context(), actor(aa), target), ErrForbidden)
		if e.state(t) != before {
			t.Errorf("a refused reset for %s changed something", name)
		}
	}
	// One who holds both may reset an administrator's, and an account administrator's.
	_, err := e.web.ResetPassword(t.Context(), actor(both), adminOnly)
	must(t, err)
	must(t, e.web.ResetMFA(t.Context(), actor(both), aa))
	// An account administrator may reset their own, and a user's who holds no flag.
	_, err = e.web.ResetPassword(t.Context(), actor(aa), aa)
	must(t, err)
}

// SessionValid refuses a session that does not exist, is revoked, expired or idle, or whose user is disabled, and
// writes nothing: it is not use, so it does not keep a session from going idle. The service reads the environment's
// clock, which is fixed when the environment starts, so every time the test writes comes from e.now() and is passed as
// a parameter, never from the database's now().
func TestSessionValid(t *testing.T) {
	e := newEnv(t)
	idle := time.Duration(e.snap.Settings.AuthSessionIdle)
	setSession := func(cookie, column string, at time.Time) {
		t.Helper()
		conn, err := pgx.Connect(t.Context(), dbtest.ConnString(t, "postgres", e.name))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close(context.Background()) }()
		if _, err := conn.Exec(t.Context(), "UPDATE sessions SET "+column+" = $2 WHERE id_hash = sha256($1::bytea)",
			cookie, at); err != nil {
			t.Fatal(err)
		}
	}
	// A session that is live by the environment's clock.
	fresh := func() (user, cookie string) {
		user = e.user(t, uniq("sv"))
		cookie = e.session(t, user)
		setSession(cookie, "last_seen", e.now())
		setSession(cookie, "expires_at", e.now().Add(time.Hour))
		return user, cookie
	}

	user, live := fresh()
	must(t, errOf(e.web.SessionValid(cookie2(live))))

	// Nearly idle is still valid, and checking it does not move last_seen.
	seen := e.now().Add(-idle + 30*time.Second).Truncate(time.Microsecond) // what PostgreSQL stores
	setSession(live, "last_seen", seen)
	must(t, errOf(e.web.SessionValid(cookie2(live))))
	var got time.Time
	e.one(t, fmt.Sprintf("SELECT last_seen FROM sessions WHERE user_id = '%s'", user), &got)
	if !got.Equal(seen) {
		t.Errorf("SessionValid wrote last_seen: %v, was %v", got, seen)
	}

	for name, change := range map[string]struct {
		column string
		at     time.Time
	}{
		"revoked": {"revoked_at", e.now()},
		"expired": {"expires_at", e.now().Add(-time.Second)},
		"idle":    {"last_seen", e.now().Add(-idle - 30*time.Second)},
	} {
		_, ck := fresh()
		setSession(ck, change.column, change.at)
		isErr(t, name, errOf(e.web.SessionValid(cookie2(ck))), ErrInvalidCredentials)
	}
	gone, ck := fresh()
	conn, err := pgx.Connect(t.Context(), dbtest.ConnString(t, "postgres", e.name))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	if _, err := conn.Exec(t.Context(), "UPDATE users SET disabled_at = $2 WHERE id = $1", gone, e.now()); err != nil {
		t.Fatal(err)
	}
	isErr(t, "a disabled user", errOf(e.web.SessionValid(cookie2(ck))), ErrInvalidCredentials)
	isErr(t, "an unknown cookie", errOf(e.web.SessionValid(cookie2(uniq("nope")))), ErrInvalidCredentials)
	isErr(t, "no cookie", errOf(e.web.SessionValid(httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil))),
		ErrInvalidCredentials)
}
