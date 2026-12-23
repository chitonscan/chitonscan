//go:build integration

package web

import (
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // RFC 6238 is HMAC-SHA1
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/problem"
)

// A person's tokens: made for themselves, listed without their secrets, revoked by them and by no one else.
func TestTokens(t *testing.T) {
	h := newHarness(t)
	me, other := h.as(), h.as()
	group := h.group()
	h.member(me.id, group, "submit")
	soon := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)

	var made TokenCreated
	a := h.do(&me, "POST", "/ui/api/tokens", map[string]any{"label": "ci", "expiresAt": soon})
	if a.status != http.StatusCreated || a.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %v %s", a.status, a.header, a.body)
	}
	a.into(t, &made)
	if made.Token == "" || made.CallbackSecret == "" {
		t.Errorf("%+v", made)
	}
	if a := h.do(&me, "POST", "/ui/api/tokens", map[string]any{"label": "g", "expiresAt": soon, "groupId": group, "permission": "submit"}); a.status != http.StatusCreated {
		t.Errorf("a group token by a member who may submit: %d %s", a.status, a.body)
	}
	viewer := h.as()
	h.member(viewer.id, group, "view")
	if a := h.do(&viewer, "POST", "/ui/api/tokens", map[string]any{"label": "g", "expiresAt": soon, "groupId": group, "permission": "submit"}); a.status != http.StatusBadRequest ||
		a.problem(t) != problem.BadLevel {
		t.Errorf("a level above the member's own: %d %s", a.status, a.body)
	}
	if a := h.do(&viewer, "POST", "/ui/api/tokens", map[string]any{"label": "g", "expiresAt": soon, "groupId": group, "permission": "view"}); a.status != http.StatusCreated {
		t.Errorf("a level of the member's own: %d %s", a.status, a.body)
	}
	if a := h.do(&other, "POST", "/ui/api/tokens", map[string]any{"label": "g", "expiresAt": soon, "groupId": group, "permission": "view"}); a.status != http.StatusForbidden {
		t.Errorf("a group token by a stranger: %d %s", a.status, a.body)
	}
	for name, body := range map[string]map[string]any{
		"a group with no level": {"label": "g", "expiresAt": soon, "groupId": group},
		"a level with no group": {"label": "g", "expiresAt": soon, "permission": "submit"},
		"no label":              {"label": "", "expiresAt": soon},
		"past expiry":           {"label": "x", "expiresAt": time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)},
		"expiry too far":        {"label": "x", "expiresAt": time.Now().AddDate(50, 0, 0).UTC().Format(time.RFC3339)},
	} {
		if a := h.do(&me, "POST", "/ui/api/tokens", body); a.status < 400 || a.status > 499 {
			t.Errorf("%s: %d %s", name, a.status, a.body)
		}
	}

	var list []Token
	h.do(&me, "GET", "/ui/api/tokens", nil).into(t, &list)
	if len(list) != 3 { // the personal token, and the group's two
		t.Fatalf("%d tokens listed", len(list))
	}
	for _, x := range list {
		if x.Ident == "" || x.Label == "" || x.Id == "" {
			t.Errorf("%+v", x)
		}
	}
	var mine Token
	for _, x := range list {
		if x.Kind == "personal" {
			mine = x
		}
	}
	if a := h.do(&other, "DELETE", "/ui/api/tokens/"+mine.Id, nil); a.status == http.StatusNoContent {
		t.Error("another user revoked a token")
	}
	if a := h.do(&me, "DELETE", "/ui/api/tokens/"+mine.Id, nil); a.status != http.StatusNoContent {
		t.Errorf("revoking one's own: %d %s", a.status, a.body)
	}
	h.do(&me, "GET", "/ui/api/tokens", nil).into(t, &list)
	if len(list) != 2 {
		t.Errorf("%d tokens after a revoke", len(list))
	}
	if a := h.do(&me, "DELETE", "/ui/api/tokens/"+anID, nil); a.status != http.StatusNotFound {
		t.Errorf("a token that is not there: %d %s", a.status, a.body)
	}
	if n := h.count("SELECT count(*) FROM audit_log WHERE action = 'token.revoke'"); n != 1 {
		t.Errorf("%d revoke rows", n)
	}
}

// Self-service: the account page's reads and changes, and what a deployment may require of it.
func TestSelfService(t *testing.T) {
	h := newHarness(t)
	me := h.as()
	other := who{cookie: h.session(me.id, true)}
	g := h.group()
	h.member(me.id, g, "view")

	var m Me
	h.do(&me, "GET", "/ui/api/me", nil).into(t, &m)
	if m.Id != me.id || len(m.Groups) != 1 || m.Groups[0].GroupId != g || m.MfaEnrolled || m.MfaRequired {
		t.Errorf("%+v", m)
	}
	var sessions []Session
	h.do(&me, "GET", "/ui/api/me/sessions", nil).into(t, &sessions)
	if len(sessions) != 2 {
		t.Fatalf("%+v", sessions)
	}
	var theirs string
	for _, s := range sessions {
		if !s.Current {
			theirs = s.Id
		}
	}
	if a := h.do(&me, "DELETE", "/ui/api/me/sessions/"+theirs, nil); a.status != http.StatusNoContent {
		t.Errorf("%d %s", a.status, a.body)
	}
	if a := h.do(&other, "GET", "/ui/api/me", nil); a.status != http.StatusUnauthorized {
		t.Errorf("an ended session still works: %d", a.status)
	}
	if a := h.do(&me, "DELETE", "/ui/api/me/sessions/"+theirs, nil); a.status != http.StatusNotFound {
		t.Errorf("again: %d %s", a.status, a.body)
	}
	other = who{cookie: h.session(me.id, true)}
	if a := h.do(&me, "DELETE", "/ui/api/me/sessions", nil); a.status != http.StatusNoContent {
		t.Errorf("the others: %d %s", a.status, a.body)
	}
	if a := h.do(&other, "GET", "/ui/api/me", nil); a.status != http.StatusUnauthorized {
		t.Errorf("another session after ending the others: %d", a.status)
	}
	if a := h.do(&me, "GET", "/ui/api/me", nil); a.status != http.StatusOK {
		t.Errorf("the caller's own: %d", a.status)
	}

	// A second factor: enrol, confirm with a code, and remove it, unless the deployment requires one.
	if a := h.do(&me, "DELETE", "/ui/api/me/mfa", nil); a.status != http.StatusNotFound {
		t.Errorf("removing what is not set: %d %s", a.status, a.body)
	}
	var en Enrolment
	a := h.do(&me, "POST", "/ui/api/me/mfa/enrol", nil)
	if a.status != http.StatusOK || a.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %v %s", a.status, a.header, a.body)
	}
	a.into(t, &en)
	if en.Secret == "" || en.Uri == "" {
		t.Errorf("%+v", en)
	}
	if a := h.do(&me, "POST", "/ui/api/me/mfa/confirm", map[string]string{"code": "000000"}); a.status != http.StatusUnauthorized {
		t.Errorf("a wrong code: %d %s", a.status, a.body)
	}
	// The right one: the recovery codes come once, and are not kept by anything on the way.
	seed, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(en.Secret))
	if err != nil {
		t.Fatal(err)
	}
	a = h.do(&me, "POST", "/ui/api/me/mfa/confirm", map[string]string{"code": totpCode(seed, time.Now())})
	if a.status != http.StatusOK || a.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("confirming: %d %v %s", a.status, a.header, a.body)
	}
	var codes RecoveryCodes
	a.into(t, &codes)
	if len(codes.RecoveryCodes) < 8 {
		t.Errorf("%d recovery codes", len(codes.RecoveryCodes))
	}
	h.sql(fmt.Sprintf("UPDATE users SET totp_secret = NULL WHERE id = '%s'", me.id), fmt.Sprintf("DELETE FROM recovery_codes WHERE user_id = '%s'", me.id))
	h.sql(fmt.Sprintf("UPDATE users SET totp_secret = '\\x01' WHERE id = '%s'", me.id))
	h.snap.Settings.AuthRequireMFA = true
	if a := h.do(&me, "DELETE", "/ui/api/me/mfa", nil); a.status != http.StatusConflict || a.problem(t) != problem.MFAEnforced {
		t.Errorf("required: %d %s", a.status, a.body)
	}
	h.snap.Settings.AuthRequireMFA = false
	if a := h.do(&me, "DELETE", "/ui/api/me/mfa", nil); a.status != http.StatusNoContent {
		t.Errorf("removing: %d %s", a.status, a.body)
	}
}

// The admin console, end to end: a user is made, changed, put in a group, listed and removed, and each change is in
// the audit log with who did it and from where.
func TestAdminConsole(t *testing.T) {
	h := newHarness(t)
	boss := h.as("is_account_admin = true", "is_admin = true")
	name := h.name("nu")

	var made UserCreated
	h.do(&boss, "POST", "/ui/api/admin/users", map[string]string{"username": name, "displayName": "Newcomer", "email": "n@example.test"}).into(t, &made)
	if made.Id == "" || len(made.Password) < 12 {
		t.Fatalf("%+v", made)
	}
	if a := h.do(&boss, "POST", "/ui/api/admin/users", map[string]string{"username": name, "displayName": "Again"}); a.status != http.StatusConflict ||
		a.problem(t) != problem.Exists {
		t.Errorf("a name in use: %d %s", a.status, a.body)
	}
	if a := h.do(&boss, "POST", "/ui/api/admin/users", map[string]string{"username": "bad name!", "displayName": "x"}); a.status != http.StatusBadRequest ||
		a.problem(t) != problem.BadName {
		t.Errorf("a bad name: %d %s", a.status, a.body)
	}

	var users []User
	h.do(&boss, "GET", "/ui/api/admin/users?prefix="+name[:8], nil).into(t, &users)
	if !slices.ContainsFunc(users, func(u User) bool { return u.Id == made.Id && u.DisplayName == "Newcomer" }) {
		t.Errorf("not listed: %+v", users)
	}
	g := h.group()
	h.member(made.Id, g, "view")
	// A field the body leaves out is left alone: the default group stays through a change of another field.
	for name, body := range map[string]map[string]any{
		"flags":         {"isAdmin": true},
		"disable":       {"disabled": true},
		"default group": {"defaultGroupId": g},
		"clear it":      {"defaultGroupId": nil},
		"enable":        {"disabled": false},
	} {
		if a := h.do(&boss, "PATCH", "/ui/api/admin/users/"+made.Id, body); a.status != http.StatusNoContent {
			t.Errorf("%s: %d %s", name, a.status, a.body)
		}
	}
	if a := h.do(&boss, "PATCH", "/ui/api/admin/users/"+made.Id, map[string]any{"defaultGroupId": g}); a.status != http.StatusNoContent {
		t.Errorf("setting the default group: %d %s", a.status, a.body)
	}
	if a := h.do(&boss, "PATCH", "/ui/api/admin/users/"+made.Id, map[string]any{"disabled": false}); a.status != http.StatusNoContent {
		t.Errorf("a change of another field: %d %s", a.status, a.body)
	}
	if n := h.count(fmt.Sprintf("SELECT count(*) FROM users WHERE id = '%s' AND default_group_id = '%s'", made.Id, g)); n != 1 {
		t.Error("a change that did not mention the default group cleared it")
	}
	// A flag the provider gave is marked in the list, and refused as provider_owned when it is changed.
	h.sql(fmt.Sprintf("UPDATE users SET is_admin = true, is_admin_oidc = true WHERE id = '%s'", made.Id))
	users = nil
	h.do(&boss, "GET", "/ui/api/admin/users?prefix="+name[:8], nil).into(t, &users)
	if !slices.ContainsFunc(users, func(u User) bool {
		return u.Id == made.Id && u.IsAdminFromProvider && !u.IsAccountAdminFromProvider
	}) {
		t.Errorf("the provider's flag is not marked: %+v", users)
	}
	if a := h.do(&boss, "PATCH", "/ui/api/admin/users/"+made.Id, map[string]any{"isAdmin": false}); a.status != http.StatusConflict {
		t.Errorf("clearing the provider's flag: %d %s", a.status, a.body)
	}
	for name, body := range map[string]map[string]any{"unknown field": {"colour": 1}, "wrong type": {"disabled": "yes"}} {
		if a := h.do(&boss, "PATCH", "/ui/api/admin/users/"+made.Id, body); a.status != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, a.status, a.body)
		}
	}
	if a := h.do(&boss, "PATCH", "/ui/api/admin/users/"+anID, map[string]any{"disabled": true}); a.status != http.StatusNotFound {
		t.Errorf("an unknown user: %d %s", a.status, a.body)
	}
	if a := h.do(&boss, "POST", "/ui/api/admin/users/"+made.Id+"/password-reset", nil); a.status != http.StatusOK || a.header.Get("Cache-Control") != "no-store" {
		t.Errorf("reset: %d %s", a.status, a.body)
	}
	if a := h.do(&boss, "POST", "/ui/api/admin/users/"+made.Id+"/mfa-reset", nil); a.status != http.StatusNoContent && a.status != http.StatusNotFound {
		t.Errorf("mfa reset: %d %s", a.status, a.body)
	}

	// Groups and members.
	var grp Group
	a := h.do(&boss, "POST", "/ui/api/admin/groups", map[string]string{"name": h.name("team")})
	if a.status != http.StatusCreated {
		t.Fatalf("%d %s", a.status, a.body)
	}
	a.into(t, &grp)
	if a := h.do(&boss, "POST", "/ui/api/admin/groups", map[string]string{"name": grp.Name}); a.status != http.StatusConflict {
		t.Errorf("a name in use: %d %s", a.status, a.body)
	}
	if a := h.do(&boss, "PATCH", "/ui/api/admin/groups/"+grp.Id, map[string]any{"membersMustAssign": true}); a.status != http.StatusNoContent {
		t.Errorf("%d %s", a.status, a.body)
	}
	if a := h.do(&boss, "PUT", "/ui/api/admin/groups/"+grp.Id+"/members/"+made.Id, map[string]string{"permission": "submit"}); a.status != http.StatusNoContent {
		t.Errorf("%d %s", a.status, a.body)
	}
	if a := h.do(&boss, "PUT", "/ui/api/admin/groups/"+grp.Id+"/members/"+made.Id, map[string]string{"permission": "root"}); a.status != http.StatusBadRequest ||
		a.problem(t) != problem.BadLevel {
		t.Errorf("a bad level: %d %s", a.status, a.body)
	}
	var members []Member
	h.do(&boss, "GET", "/ui/api/admin/groups/"+grp.Id+"/members", nil).into(t, &members)
	if len(members) != 1 || members[0].UserId != made.Id || members[0].Permission != "submit" || members[0].Source != "local" {
		t.Errorf("%+v", members)
	}
	var groups []Group
	h.do(&boss, "GET", "/ui/api/admin/groups", nil).into(t, &groups)
	if !slices.ContainsFunc(groups, func(x Group) bool { return x.Id == grp.Id && x.Members == 1 && x.MembersMustAssign }) {
		t.Errorf("%+v", groups)
	}
	var tokens []Token
	h.do(&boss, "GET", "/ui/api/admin/tokens?user="+made.Id, nil).into(t, &tokens)
	if len(tokens) != 0 {
		t.Errorf("%+v", tokens)
	}
	if a := h.do(&boss, "DELETE", "/ui/api/admin/groups/"+grp.Id+"/members/"+made.Id, nil); a.status != http.StatusNoContent {
		t.Errorf("%d %s", a.status, a.body)
	}
	if a := h.do(&boss, "DELETE", "/ui/api/admin/groups/"+grp.Id, nil); a.status != http.StatusNoContent {
		t.Errorf("retire: %d %s", a.status, a.body)
	}
	if a := h.do(&boss, "DELETE", "/ui/api/admin/users/"+made.Id, nil); a.status != http.StatusNoContent {
		t.Errorf("delete: %d %s", a.status, a.body)
	}
	if a := h.do(&boss, "DELETE", "/ui/api/admin/users/"+made.Id, nil); a.status != http.StatusNotFound {
		t.Errorf("delete again: %d %s", a.status, a.body)
	}

	// The audit log has each, by whom and from where, and pages by id.
	var rows []AuditRow
	h.do(&boss, "GET", "/ui/api/admin/audit?limit=500", nil).into(t, &rows)
	seen := map[string]bool{}
	for _, r := range rows {
		seen[r.Action] = true
		if r.ActorName == "" || r.SourceIp == nil || *r.SourceIp != h.remote {
			t.Errorf("a row without who or where: %+v", r)
		}
	}
	for _, want := range []string{"user.create", "group.create", "membership.set", "membership.remove", "user.delete"} {
		if !seen[want] {
			t.Errorf("no %s row", want)
		}
	}
	var page []AuditRow
	h.do(&boss, "GET", fmt.Sprintf("/ui/api/admin/audit?limit=2&before=%d", rows[0].Id), nil).into(t, &page)
	if len(page) != 2 || page[0].Id >= rows[0].Id {
		t.Errorf("a page before %d: %+v", rows[0].Id, page)
	}
	if a := h.do(&boss, "GET", "/ui/api/admin/audit?action=group.create", nil); a.status != http.StatusOK {
		t.Errorf("%d", a.status)
	}
	for _, bad := range []string{"limit=0", "limit=501", "before=x", "before=0"} {
		if a := h.do(&boss, "GET", "/ui/api/admin/audit?"+bad, nil); a.status != http.StatusBadRequest {
			t.Errorf("%s: %d", bad, a.status)
		}
	}
}

// totpCode is the RFC 6238 code of a seed at a time: 30-second steps, six digits.
func totpCode(seed []byte, at time.Time) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(at.Unix()/30)) //nolint:gosec // not negative
	mac := hmac.New(sha1.New, seed)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[off:off+4])&0x7fffffff)%1_000_000)
}
