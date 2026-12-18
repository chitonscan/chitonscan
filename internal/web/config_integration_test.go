//go:build integration

package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/chitonscan/chitonscan/internal/db"
	"github.com/chitonscan/chitonscan/internal/db/dbtest"
	"github.com/chitonscan/chitonscan/internal/problem"
)

// listener hears chitond_config notifications on a connection of its own.
type listener struct {
	conn *pgx.Conn
}

func (h *harness) listen() *listener {
	h.t.Helper()
	conn, err := pgx.Connect(h.t.Context(), dbtest.ConnString(h.t, "postgres", h.db))
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { _ = conn.Close(context.Background()) })
	if _, err := conn.Exec(h.t.Context(), "LISTEN chitond_config"); err != nil {
		h.t.Fatal(err)
	}
	return &listener{conn}
}

// count is the notifications that arrive within wait.
func (l *listener) count(wait time.Duration) int {
	n := 0
	for {
		ctx, cancel := context.WithTimeout(context.Background(), wait)
		_, err := l.conn.WaitForNotification(ctx)
		cancel()
		if err != nil {
			return n
		}
		n++
	}
}

func (h *harness) auditCount(action string) int {
	return h.count(fmt.Sprintf("SELECT count(*) FROM audit_log WHERE action = '%s'", action))
}

// Settings: the list is every key with its value, its default and whether a row holds it; a change writes its rows,
// its audit rows and one notification; a change that breaks a rule writes nothing.
func TestSettings(t *testing.T) {
	h := newHarness(t)
	boss := h.admin()
	hear := h.listen()

	var list []Setting
	h.do(&boss, "GET", "/ui/api/admin/settings", nil).into(t, &list)
	find := func(key string) Setting {
		for _, s := range list {
			if s.Key == key {
				return s
			}
		}
		t.Fatalf("no setting %s", key)
		return Setting{}
	}
	if s := find("scan.timeout"); s.Set || string(mustJSON(s.Value)) != string(mustJSON(s.Default)) {
		t.Errorf("%+v", s)
	}
	for i := 1; i < len(list); i++ {
		if list[i-1].Key >= list[i].Key {
			t.Fatal("not in key order")
		}
	}

	// Two settings changed, one set back to its default that was never set (nothing to do).
	a := h.do(&boss, "PATCH", "/ui/api/admin/settings", map[string]any{"scan.timeout": "3h", "cache.enabled": false, "scan.max_wait": nil})
	if a.status != http.StatusNoContent {
		t.Fatalf("%d %s", a.status, a.body)
	}
	if n := h.count("SELECT count(*) FROM settings"); n != 2 {
		t.Errorf("%d settings rows, want 2", n)
	}
	if n := h.auditCount("setting.set"); n != 2 {
		t.Errorf("%d audit rows, want one for each key that changed", n)
	}
	if n := hear.count(500 * time.Millisecond); n != 1 {
		t.Errorf("%d notifications, want 1", n)
	}
	var by string
	h.one("SELECT updated_by::text FROM settings WHERE key = 'scan.timeout'", &by)
	if by != boss.id {
		t.Errorf("updated_by %q", by)
	}
	h.do(&boss, "GET", "/ui/api/admin/settings", nil).into(t, &list)
	if s := find("scan.timeout"); !s.Set || string(mustJSON(s.Value)) != `"3h"` {
		t.Errorf("%+v", s)
	}

	// The same value again: nothing is written and no one is told.
	before := h.auditCount("setting.set")
	if a := h.do(&boss, "PATCH", "/ui/api/admin/settings", map[string]any{"scan.timeout": "3h"}); a.status != http.StatusNoContent {
		t.Fatalf("%d %s", a.status, a.body)
	}
	if h.auditCount("setting.set") != before {
		t.Error("an unchanged value was recorded")
	}

	// Back to the default: the row goes.
	h.do(&boss, "PATCH", "/ui/api/admin/settings", map[string]any{"scan.timeout": nil})
	if n := h.count("SELECT count(*) FROM settings WHERE key = 'scan.timeout'"); n != 0 {
		t.Error("the row stayed")
	}
	hear.count(300 * time.Millisecond)

	// A violation writes nothing, says which rule, and sends no notification.
	state := h.count("SELECT count(*) FROM settings") + h.count("SELECT count(*) FROM audit_log")
	a = h.do(&boss, "PATCH", "/ui/api/admin/settings", map[string]any{"cache.enabled": true, "auth.session_idle": "13h", "auth.session_ttl": "12h"})
	if a.status != http.StatusUnprocessableEntity || a.problem(t) != problem.InvalidConfig {
		t.Fatalf("%d %s", a.status, a.body)
	}
	var p struct {
		Violations []struct{ Rule, Message string }
	}
	a.into(t, &p)
	if len(p.Violations) == 0 || p.Violations[0].Rule == "" || p.Violations[0].Message == "" {
		t.Errorf("no violations in %s", a.body)
	}
	if got := h.count("SELECT count(*) FROM settings") + h.count("SELECT count(*) FROM audit_log"); got != state {
		t.Error("a refused change wrote something")
	}
	if n := hear.count(300 * time.Millisecond); n != 0 {
		t.Errorf("%d notifications for a refused change", n)
	}
	for name, body := range map[string]any{
		"an unknown key": map[string]any{"scan.nonsense": 1},
		"a wrong type":   map[string]any{"scan.timeout": []int{1}},
		"not an object":  []int{1},
	} {
		if a := h.do(&boss, "PATCH", "/ui/api/admin/settings", body); a.status < 400 || a.status > 499 {
			t.Errorf("%s: %d %s", name, a.status, a.body)
		}
	}
	if h.count("SELECT count(*) FROM settings")+h.count("SELECT count(*) FROM audit_log") != state {
		t.Error("a refused change wrote something")
	}
}

// Changes to the configuration take turns: one that finds the lock held waits for it, so that two administrators do
// not each check their change against a configuration the other is changing.
func TestChangesTakeTurns(t *testing.T) {
	h := newHarness(t)
	boss := h.admin()
	conn, err := pgx.Connect(t.Context(), dbtest.ConnString(t, "postgres", h.db))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	if _, err := conn.Exec(t.Context(), "SELECT pg_advisory_lock($1)", db.LockConfig); err != nil {
		t.Fatal(err)
	}
	done := make(chan answer, 1)
	go func() {
		done <- h.do(&boss, "PATCH", "/ui/api/admin/settings", map[string]any{"scan.timeout": "3h"})
	}()
	select {
	case a := <-done:
		t.Fatalf("a change was made while another held the lock: %d %s", a.status, a.body)
	case <-time.After(500 * time.Millisecond):
	}
	if _, err := conn.Exec(t.Context(), "SELECT pg_advisory_unlock($1)", db.LockConfig); err != nil {
		t.Fatal(err)
	}
	select {
	case a := <-done:
		if a.status != http.StatusNoContent {
			t.Errorf("%d %s", a.status, a.body)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the change did not go on once the lock was let go")
	}
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }

// Storage locations: their credentials are encrypted, kept apart from the configuration, never returned and never in
// the audit log; a location that breaks a rule is refused whole.
func TestStorage(t *testing.T) {
	h := newHarness(t)
	boss := h.admin()
	hear := h.listen()
	volume := map[string]any{"config": map[string]any{"type": "volume", "path": "/data/in", "deliver": true,
		"outcome_paths": map[string]string{"clean": "clean", "pua": "pua", "infected": "infected", "unsure": "unsure"}}}

	if a := h.do(&boss, "PUT", "/ui/api/admin/storage/data", volume); a.status != http.StatusNoContent {
		t.Fatalf("%d %s", a.status, a.body)
	}
	secret := "s3cr3t-key-value"
	s3 := map[string]any{"config": map[string]any{"type": "s3", "url": "https://s3.example:9000/bucket", "reference": true},
		"credentials": map[string]any{"accessKey": "AK", "secretKey": secret}}
	if a := h.do(&boss, "PUT", "/ui/api/admin/storage/objects", s3); a.status != http.StatusNoContent {
		t.Fatalf("%d %s", a.status, a.body)
	}
	if n := hear.count(500 * time.Millisecond); n != 2 {
		t.Errorf("%d notifications", n)
	}
	var list []StorageLocation
	a := h.do(&boss, "GET", "/ui/api/admin/storage", nil)
	a.into(t, &list)
	if len(list) != 2 || list[0].Name != "data" || list[0].HasCredentials || list[1].Name != "objects" || !list[1].HasCredentials {
		t.Errorf("%+v", list)
	}
	if strings.Contains(string(a.body), secret) || strings.Contains(string(a.body), "AK") {
		t.Errorf("credentials in a list: %s", a.body)
	}
	var stored []byte
	h.one("SELECT credentials FROM storage_locations WHERE name = 'objects'", &stored)
	if len(stored) == 0 || strings.Contains(string(stored), secret) {
		t.Error("credentials are not encrypted")
	}
	var logged string
	h.one("SELECT coalesce(string_agg(detail::text, ' '), '') FROM audit_log", &logged)
	if strings.Contains(logged, secret) || !strings.Contains(logged, "storage:objects") && h.auditCount("storage.set") != 2 {
		t.Errorf("audit log %s", logged)
	}
	if h.auditCount("storage.set") != 2 {
		t.Errorf("%d storage.set rows", h.auditCount("storage.set"))
	}
	// The row says what changed in the configuration and whether credentials did, and holds nothing of them.
	if n := h.count(`SELECT count(*) FROM audit_log WHERE action = 'storage.set'
		AND (SELECT array_agg(k ORDER BY k) FROM jsonb_object_keys(detail) k) <> ARRAY['config', 'credentialsChanged']`); n != 0 {
		t.Errorf("%d storage.set rows hold more than the configuration and the fact", n)
	}
	// A change without credentials keeps the ones it has.
	change := map[string]any{"config": map[string]any{"type": "s3", "url": "https://s3.example:9000/bucket", "reference": true, "users": []string{"someone"}}}
	if a := h.do(&boss, "PUT", "/ui/api/admin/storage/objects", change); a.status != http.StatusNoContent {
		t.Fatalf("%d %s", a.status, a.body)
	}
	var after []byte
	h.one("SELECT credentials FROM storage_locations WHERE name = 'objects'", &after)
	if string(after) != string(stored) {
		t.Error("credentials were dropped by a change that gave none")
	}
	// Refused: nothing changes.
	rows := h.count("SELECT count(*) FROM audit_log")
	for name, body := range map[string]map[string]any{
		"both a url and a path":                       {"config": map[string]any{"type": "s3", "url": "https://x/y", "path": "/z"}},
		"an unknown type":                             {"config": map[string]any{"type": "ftp"}},
		"a relative path":                             {"config": map[string]any{"type": "volume", "path": "data"}},
		"a deliver location sending to a missing one": {"config": map[string]any{"type": "volume", "path": "/d", "deliver": true, "unsure": "nowhere"}},
	} {
		a := h.do(&boss, "PUT", "/ui/api/admin/storage/bad", body)
		if a.status != http.StatusUnprocessableEntity || a.problem(t) != problem.InvalidConfig {
			t.Errorf("%s: %d %s", name, a.status, a.body)
		}
	}
	if h.count("SELECT count(*) FROM storage_locations WHERE name = 'bad'") != 0 || h.count("SELECT count(*) FROM audit_log") != rows {
		t.Error("a refused location wrote something")
	}
	if a := h.do(&boss, "PUT", "/ui/api/admin/storage/bad%20name", volume); a.status != http.StatusBadRequest || a.problem(t) != problem.BadName {
		t.Errorf("a bad name: %d %s", a.status, a.body)
	}
	if a := h.do(&boss, "DELETE", "/ui/api/admin/storage/objects", nil); a.status != http.StatusNoContent {
		t.Errorf("%d %s", a.status, a.body)
	}
	if a := h.do(&boss, "DELETE", "/ui/api/admin/storage/objects", nil); a.status != http.StatusNotFound {
		t.Errorf("again: %d %s", a.status, a.body)
	}
	if h.auditCount("storage.remove") != 1 {
		t.Error("the removal is not recorded")
	}
}

const hashA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const hashB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

// A blocklist is one hash a line, with a size when it is known; it replaces the list's rows, moves the version the
// scan profile holds, and is refused whole for a bad line or for more than 8 MiB.
func TestBlocklists(t *testing.T) {
	h := newHarness(t)
	boss := h.admin()
	hear := h.listen()
	version := func() int { return h.count("SELECT version FROM hash_blocklist_version") }

	if a := h.do(&boss, "PUT", "/ui/api/admin/blocklists/bad", hashA+" 1234\n\n"+strings.ToUpper(hashB)+"\n"+hashA+"\n"); a.status != http.StatusNoContent {
		t.Fatalf("%d %s", a.status, a.body)
	}
	if n := h.count("SELECT count(*) FROM hash_blocklist WHERE list = 'bad'"); n != 2 {
		t.Errorf("%d rows, want 2: the repeat is one, and a capital is lower-cased", n)
	}
	if n := h.count("SELECT size FROM hash_blocklist WHERE list = 'bad' AND sha256 = '" + hashA + "'"); n != 1234 {
		t.Errorf("size %d", n)
	}
	if version() != 1 {
		t.Errorf("version %d", version())
	}
	if hear.count(500*time.Millisecond) != 1 || h.auditCount("blocklist.set") != 1 {
		t.Error("not announced or not recorded")
	}
	// A new upload replaces the rows.
	h.do(&boss, "PUT", "/ui/api/admin/blocklists/bad", hashB+"\n")
	if n := h.count("SELECT count(*) FROM hash_blocklist WHERE list = 'bad'"); n != 1 || version() != 2 {
		t.Errorf("%d rows, version %d", n, version())
	}
	var list []Blocklist
	h.do(&boss, "GET", "/ui/api/admin/blocklists", nil).into(t, &list)
	if len(list) != 1 || list[0].Name != "bad" || list[0].Entries != 1 {
		t.Errorf("%+v", list)
	}

	// Refused: the list and the version stay as they were.
	for name, body := range map[string]string{
		"not a hash":   hashB + "\nnot-a-hash\n",
		"a short hash": hashB[:63] + "\n",
		"a bad size":   hashB + " big\n",
		"a negative":   hashB + " -1\n",
		"a trailing 2": hashB + " 1 2\n",
		"a long hash":  hashB + "b\n",
		"hex with a g": strings.Repeat("g", 64) + "\n",
	} {
		a := h.do(&boss, "PUT", "/ui/api/admin/blocklists/bad", body)
		if a.status != http.StatusBadRequest || a.problem(t) != problem.Schema {
			t.Errorf("%s: %d %s", name, a.status, a.body)
		}
	}
	if a := h.do(&boss, "PUT", "/ui/api/admin/blocklists/bad%20name", hashA); a.status != http.StatusBadRequest || a.problem(t) != problem.BadName {
		t.Errorf("a bad name: %d %s", a.status, a.body)
	}
	big := strings.Repeat(hashA+"\n", 8<<20/65+10)
	if a := h.do(&boss, "PUT", "/ui/api/admin/blocklists/bad", big); a.status != http.StatusRequestEntityTooLarge || a.problem(t) != problem.TooLarge {
		t.Errorf("too large: %d %.200s", a.status, a.body)
	}
	if n := h.count("SELECT count(*) FROM hash_blocklist WHERE list = 'bad' AND sha256 = '" + hashB + "'"); n != 1 || version() != 2 {
		t.Errorf("a refused list changed something: %d, version %d", n, version())
	}
	// Just under the limit is taken: a list of about 120,000 hashes.
	var many strings.Builder
	for i := range 100000 {
		fmt.Fprintf(&many, "%064x\n", i)
	}
	if a := h.do(&boss, "PUT", "/ui/api/admin/blocklists/many", many.String()); a.status != http.StatusNoContent {
		t.Errorf("100,000 hashes: %d %.200s", a.status, a.body)
	}
	if n := h.count("SELECT count(*) FROM hash_blocklist WHERE list = 'many'"); n != 100000 {
		t.Errorf("%d rows", n)
	}
	if a := h.do(&boss, "DELETE", "/ui/api/admin/blocklists/many", nil); a.status != http.StatusNoContent {
		t.Errorf("%d", a.status)
	}
	if a := h.do(&boss, "DELETE", "/ui/api/admin/blocklists/many", nil); a.status != http.StatusNotFound {
		t.Errorf("again: %d %s", a.status, a.body)
	}
}

// The group map is one document, checked whole; it takes away the provider's memberships it no longer gives in the
// same transaction, and a map that is refused takes away nothing.
func TestOIDCMap(t *testing.T) {
	h := newHarness(t)
	boss := h.as("is_account_admin = true")
	hear := h.listen()
	g1, g2 := h.group(), h.group()
	retired := h.group("deleted_at = now()")
	u1, u2 := h.user(), h.user()
	h.member(u1, g1, "submit")
	h.member(u2, g2, "view")
	h.sql(fmt.Sprintf("UPDATE memberships SET source = 'oidc' WHERE user_id IN ('%s', '%s')", u1, u2))

	put := func(rows ...map[string]string) answer {
		return h.do(&boss, "PUT", "/ui/api/admin/oidc-map", map[string]any{"rows": rows})
	}
	row := func(claim, group, level string) map[string]string {
		return map[string]string{"claimValue": claim, "groupId": group, "permission": level}
	}
	if a := put(row("eng", g1, "submit"), row("ops", g2, "view")); a.status != http.StatusNoContent {
		t.Fatalf("%d %s", a.status, a.body)
	}
	if n := h.count("SELECT count(*) FROM memberships WHERE source = 'oidc'"); n != 2 {
		t.Errorf("a map that gives them took %d memberships", 2-n)
	}
	if h.auditCount("oidc_map.set") != 1 || hear.count(500*time.Millisecond) != 1 {
		t.Error("not recorded or not announced")
	}
	var got OIDCMap
	h.do(&boss, "GET", "/ui/api/admin/oidc-map", nil).into(t, &got)
	if len(got.Rows) != 2 {
		t.Errorf("%+v", got)
	}

	// A map that refuses: the group is retired, the level is not one, the group is unknown, a claim repeats.
	rows := h.count("SELECT count(*) FROM oidc_group_map")
	for name, rs := range map[string][]map[string]string{
		"a retired group":  {row("eng", retired, "submit")},
		"an unknown level": {row("eng", g1, "root")},
		"an unknown group": {row("eng", anID, "view")},
		"a repeat":         {row("eng", g1, "view"), row("eng", g1, "submit")},
		"no claim":         {row("", g1, "view")},
	} {
		if a := put(rs...); a.status < 400 || a.status > 499 {
			t.Errorf("%s: %d %s", name, a.status, a.body)
		}
	}
	if h.count("SELECT count(*) FROM oidc_group_map") != rows || h.count("SELECT count(*) FROM memberships WHERE source = 'oidc'") != 2 {
		t.Error("a refused map changed something")
	}

	// A map that gives less takes the rest, each recorded with its reason, in the transaction of the change.
	if a := put(row("eng", g1, "submit")); a.status != http.StatusNoContent {
		t.Fatalf("%d %s", a.status, a.body)
	}
	if n := h.count("SELECT count(*) FROM memberships WHERE source = 'oidc'"); n != 1 {
		t.Errorf("%d provider memberships left, want 1", n)
	}
	if n := h.count(fmt.Sprintf(`SELECT count(*) FROM audit_log WHERE action = 'membership.remove' AND actor_id = '%s'
		AND detail->>'reason' = 'unmapped'`, boss.id)); n != 1 {
		t.Errorf("%d removal rows by the administrator", n)
	}
	// The level changed: a membership at the old level is no longer given.
	if a := put(row("eng", g1, "view")); a.status != http.StatusNoContent {
		t.Fatalf("%d %s", a.status, a.body)
	}
	if n := h.count("SELECT count(*) FROM memberships WHERE source = 'oidc'"); n != 0 {
		t.Errorf("%d provider memberships at a level the map no longer gives", n)
	}
	// An empty map is a map.
	if a := put(); a.status != http.StatusNoContent {
		t.Errorf("%d %s", a.status, a.body)
	}
	// A local membership is the provider's to leave alone.
	h.member(u1, g1, "view")
	put(row("eng", g2, "view"))
	if h.count(fmt.Sprintf("SELECT count(*) FROM memberships WHERE user_id = '%s' AND source = 'local'", u1)) != 1 {
		t.Error("a local membership was removed")
	}
	// A plain user cannot.
	if a := h.do(ptr(h.as()), "PUT", "/ui/api/admin/oidc-map", map[string]any{"rows": []any{}}); a.status != http.StatusForbidden {
		t.Errorf("a plain user: %d", a.status)
	}
}

func ptr[T any](v T) *T { return &v }
