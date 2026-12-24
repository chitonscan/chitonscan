//go:build integration

package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/db/dbtest"
	"github.com/chitonscan/chitonscan/internal/identity"
	"github.com/chitonscan/chitonscan/internal/problem"
	"github.com/chitonscan/chitonscan/internal/queue"
)

// auditOf is the audit rows about a scan, as "action actor submitter userId groupId storage name".
func (h *harness) auditOf(scan string) (rows []string) {
	h.t.Helper()
	h.one(fmt.Sprintf(`SELECT coalesce(array_agg(concat_ws(' ', action, actor_id, detail->>'submitter', detail->>'userId',
		detail->>'groupId', detail->>'storage', detail->>'name') ORDER BY id), '{}') FROM audit_log WHERE target = 'scan:%s'`, scan), &rows)
	return rows
}

// groupTokenScan is a scan of the group that no user submitted.
func (h *harness) groupTokenScan(group, via, state string) string {
	h.t.Helper()
	id := h.scan(h.user(), group, via, state)
	h.sql(fmt.Sprintf("UPDATE scans SET user_id = NULL WHERE id = '%s'", id))
	return id
}

// An administrator lists and reads every scan; an account administrator alone sees only their own.
func TestAdministratorSeesEveryScan(t *testing.T) {
	h := newHarness(t)
	boss, aa, owner := h.admin(), h.as("is_account_admin = true"), h.user()
	g := h.group()
	ungrouped := h.scan(owner, "", "ui", "completed")
	grouped := h.scan(owner, g, "ui", "completed")
	token := h.groupTokenScan(g, "api", "completed")

	list := func(as *who, query string) []string {
		t.Helper()
		var l ScanList
		a := h.do(as, "GET", "/ui/api/scans"+query, nil)
		a.into(t, &l)
		got := ids(l)
		slices.Sort(got)
		return got
	}
	sorted := func(s ...string) []string { slices.Sort(s); return s }
	if got := list(&boss, ""); !slices.Equal(got, sorted(ungrouped, grouped, token)) {
		t.Errorf("every scan: %v", got)
	}
	if got := list(&boss, "?group=none"); !slices.Equal(got, []string{ungrouped}) {
		t.Errorf("no group: %v", got)
	}
	if got := list(&boss, "?group="+g); !slices.Equal(got, sorted(grouped, token)) {
		t.Errorf("a group they are not in: %v", got)
	}
	if got := list(&aa, ""); len(got) != 0 {
		t.Errorf("an account administrator: %v", got)
	}
	for _, id := range []string{ungrouped, grouped, token} {
		if a := h.do(&boss, "GET", "/ui/api/scans/"+id, nil); a.status != http.StatusOK {
			t.Errorf("an administrator reads %s: %d %s", id, a.status, a.body)
		}
		if a := h.do(&aa, "GET", "/ui/api/scans/"+id, nil); a.status != http.StatusNotFound {
			t.Errorf("an account administrator reads %s: %d", id, a.status)
		}
		if rows := h.auditOf(id); len(rows) != 0 {
			t.Errorf("looking was recorded: %v", rows)
		}
	}

	var groups []ScanGroup
	h.do(&boss, "GET", "/ui/api/ops/groups", nil).into(t, &groups)
	if !slices.ContainsFunc(groups, func(s ScanGroup) bool { return s.Id == g && !s.Retired }) {
		t.Errorf("groups: %+v", groups)
	}
}

// An administrator cancels any scan, each recorded unless it is their own, and is not asked for another's password.
func TestAdministratorCancels(t *testing.T) {
	h := newHarness(t)
	boss, aa, owner := h.admin(), h.as("is_account_admin = true"), h.user()
	g := h.group()
	running := func(id string) string { h.reserve(id, owner); return id }
	ungrouped := running(h.scan(owner, "", "ui", "running"))
	token := running(h.groupTokenScan(g, "api", "running"))
	own := running(h.scan(boss.id, "", "ui", "running"))
	cancel := func(as *who, id string) answer { return h.do(as, "POST", "/ui/api/scans/"+id+"/cancel", nil) }

	if a := cancel(&aa, ungrouped); a.status != http.StatusNotFound {
		t.Errorf("an account administrator: %d %s", a.status, a.body)
	}
	var d ScanDetail
	h.do(&boss, "GET", "/ui/api/scans/"+ungrouped, nil).into(t, &d)
	if d.CanCancel == nil || !*d.CanCancel {
		t.Errorf("canCancel: %v", d.CanCancel)
	}
	for _, id := range []string{ungrouped, token, own} {
		if a := cancel(&boss, id); a.status != http.StatusAccepted {
			t.Fatalf("%s: %d %s", id, a.status, a.body)
		}
		if j, err := h.queue.Job(t.Context(), id); err != nil || j.Reason != queue.ReasonCancelled {
			t.Errorf("job %+v, %v", j, err)
		}
	}
	if got := h.auditOf(ungrouped); !slices.Equal(got, []string{"scan.cancel " + boss.id + " someone " + owner}) {
		t.Errorf("another user's: %v", got)
	}
	if got := h.auditOf(token); !slices.Equal(got, []string{"scan.cancel " + boss.id + " someone " + g}) {
		t.Errorf("a group token's: %v", got)
	}
	if got := h.auditOf(own); len(got) != 0 {
		t.Errorf("their own: %v", got)
	}

	// A completed scan is refused with no row.
	done := h.scan(owner, "", "ui", "completed")
	if a := cancel(&boss, done); a.status != http.StatusConflict || len(h.auditOf(done)) != 0 {
		t.Errorf("completed: %d %v", a.status, h.auditOf(done))
	}

	// A cancel that cannot be recorded is not made.
	unrecorded := running(h.scan(owner, "", "ui", "running"))
	h.sql("REVOKE INSERT ON audit_log FROM chitond_web")
	if a := cancel(&boss, unrecorded); a.status != http.StatusServiceUnavailable {
		t.Errorf("with no audit log: %d %s", a.status, a.body)
	}
	if j, _ := h.queue.Job(t.Context(), unrecorded); j.Outcome != "" {
		t.Errorf("cancelled with no record: %+v", j)
	}
}

func TestAdministratorIsNotAskedForAPassword(t *testing.T) {
	h := newHarness(t)
	boss, owner := h.admin(), h.as()
	id := h.scan(owner.id, "", "ui", "running")
	h.reserve(id, owner.id)
	for _, move := range []queue.PhaseChange{
		{From: queue.PhaseReserved, To: queue.PhaseActive, Set: queue.Job{Stage: queue.StagePrepare, Task: queue.KindPrepare}},
		{From: queue.PhaseActive, To: queue.PhaseAwaitingPassword, Set: queue.Job{WaitUntil: 99}},
	} {
		if err := h.queue.SetPhase(t.Context(), id, move); err != nil {
			t.Fatal(err)
		}
	}
	for name, c := range map[string]struct {
		who  who
		want bool
	}{"the submitter": {owner, true}, "an administrator": {boss, false}} {
		var d ScanDetail
		h.do(&c.who, "GET", "/ui/api/scans/"+id, nil).into(t, &d)
		if d.CanSupplyPassword == nil || *d.CanSupplyPassword != c.want {
			t.Errorf("%s: canSupplyPassword %v", name, d.CanSupplyPassword)
		}
	}
}

// An administrator moves another's held upload only where its owner could, and discards it, each recorded.
func TestAdministratorMovesAndDiscardsHeldUploads(t *testing.T) {
	h := newHarness(t)
	boss, aa := h.admin(), h.as("is_account_admin = true")
	owner := h.user()
	g, bosses := h.group(), h.group()
	h.member(owner, g, "submit")
	h.member(boss.id, bosses, "submit")
	h.snap.Locations = map[string]config.Location{
		"builds": {Name: "builds", Deliver: true, Groups: []string{g}},
		"bosses": {Name: "bosses", Deliver: true, Groups: []string{bosses}},
		"bin":    {Name: "bin", Deliver: true, Groups: []string{g}, Infected: "delete"},
	}
	q := &requeues{Queue: h.queue}
	h.deps.Queue = q
	h.srv = New(h.deps)
	place := func(as *who, id, location string) answer {
		return h.do(as, "POST", "/ui/api/scans/"+id+"/place", map[string]string{"storage": location})
	}
	discard := func(as *who, id string) answer { return h.do(as, "POST", "/ui/api/scans/"+id+"/discard", nil) }
	offered := func(id string) (names []string) {
		t.Helper()
		var d ScanDetail
		h.do(&boss, "GET", "/ui/api/scans/"+id, nil).into(t, &d)
		if d.CanAct == nil || !*d.CanAct || d.Destinations == nil {
			t.Fatalf("canAct %v, destinations %v", d.CanAct, d.Destinations)
		}
		for _, x := range *d.Destinations {
			names = append(names, x.Storage)
		}
		return names
	}

	id := h.held(owner, "", "clean", false)
	if got := offered(id); !slices.Equal(got, []string{"bin", "builds"}) {
		t.Errorf("offered: %v", got)
	}
	if a := place(&boss, id, "bosses"); a.status != http.StatusForbidden || a.problem(t) != problem.StorageNotOffered {
		t.Errorf("the administrator's own location: %d %s", a.status, a.body)
	}
	for name, a := range map[string]answer{"a move": place(&aa, id, "builds"), "a discard": discard(&aa, id)} {
		if a.status != http.StatusNotFound {
			t.Errorf("an account administrator, %s: %d", name, a.status)
		}
	}
	if len(h.auditOf(id)) != 0 || len(q.got) != 0 || h.placement(id) != "held" {
		t.Errorf("a refused request acted: %v %+v", h.auditOf(id), q.got)
	}
	if a := place(&boss, id, "builds"); a.status != http.StatusAccepted {
		t.Fatalf("%d %s", a.status, a.body)
	}
	if got := h.auditOf(id); !slices.Equal(got, []string{"scan.release " + boss.id + " someone " + owner + " builds mine.bin"}) {
		t.Errorf("release: %v", got)
	}
	// A claim that is refused writes nothing.
	if a := discard(&boss, id); a.status != http.StatusConflict || len(h.auditOf(id)) != 1 {
		t.Errorf("twice: %d %v", a.status, h.auditOf(id))
	}

	// A move that is carried out as a discard is recorded as one, as is a discard.
	infected, plain := h.held(owner, g, "infected", false), h.held(owner, "", "clean", false)
	if a := place(&boss, infected, "bin"); a.status != http.StatusAccepted {
		t.Fatalf("%d %s", a.status, a.body)
	}
	if a := discard(&boss, plain); a.status != http.StatusAccepted {
		t.Fatalf("%d %s", a.status, a.body)
	}
	for id, want := range map[string]string{infected: "scan.discard " + boss.id + " someone " + owner + " " + g,
		plain: "scan.discard " + boss.id + " someone " + owner} {
		if got := h.auditOf(id); !slices.Equal(got, []string{want}) {
			t.Errorf("discard: %v, want %q", got, want)
		}
	}

	// Their own is not recorded, and is offered their own locations.
	mine := h.held(boss.id, "", "clean", false)
	if got := offered(mine); !slices.Equal(got, []string{"bosses"}) {
		t.Errorf("their own: %v", got)
	}
	if a := place(&boss, mine, "bosses"); a.status != http.StatusAccepted || len(h.auditOf(mine)) != 0 {
		t.Errorf("their own: %d %v", a.status, h.auditOf(mine))
	}

	// A deleted user's upload is offered nothing, and can be discarded.
	orphan := h.held(h.user(), "", "clean", false)
	h.sql(fmt.Sprintf("UPDATE scans SET user_id = NULL WHERE id = '%s'", orphan))
	if got := offered(orphan); len(got) != 0 {
		t.Errorf("a deleted user's: %v", got)
	}
	if a := place(&boss, orphan, "builds"); a.status != http.StatusForbidden {
		t.Errorf("a deleted user's, moved: %d %s", a.status, a.body)
	}

	// What cannot be recorded is not done.
	h.sql("REVOKE INSERT ON audit_log FROM chitond_web")
	queued := len(q.got)
	if a := discard(&boss, orphan); a.status != http.StatusServiceUnavailable {
		t.Errorf("with no audit log: %d %s", a.status, a.body)
	}
	if h.placement(orphan) != "held" || len(q.got) != queued {
		t.Errorf("acted with no record: %s %+v", h.placement(orphan), q.got)
	}
}

// An administrator's stream carries every scan's events, and ends when the flag goes.
func TestEventStreamOfAnAdministrator(t *testing.T) {
	h := newHarness(t)
	h.srv.keepalive = 100 * time.Millisecond
	h.subscribe()
	boss, owner := h.admin(), h.user()
	g := h.group()
	s := h.open(boss)
	publish := func(user, group, scan string) {
		h.queue.Publish(t.Context(), user, &queue.Job{Group: group}, queue.Event{Type: queue.EventCompleted, ScanID: scan})
	}
	publish(owner, "", "theirs")
	publish("", g, "grouptoken")
	for _, want := range []string{"theirs", "grouptoken"} {
		if e, ok := s.next(t, 2*time.Second); !ok || e.ScanID != want {
			t.Fatalf("want %s, heard %+v %v", want, e, ok)
		}
	}
	h.sql(fmt.Sprintf("UPDATE users SET is_admin = false WHERE id = '%s'", boss.id))
	select {
	case <-s.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the stream stayed open after is_admin was removed")
	}
	again := h.open(boss)
	publish(owner, "", "late")
	publish(boss.id, "", "own")
	if e, ok := again.next(t, 2*time.Second); !ok || e.ScanID != "own" {
		t.Errorf("after the flag went: %+v %v", e, ok)
	}
}

// An administrator's search covers every scan and combines with group=none; anyone else's finds only what they may see.
func TestAdministratorSearches(t *testing.T) {
	h := newHarness(t)
	boss, viewer, other := h.admin(), h.as(), h.user()
	seen, unseen := h.group(), h.group()
	h.member(viewer.id, seen, "view")
	named := func(user, group, name, metadata string) string {
		id := h.scan(user, group, "ui", "completed")
		h.sql(fmt.Sprintf("UPDATE scans SET file_name = '%s', metadata = %s WHERE id = '%s'", name, metadata, id))
		return id
	}
	mine := named(viewer.id, "", "needle-mine.bin", "NULL")
	inSeen := named(other, seen, "a.bin", `'{"repository":"needle-repo"}'`)
	inUnseen := named(other, unseen, "b.bin", `'{"component":"the-NEEDLE"}'`)
	ungrouped := named(other, "", "c.bin", `'{"version":"needle.1"}'`)
	named(other, "", "d.bin", `'{"digest":"needle"}'`) // not a field the search reads
	named(viewer.id, "", "hay.bin", "NULL")

	for _, c := range []struct {
		name  string
		as    who
		query string
		want  []string
	}{
		{"an administrator", boss, "?q=needle", []string{mine, inSeen, inUnseen, ungrouped}},
		{"an administrator, no group", boss, "?q=needle&group=none", []string{mine, ungrouped}},
		{"an administrator, another group", boss, "?q=needle&group=" + unseen, []string{inUnseen}},
		{"a viewer", viewer, "?q=needle", []string{mine, inSeen}},
		{"a viewer, no group", viewer, "?q=needle&group=none", nil},
		{"a viewer, a group they may not view", viewer, "?q=needle&group=" + unseen, nil},
	} {
		var l ScanList
		h.do(&c.as, "GET", "/ui/api/scans"+c.query, nil).into(t, &l)
		got := ids(l)
		slices.Sort(got)
		slices.Sort(c.want)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// A search with a control character is refused: no searched value holds one, and the search separates them with one.
func TestSearchRefusesControlCharacters(t *testing.T) {
	h := newHarness(t)
	boss := h.admin()
	for _, q := range []string{"a%00b", "a%01b", "%0A", "a%7F", "%C2%85"} {
		a := h.do(&boss, "GET", "/ui/api/scans?q="+q, nil)
		if a.status != http.StatusBadRequest || a.problem(t) != problem.Schema {
			t.Errorf("q=%s: %d, want 400 schema", q, a.status)
		}
	}
}

// A list request that is given up cancels its query: the dashboard gives one up when Show is pressed again.
func TestGivingUpAListCancelsItsQuery(t *testing.T) {
	h := newHarness(t)
	boss := h.admin()
	ts := httptest.NewServer(h.srv.Handler())
	t.Cleanup(ts.Close)

	// A lock on the table holds the query where it is, so that only a cancel can end it.
	lock, err := pgx.Connect(t.Context(), dbtest.ConnString(t, "postgres", h.db))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lock.Close(context.Background()) })
	if _, err := lock.Exec(t.Context(), "BEGIN; LOCK TABLE scans IN ACCESS EXCLUSIVE MODE"); err != nil {
		t.Fatal(err)
	}
	waiting := func() int {
		return h.count(`SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()
			AND usename = 'chitond_web' AND wait_event_type = 'Lock' AND query LIKE '%FROM scans%'`)
	}
	until := func(want int) {
		t.Helper()
		for end := time.Now().Add(10 * time.Second); waiting() != want; time.Sleep(20 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%d list queries waiting, want %d", waiting(), want)
			}
		}
	}

	ctx, giveUp := context.WithCancel(t.Context())
	defer giveUp()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/ui/api/scans?q=needle", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(&http.Cookie{Name: identity.CookieName, Value: boss.cookie}) //nolint:gosec // a request cookie
	ended := make(chan error, 1)
	go func() {
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		ended <- err
	}()
	until(1)
	giveUp()
	until(0) // the lock is still held: the query was cancelled, not finished
	if err := <-ended; !errors.Is(err, context.Canceled) {
		t.Errorf("the request: %v", err)
	}
}
