//go:build integration

package web

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/problem"
	"github.com/chitonscan/chitonscan/internal/records"
	"github.com/chitonscan/chitonscan/internal/storage"
)

// placed is a completed scan of the user whose upload was placed in the builds location's quarantine.
func (h *harness) placed(user, outcome, placement string) string {
	h.t.Helper()
	id := h.scan(user, "", "ui", "completed")
	h.sql(fmt.Sprintf(`UPDATE scans SET outcome = '%s', placement = '%s', storage = 'builds', placed_to = 'builds',
		stored_at = '{"path":"/quarantine","name":"f.txt"}', sha256 = repeat('b', 64), completed_at = now()
		WHERE id = '%s'`, outcome, placement, id))
	return id
}

// An administrator corrects a completed scan: the result stays, the correction is beside it and audited, and the file
// is moved where the new result goes.
func TestAdministratorCorrects(t *testing.T) {
	h := newHarness(t)
	boss, me := h.admin(), h.as()
	builds := moveLocation("builds", "")
	builds.Infected = config.Setting{To: &config.Storage{Path: "/quarantine"}}
	h.snap.Locations = map[string]config.Location{"builds": builds}
	q := &requeues{Queue: h.queue}
	h.deps.Queue = q
	h.srv = New(h.deps)
	id := h.placed(me.id, "infected", "done")
	correct := func(as *who, body any) answer { return h.do(as, "POST", "/ui/api/scans/"+id+"/correct", body) }

	for name, c := range map[string]struct {
		as     *who
		body   any
		status int
		code   string
	}{
		"its submitter": {&me, map[string]string{"result": "clean"}, http.StatusForbidden, problem.PermissionInsufficient},
		"no result":     {&boss, map[string]string{"result": "rejected"}, http.StatusBadRequest, problem.Schema},
		"a long note": {&boss, map[string]string{"result": "clean", "note": strings.Repeat("é", 1001)},
			http.StatusBadRequest, problem.Schema},
	} {
		if a := correct(c.as, c.body); a.status != c.status || a.problem(t) != c.code {
			t.Errorf("%s: %d %s", name, a.status, a.body)
		}
	}
	if rows := h.auditOf(id); len(rows) != 0 || len(q.got) != 0 {
		t.Fatalf("a refused request acted: %v %+v", rows, q.got)
	}

	a := correct(&boss, map[string]string{"result": "clean", "note": "a test file"})
	if a.status != http.StatusAccepted {
		t.Fatalf("%d %s", a.status, a.body)
	}
	var d ScanDetail
	a.into(t, &d)
	if d.CorrectedTo == nil || *d.CorrectedTo != "clean" || d.Correction == nil || d.Correction.Note == nil ||
		*d.Correction.Note != "a test file" || d.Scan.Outcome == nil || *d.Scan.Outcome != "infected" {
		t.Errorf("the answer: %s", a.body)
	}
	task := placeTaskOf(t, q, 0)
	if task.Kind != storage.PlaceMove || task.Change != records.ChangeCorrect || task.To.Path != "/clean" ||
		task.At.Path != "/quarantine" || task.Name != id || h.placement(id) != "pending" {
		t.Errorf("task %+v, placement %s", task, h.placement(id))
	}
	if rows := h.auditOf(id); len(rows) != 1 || !strings.HasPrefix(rows[0], "scan.correct "+boss.id) {
		t.Errorf("audit %v", rows)
	}
	if n := h.count("SELECT count(*) FROM scan_events WHERE event = 'corrected' AND scan_id = '" + id + "'"); n != 1 {
		t.Errorf("%d timeline entries", n)
	}

	// While it is being placed, neither a correction nor a delete acts.
	if a := correct(&boss, map[string]string{"result": "infected"}); a.status != http.StatusConflict ||
		a.problem(t) != problem.PlacementPending {
		t.Errorf("while placing: %d %s", a.status, a.body)
	}
	running := h.scan(me.id, "", "ui", "running")
	if a := h.do(&boss, "POST", "/ui/api/scans/"+running+"/correct", map[string]string{"result": "clean"}); a.status !=
		http.StatusConflict || a.problem(t) != problem.NotCompleted {
		t.Errorf("not completed: %d %s", a.status, a.body)
	}

	// A task that cannot be queued, or a location that is gone, leaves the correction standing.
	q.err = errors.New("down")
	for name, change := range map[string]func(){"no queue": func() {}, "no location": func() { h.snap.Locations = nil }} {
		h.sql("UPDATE scans SET placement = 'done', placement_change = NULL, placement_reason = NULL WHERE id = '" + id + "'")
		change()
		if a := correct(&boss, map[string]string{"result": "clean"}); a.status != http.StatusAccepted {
			t.Fatalf("%s: %d %s", name, a.status, a.body)
		}
		if n := h.count(`SELECT count(*) FROM scans WHERE placement = 'done' AND placement_reason = 'storage_unavailable'
			AND corrected_to = 'clean' AND id = '` + id + "'"); n != 1 {
			t.Errorf("%s: placement %s", name, h.placement(id))
		}
	}
}

func TestAdministratorDeletes(t *testing.T) {
	h := newHarness(t)
	boss, me := h.admin(), h.as()
	q := &requeues{Queue: h.queue}
	h.deps.Queue = q
	h.srv = New(h.deps)
	id := h.placed(me.id, "infected", "done")
	del := func(as *who, id string) answer { return h.do(as, "POST", "/ui/api/scans/"+id+"/delete", nil) }

	if a := del(&me, id); a.status != http.StatusForbidden || a.problem(t) != problem.PermissionInsufficient {
		t.Errorf("its submitter: %d %s", a.status, a.body)
	}
	none := h.scan(me.id, "", "ui", "completed")
	if a := del(&boss, none); a.status != http.StatusConflict || a.problem(t) != problem.NotPlaced {
		t.Errorf("no upload: %d %s", a.status, a.body)
	}
	if a := del(&boss, id); a.status != http.StatusAccepted {
		t.Fatalf("%d %s", a.status, a.body)
	}
	task := placeTaskOf(t, q, 0)
	if task.Kind != storage.PlaceDelete || task.Change != records.ChangeDelete || task.At.Name != "f.txt" ||
		h.placement(id) != "pending" {
		t.Errorf("task %+v, placement %s", task, h.placement(id))
	}
	if rows := h.auditOf(id); len(rows) != 1 || !strings.HasPrefix(rows[0], "scan.delete "+boss.id) {
		t.Errorf("audit %v", rows)
	}

	// A task that cannot be queued leaves the file, and says so.
	q.err = errors.New("down")
	other := h.placed(me.id, "infected", "done")
	if a := del(&boss, other); a.status != http.StatusServiceUnavailable || h.placement(other) != "done" {
		t.Errorf("no queue: %d %s, placement %s", a.status, a.body, h.placement(other))
	}
}

// An administrator's detail says what each correction would do to the file, as the task that is then queued does it, and
// only an administrator is told.
func TestFileActions(t *testing.T) {
	h := newHarness(t)
	boss, me := h.admin(), h.as()
	h.snap.Locations = map[string]config.Location{"builds": moveLocation("builds", ""), "tagged": tagLocation("tagged", "")}
	q := &requeues{Queue: h.queue}
	h.deps.Queue = q
	h.srv = New(h.deps)

	detail := func(as *who, id string) ScanDetail {
		t.Helper()
		a := h.do(as, "GET", "/ui/api/scans/"+id, nil)
		if a.status != http.StatusOK {
			t.Fatalf("%d %s", a.status, a.body)
		}
		var d ScanDetail
		a.into(t, &d)
		return d
	}
	words := func(f *FileActions) string {
		if f == nil {
			return "nothing"
		}
		out := []string{}
		for _, a := range []FileAction{f.Clean, f.Pua, f.Infected, f.Unsure} {
			out = append(out, strings.TrimSpace(string(a.Action)+" "+deref(a.To)))
		}
		return fmt.Sprintf("%s delete=%t shared=%t", strings.Join(out, ", "), f.Delete, f.Shared)
	}
	place := func(location, at string) string {
		id := h.placed(me.id, "infected", "done")
		h.sql(fmt.Sprintf(`UPDATE scans SET storage = '%s', stored_at = jsonb_set('%s'::jsonb, '{name}', to_jsonb(id::text)),
			sha256 = encode(sha256(id::text::bytea), 'hex') WHERE id = '%s'`, location, at, id))
		return id
	}

	moved := place("builds", `{"path":"/quarantine"}`)
	tagged := place("tagged", `{"url":"https://s3.example/tagged"}`)
	for name, c := range map[string]struct{ id, want string }{
		"moved": {moved, "move /clean, move /clean, delete, move /review delete=true shared=false"},
		"already where unsure goes": {place("builds", `{"path":"/review"}`),
			"move /clean, move /clean, delete, keep delete=true shared=false"},
		"tagged":            {tagged, "retag, retag, delete, retag delete=true shared=false"},
		"moved to a volume": {place("tagged", `{"path":"/elsewhere"}`), "stays, stays, delete, stays delete=true shared=false"},
		"its location gone": {place("gone", `{"path":"/quarantine"}`), "stays, stays, stays, stays delete=true shared=false"},
	} {
		if got := words(detail(&boss, c.id).FileActions); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
	discarded := place("builds", `{"path":"/quarantine"}`)
	h.sql("UPDATE scans SET placement = 'discarded', stored_at = NULL WHERE id = '" + discarded + "'")
	if got := words(detail(&boss, discarded).FileActions); got != "none, none, none, none delete=false shared=false" {
		t.Errorf("no file: %s", got)
	}

	// Another scan of the content that names the same file.
	other := h.placed(me.id, "infected", "done")
	h.sql(fmt.Sprintf(`UPDATE scans SET (stored_at, sha256) = (SELECT stored_at, sha256 FROM scans WHERE id = '%s')
		WHERE id = '%s'`, moved, other))
	if d := detail(&boss, moved); d.FileActions == nil || !d.FileActions.Shared {
		t.Errorf("a shared file: %s", words(d.FileActions))
	}

	if d := detail(&me, moved); d.FileActions != nil || d.Released != nil {
		t.Errorf("the submitter is told %s", words(d.FileActions))
	}
	for _, placement := range []string{"pending", "held"} {
		id := h.placed(me.id, "infected", placement)
		if d := detail(&boss, id); d.FileActions != nil {
			t.Errorf("%s: %s", placement, words(d.FileActions))
		}
	}

	// What the page was told is what is queued, for each result.
	for _, id := range []string{moved, tagged} {
		told := detail(&boss, id).FileActions
		for result, a := range map[string]FileAction{"clean": told.Clean, "pua": told.Pua, "infected": told.Infected,
			"unsure": told.Unsure} {
			h.sql("UPDATE scans SET placement = 'done', placement_change = NULL WHERE id = '" + id + "'")
			if got := h.do(&boss, "POST", "/ui/api/scans/"+id+"/correct", map[string]string{"result": result}); got.status !=
				http.StatusAccepted {
				t.Fatalf("%d %s", got.status, got.body)
			}
			task := placeTaskOf(t, q, len(q.got)-1)
			kind := map[string]string{"retag": storage.PlaceTag, "move": storage.PlaceMove,
				"delete": storage.PlaceDelete}[string(a.Action)]
			if task.Kind != kind || task.To.Path != deref(a.To) {
				t.Errorf("%s: told %s %s, queued %+v", result, a.Action, deref(a.To), task)
			}
		}
	}

	// A release records the content, and the page says so.
	released := place("builds", `{"path":"/quarantine"}`)
	if d := detail(&boss, released); d.Released != nil {
		t.Error("released before any correction")
	}
	h.sql("INSERT INTO scan_findings (scan_id, n, signature, kind, severity) VALUES ('" + released +
		"', 0, 'Eicar-Test', 'malware', 'critical')")
	h.do(&boss, "POST", "/ui/api/scans/"+released+"/correct", map[string]string{"result": "clean"})
	h.sql("UPDATE scans SET placement = 'done', placement_change = NULL WHERE id = '" + released + "'")
	if d := detail(&boss, released); d.Released == nil || !*d.Released {
		t.Error("a released content is not said to be")
	}
}

// The list carries a correction, is filtered by the result it shows, and by storage.
func TestListOfCorrectedScans(t *testing.T) {
	h := newHarness(t)
	boss, me := h.admin(), h.as()
	released := h.placed(me.id, "infected", "done")
	h.sql("UPDATE scans SET corrected_to = 'unsure', storage = 'other' WHERE id = '" + released + "'")
	infected := h.placed(me.id, "infected", "done")
	list := func(query string) []string {
		t.Helper()
		a := h.do(&boss, "GET", "/ui/api/scans"+query, nil)
		if a.status != http.StatusOK {
			t.Fatalf("%s: %d %s", query, a.status, a.body)
		}
		var l ScanList
		a.into(t, &l)
		var out []string
		for _, s := range l.Items {
			out = append(out, s.Id+" "+deref(s.CorrectedTo))
		}
		return out
	}
	for query, want := range map[string][]string{
		"?outcome=clean":    {released + " unsure"},
		"?outcome=infected": {infected + " "},
		"?storage=other":    {released + " unsure"},
		"?storage=builds":   {infected + " "},
		"?storage=none":     nil,
	} {
		if got := list(query); !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", query, got, want)
		}
	}
	if a := h.do(&boss, "GET", "/ui/api/scans?storage=%00", nil); a.status != http.StatusBadRequest {
		t.Errorf("a NUL: %d %s", a.status, a.body)
	}
}
