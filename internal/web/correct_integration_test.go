//go:build integration

package web

import (
	"errors"
	"fmt"
	"net/http"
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
