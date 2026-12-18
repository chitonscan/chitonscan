//go:build integration

package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/problem"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/storage"
)

// requeues is the Queue of the server under test, keeping the tasks it was asked to queue, and failing when told to.
type requeues struct {
	Queue
	got []queue.Task
	err error
}

func (q *requeues) Requeue(ctx context.Context, t queue.Task) error {
	q.got = append(q.got, t)
	if q.err != nil {
		return q.err
	}
	return q.Queue.Requeue(ctx, t)
}

// held is a held upload of the user, with the result given.
func (h *harness) held(user, group, outcome string, caution bool) string {
	h.t.Helper()
	id := h.scan(user, group, "ui", "completed")
	h.sql(fmt.Sprintf(`UPDATE scans SET outcome = '%s', caution = %v, placement = 'held', placement_reason = 'target_exists',
		target = 'mine.bin', sha256 = repeat('a', 64), completed_at = now() - interval '3 days' WHERE id = '%s'`,
		outcome, caution, id))
	return id
}

func (h *harness) placement(id string) (placement string) {
	h.t.Helper()
	h.one("SELECT placement FROM scans WHERE id = '"+id+"'", &placement)
	return placement
}

func placeTaskOf(t *testing.T, q *requeues, i int) storage.PlaceTask {
	t.Helper()
	if len(q.got) <= i || q.got[i].Kind != queue.KindPlace {
		t.Fatalf("tasks queued: %+v", q.got)
	}
	var p storage.PlaceTask
	if err := json.Unmarshal(q.got[i].Payload, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

// A held upload goes where its result would have sent it in the location the user chose; a target of delete is a
// discard; the page is told where it will land before the user confirms.
func TestPlaceHeldUploadFollowsItsResult(t *testing.T) {
	h := newHarness(t)
	g := h.group()
	me, viewer := h.as(), h.as()
	h.member(me.id, g, "submit")
	h.member(viewer.id, g, "view")
	h.snap.Locations = map[string]config.Location{
		"builds": {Name: "builds", Deliver: true, Groups: []string{g}, Unsure: "review", Infected: "quarantine"},
		"drop":   {Name: "drop", Deliver: true, Groups: []string{g}, Unsure: "delete", Infected: "delete"},
		"refs":   {Name: "refs", Reference: true, Groups: []string{g}},
	}
	q := &requeues{Queue: h.queue}
	h.deps.Queue = q
	h.srv = New(h.deps)

	type want struct {
		outcome string
		caution bool
		builds  string // where the upload goes in builds
		drop    string
	}
	for _, tc := range []want{
		{"clean", false, "builds", "drop"},
		{"pua", false, "builds", "drop"},
		{"clean", true, "review", "delete"},
		{"infected", false, "quarantine", "delete"},
		{"failed", false, "review", "delete"}, // a cancelled or lost scan
	} {
		id := h.held(me.id, g, tc.outcome, tc.caution)
		var d ScanDetail
		h.do(&me, "GET", "/ui/api/scans/"+id, nil).into(t, &d)
		got := map[string]string{}
		if d.CanAct == nil || !*d.CanAct || d.Destinations == nil {
			t.Fatalf("%s: the submitter cannot act: %+v", tc.outcome, d)
		}
		for _, dest := range *d.Destinations {
			got[dest.Storage] = dest.To
		}
		if len(got) != 2 || got["builds"] != tc.builds || got["drop"] != tc.drop {
			t.Errorf("%s caution=%v: destinations %v, want builds %q drop %q", tc.outcome, tc.caution, got, tc.builds, tc.drop)
		}
		var v ScanDetail
		h.do(&viewer, "GET", "/ui/api/scans/"+id, nil).into(t, &v)
		if v.CanAct != nil || v.Destinations != nil {
			t.Errorf("a viewer is told it can act: %+v", v)
		}

		q.got = nil
		a := h.do(&me, "POST", "/ui/api/scans/"+id+"/place", map[string]string{"storage": "builds"})
		if a.status != http.StatusAccepted {
			t.Fatalf("%s: %d %s", tc.outcome, a.status, a.body)
		}
		task := placeTaskOf(t, q, 0)
		if task.Kind != storage.PlaceDeliver || task.To != tc.builds || task.Name != "mine.bin" || !task.ByUser ||
			task.SHA256 == "" {
			t.Errorf("%s: task %+v, want a delivery to %q", tc.outcome, task, tc.builds)
		}
		var moved ScanDetail
		a.into(t, &moved)
		if moved.Scan.Placement != "pending" || h.placement(id) != "pending" {
			t.Errorf("%s: placement %q", tc.outcome, moved.Scan.Placement)
		}
	}

	// A location whose target for the result is delete is a discard.
	id := h.held(me.id, g, "infected", false)
	q.got = nil
	if a := h.do(&me, "POST", "/ui/api/scans/"+id+"/place", map[string]string{"storage": "drop"}); a.status != http.StatusAccepted {
		t.Fatalf("%d %s", a.status, a.body)
	}
	if task := placeTaskOf(t, q, 0); task.Kind != storage.PlaceDiscard {
		t.Errorf("a delete target is a discard: %+v", task)
	}
}

func TestPlaceAndDiscardRefusals(t *testing.T) {
	h := newHarness(t)
	g := h.group()
	me, viewer, other := h.as(), h.as(), h.as()
	h.member(me.id, g, "submit")
	h.member(viewer.id, g, "view")
	h.snap.Locations = map[string]config.Location{
		"builds": {Name: "builds", Deliver: true, Groups: []string{g}},
		"refs":   {Name: "refs", Reference: true, Groups: []string{g}},
		"theirs": {Name: "theirs", Deliver: true, Groups: []string{"nobody"}},
	}
	q := &requeues{Queue: h.queue}
	h.deps.Queue = q
	h.srv = New(h.deps)
	id := h.held(me.id, g, "clean", false)
	place := func(who *who, body any) answer { return h.do(who, "POST", "/ui/api/scans/"+id+"/place", body) }
	check := func(name string, a answer, status int, code string) {
		t.Helper()
		if a.status != status || a.problem(t) != code {
			t.Errorf("%s: %d %s", name, a.status, a.body)
		}
	}
	check("a viewer", place(&viewer, map[string]string{"storage": "builds"}), http.StatusForbidden, problem.PermissionInsufficient)
	check("a viewer discards", h.do(&viewer, "POST", "/ui/api/scans/"+id+"/discard", nil), http.StatusForbidden, problem.PermissionInsufficient)
	check("someone who cannot see it", place(&other, map[string]string{"storage": "builds"}), http.StatusNotFound, problem.NotFound)
	check("a location not offered", place(&me, map[string]string{"storage": "theirs"}), http.StatusForbidden, problem.StorageNotOffered)
	check("a location that takes no deliveries", place(&me, map[string]string{"storage": "refs"}), http.StatusUnprocessableEntity, problem.StorageCapability)
	check("a bad name", place(&me, map[string]string{"storage": "builds", "name": "../x"}), http.StatusBadRequest, problem.Schema)
	if len(q.got) != 0 || h.placement(id) != "held" {
		t.Errorf("a refused request acted: %+v %s", q.got, h.placement(id))
	}

	// Taken once: the second request, a move or a discard, finds it not held.
	if a := place(&me, map[string]string{"storage": "builds", "name": "sub/x.bin"}); a.status != http.StatusAccepted {
		t.Fatalf("%d %s", a.status, a.body)
	}
	if task := placeTaskOf(t, q, 0); task.Name != "sub/x.bin" {
		t.Errorf("the name asked for: %+v", task)
	}
	check("twice", place(&me, map[string]string{"storage": "builds"}), http.StatusConflict, problem.NotHeld)
	check("a discard after the move", h.do(&me, "POST", "/ui/api/scans/"+id+"/discard", nil), http.StatusConflict, problem.NotHeld)
	done := h.scan(me.id, g, "ui", "completed") // placement none: not held
	check("a scan that is not held", h.do(&me, "POST", "/ui/api/scans/"+done+"/place", map[string]string{"storage": "builds"}),
		http.StatusConflict, problem.NotHeld)
	if len(q.got) != 1 {
		t.Errorf("tasks queued: %+v", q.got)
	}
}

// A claim that could not be followed by its task puts the upload back, so that the user can try again.
func TestPlaceThatCannotBeQueuedIsPutBack(t *testing.T) {
	h := newHarness(t)
	g := h.group()
	me := h.as()
	h.member(me.id, g, "submit")
	h.snap.Locations = map[string]config.Location{"builds": {Name: "builds", Deliver: true, Groups: []string{g}}}
	q := &requeues{Queue: h.queue, err: errors.New("valkey is down")}
	h.deps.Queue = q
	h.srv = New(h.deps)
	id := h.held(me.id, g, "clean", false)
	for _, path := range []string{"/place", "/discard"} {
		var body any
		if path == "/place" {
			body = map[string]string{"storage": "builds"}
		}
		a := h.do(&me, "POST", "/ui/api/scans/"+id+path, body)
		if a.status != http.StatusServiceUnavailable {
			t.Errorf("%s: %d %s", path, a.status, a.body)
		}
		if got := h.placement(id); got != "held" {
			t.Errorf("%s: placement %q, want held again", path, got)
		}
	}
	q.err = nil
	if a := h.do(&me, "POST", "/ui/api/scans/"+id+"/discard", nil); a.status != http.StatusAccepted {
		t.Errorf("a retry: %d %s", a.status, a.body)
	}
}

// Two requests at once: one takes the upload, the other is told it is not held.
func TestPlaceTwiceAtOnce(t *testing.T) {
	h := newHarness(t)
	g := h.group()
	me := h.as()
	h.member(me.id, g, "submit")
	h.snap.Locations = map[string]config.Location{"builds": {Name: "builds", Deliver: true, Groups: []string{g}}}
	id := h.held(me.id, g, "clean", false)
	results := make(chan int, 8)
	for range cap(results) {
		go func() {
			results <- h.do(&me, "POST", "/ui/api/scans/"+id+"/discard", nil).status
		}()
	}
	won, lost := 0, 0
	for range cap(results) {
		switch <-results {
		case http.StatusAccepted:
			won++
		case http.StatusConflict:
			lost++
		}
	}
	if won != 1 || lost != cap(results)-1 {
		t.Errorf("%d won, %d lost", won, lost)
	}
}
