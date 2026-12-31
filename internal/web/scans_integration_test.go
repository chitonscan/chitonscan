//go:build integration

package web

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/chitonscan/chitonscan/internal/problem"
	"github.com/chitonscan/chitonscan/internal/queue"
)

func (h *harness) reserve(scanID, owner string) {
	h.t.Helper()
	err := h.queue.Reserve(h.t.Context(), queue.Reservation{ScanID: scanID, Owner: owner, QueueLimit: 1000, OwnerShare: 100,
		Record: queue.Job{Via: "ui", Submitter: "someone"}})
	if err != nil {
		h.t.Fatal(err)
	}
}

func ids(l ScanList) []string {
	var out []string
	for _, s := range l.Items {
		out = append(out, s.Id)
	}
	return out
}

// A list holds the user's own scans and the scans of the groups where they may view, and nobody else's; a page ends
// with a cursor to the next, and the filters narrow it.
func TestScanList(t *testing.T) {
	h := newHarness(t)
	me, other := h.as(), h.as()
	viewing, submitting, foreign := h.group(), h.group(), h.group()
	h.member(me.id, viewing, "view")
	h.member(me.id, submitting, "submit")
	h.member(other.id, foreign, "view")

	own := h.scan(me.id, "", "ui", "received")
	inViewing := h.scan(other.id, viewing, "api", "running")
	inSubmitting := h.scan(other.id, submitting, "api", "running")
	_ = h.scan(other.id, foreign, "api", "running")
	_ = h.scan(other.id, "", "ui", "received")
	h.sql(fmt.Sprintf("UPDATE scans SET state = 'completed', outcome = 'infected', completed_at = now() WHERE id = '%s'", inViewing))

	var list ScanList
	a := h.do(&me, "GET", "/ui/api/scans", nil)
	if a.status != http.StatusOK {
		t.Fatalf("%d %s", a.status, a.body)
	}
	a.into(t, &list)
	got, want := ids(list), []string{own, inViewing, inSubmitting}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) || list.Next != nil {
		t.Errorf("scans %v next %v, want %v", got, list.Next, want)
	}

	// Paging, newest first, with no row twice or missing.
	var seen []string
	next := ""
	for range 5 {
		q := "?limit=1"
		if next != "" {
			q += "&before=" + url.QueryEscape(next)
		}
		var page ScanList
		h.do(&me, "GET", "/ui/api/scans"+q, nil).into(t, &page)
		seen = append(seen, ids(page)...)
		if page.Next == nil {
			break
		}
		next = *page.Next
	}
	slices.Sort(seen)
	if !slices.Equal(seen, want) {
		t.Errorf("pages saw %v, want %v", seen, want)
	}
	// Filters.
	h.do(&me, "GET", "/ui/api/scans?outcome=infected", nil).into(t, &list)
	if !slices.Equal(ids(list), []string{inViewing}) {
		t.Errorf("by outcome %v", ids(list))
	}
	h.do(&me, "GET", "/ui/api/scans?group="+submitting, nil).into(t, &list)
	if !slices.Equal(ids(list), []string{inSubmitting}) {
		t.Errorf("by group %v", ids(list))
	}
	h.do(&me, "GET", "/ui/api/scans?group="+foreign, nil).into(t, &list)
	if len(list.Items) != 0 {
		t.Errorf("by a group of another's: %v", ids(list))
	}
	for _, bad := range []string{"limit=0", "limit=201", "limit=x", "before=zzz", "before=" + url.QueryEscape("AAAA")} {
		if a := h.do(&me, "GET", "/ui/api/scans?"+bad, nil); a.status != http.StatusBadRequest || a.problem(t) != problem.Schema {
			t.Errorf("%s: %d %s", bad, a.status, a.body)
		}
	}
	// A removed membership takes the group's scans from the next list.
	h.sql(fmt.Sprintf("DELETE FROM memberships WHERE user_id = '%s' AND group_id = '%s'", me.id, viewing))
	h.do(&me, "GET", "/ui/api/scans", nil).into(t, &list)
	if slices.Contains(ids(list), inViewing) {
		t.Error("a scan of a group the user left is listed")
	}
}

// What a scan belongs to is in the list and the detail, as text; the search finds a scan by it, takes %, _ and \\ as
// text, is refused beyond 100 characters, and shows nobody another's scans.
func TestScanMetadata(t *testing.T) {
	h := newHarness(t)
	me, other := h.as(), h.as()
	with := h.scan(me.id, "", "api", "completed")
	without := h.scan(me.id, "", "api", "completed")
	percent := h.scan(me.id, "", "api", "completed")
	theirs := h.scan(other.id, "", "api", "completed")
	h.sql(
		fmt.Sprintf(`UPDATE scans SET file_name = 'layer.tar.gz', metadata = '{"repository":"Example/App","component":"web","version":"1.4.2",
			"digest":"sha256:0123456789abcdef0123","note":"<script>alert(1)</script>"}' WHERE id = '%s'`, with),
		fmt.Sprintf(`UPDATE scans SET file_name = 'plain.bin' WHERE id = '%s'`, without),
		fmt.Sprintf(`UPDATE scans SET file_name = 'a.bin', metadata = '{"version":"100%%_x\\y"}' WHERE id = '%s'`, percent),
		fmt.Sprintf(`UPDATE scans SET file_name = 'layer.tar.gz', metadata = '{"repository":"example/app"}' WHERE id = '%s'`, theirs))

	var list ScanList
	h.do(&me, "GET", "/ui/api/scans", nil).into(t, &list)
	for _, s := range list.Items {
		switch s.Id {
		case with:
			if s.Metadata == nil || (*s.Metadata)["repository"] != "Example/App" || len(*s.Metadata) != 4 || (*s.Metadata)["note"] != "" {
				t.Errorf("the list has %v: want the four keys it shows", s.Metadata)
			}
		case without, percent:
			if s.Id == without && s.Metadata != nil {
				t.Errorf("a scan with none has %v", s.Metadata)
			}
		}
	}
	var d ScanDetail
	h.do(&me, "GET", "/ui/api/scans/"+with, nil).into(t, &d)
	if d.Scan.Metadata == nil || (*d.Scan.Metadata)["digest"] != "sha256:0123456789abcdef0123" ||
		(*d.Scan.Metadata)["note"] != "<script>alert(1)</script>" || len(*d.Scan.Metadata) != 5 {
		t.Errorf("the detail has %v", d.Scan.Metadata)
	}

	found := func(q string, want ...string) {
		t.Helper()
		a := h.do(&me, "GET", "/ui/api/scans?q="+url.QueryEscape(q), nil)
		if a.status != http.StatusOK {
			t.Fatalf("q=%q: %d %s", q, a.status, a.body)
		}
		var l ScanList
		a.into(t, &l)
		got := ids(l)
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("q=%q: %v, want %v", q, got, want)
		}
	}
	found("layer", with)       // the file name; the other user's scan of that name is not shown
	found("EXAMPLE/app", with) // the repository, in any case
	found("WEB", with)         // the component
	found("1.4", with)         // the version
	found("0123456789abcdef")  // the digest is not searched
	found("script")            // nor any other key
	found("%", percent)        // % is text
	found("_x", percent)       // _ is text
	found("\\", percent)       // \ is text
	found("", with, without, percent)
	found(strings.Repeat("q", 100)) // at the limit
	_ = theirs
	for _, bad := range []string{strings.Repeat("q", 101), strings.Repeat("é", 101), "a\x00b"} {
		if a := h.do(&me, "GET", "/ui/api/scans?q="+url.QueryEscape(bad), nil); a.status != http.StatusBadRequest || a.problem(t) != problem.Schema {
			t.Errorf("q %q: %d %s", bad[:min(len(bad), 12)], a.status, a.body)
		}
	}
}

// A scan is shown to the one who may see it, with its findings and its timeline; to anyone else it does not exist.
func TestScanDetail(t *testing.T) {
	h := newHarness(t)
	me, viewer, stranger := h.as(), h.as(), h.as()
	group := h.group()
	h.member(viewer.id, group, "view")
	id := h.scan(me.id, group, "ui", "completed")
	h.sql(fmt.Sprintf(`UPDATE scans SET outcome = 'infected', completed_at = now(), sha256 = repeat('a', 64), mode = 'whole',
			coverage = 'full', signature_version = 'daily-1', caution = true, caution_reasons = '{mismatch}' WHERE id = '%s'`, id),
		fmt.Sprintf(`INSERT INTO scan_findings (scan_id, n, signature, kind, severity, location)
			VALUES ('%s', 1, 'Eicar-Signature', 'malware', 'critical', '{a.zip,e.txt}')`, id),
		fmt.Sprintf(`INSERT INTO scan_events (scan_id, at, event, detail) VALUES ('%s', now() - interval '1 minute', 'scan.received', '{}'),
			('%s', now(), 'scan.done', '{"n": 2}')`, id, id))

	for name, who := range map[string]who{"submitter": me, "viewer": viewer} {
		var d ScanDetail
		a := h.do(&who, "GET", "/ui/api/scans/"+id, nil)
		if a.status != http.StatusOK {
			t.Fatalf("%s: %d %s", name, a.status, a.body)
		}
		a.into(t, &d)
		if d.Scan.Id != id || *d.Scan.Outcome != "infected" || len(d.Findings) != 1 || d.Findings[0].Signature != "Eicar-Signature" ||
			len(d.Findings[0].Location) != 2 || len(d.Timeline) != 2 || d.Timeline[0].Event != "scan.received" ||
			d.Timeline[1].Event != "scan.done" || d.Sha256 == nil || len(*d.Sha256) != 64 {
			t.Errorf("%s: %s", name, a.body)
		}
		if d.CanCancel == nil || *d.CanCancel {
			t.Errorf("%s: a completed scan can be cancelled: %s", name, a.body)
		}
		if d.Cautions != nil { // made before cautions were recorded
			t.Errorf("%s: cautions of a scan that has none: %s", name, a.body)
		}
	}

	h.sql(fmt.Sprintf(`UPDATE scans SET cautions = '{"total": 101, "items": [
		{"reason": "type_unknown", "location": ["a.zip", "e.bin"], "entropy": 7.9, "threshold": 7},
		{"reason": "polyglot", "magic": "pdf", "found": "zip", "offset": 4}]}' WHERE id = '%s'`, id))
	var with ScanDetail
	a := h.do(&me, "GET", "/ui/api/scans/"+id, nil)
	a.into(t, &with)
	if c := with.Cautions; c == nil || c.Total != 101 || len(c.Items) != 2 || len(c.Items[0].Location) != 2 ||
		*c.Items[0].Entropy != 7.9 || c.Items[1].Location == nil || *c.Items[1].Offset != 4 {
		t.Errorf("cautions: %s", a.body)
	}
	for name, a := range map[string]answer{
		"a stranger":   h.do(&stranger, "GET", "/ui/api/scans/"+id, nil),
		"unknown":      h.do(&me, "GET", "/ui/api/scans/"+anID, nil),
		"not an id":    h.do(&me, "GET", "/ui/api/scans/x", nil),
		"stranger/can": h.do(&stranger, "POST", "/ui/api/scans/"+id+"/cancel", nil),
	} {
		if a.status != http.StatusNotFound || a.problem(t) != problem.NotFound {
			t.Errorf("%s: %d %s", name, a.status, a.body)
		}
	}
}

// Cancelling: the submitter's own scan, on the same path as /v1; a viewer may not, and a scan that is done cannot be.
func TestScanCancel(t *testing.T) {
	h := newHarness(t)
	me, viewer := h.as(), h.as()
	group := h.group()
	h.member(me.id, group, "submit")
	h.member(viewer.id, group, "view")

	id := h.scan(me.id, group, "ui", "running")
	h.reserve(id, group)
	var d ScanDetail
	h.do(&me, "GET", "/ui/api/scans/"+id, nil).into(t, &d)
	if d.CanCancel == nil || !*d.CanCancel {
		t.Errorf("the submitter cannot cancel: %+v", d.CanCancel)
	}
	h.do(&viewer, "GET", "/ui/api/scans/"+id, nil).into(t, &d)
	if d.CanCancel == nil || *d.CanCancel {
		t.Errorf("a viewer can cancel: %+v", d.CanCancel)
	}
	if a := h.do(&viewer, "POST", "/ui/api/scans/"+id+"/cancel", nil); a.status != http.StatusForbidden || a.problem(t) != problem.PermissionInsufficient {
		t.Errorf("a viewer: %d %s", a.status, a.body)
	}
	if j, _ := h.queue.Job(t.Context(), id); j.Outcome != "" {
		t.Errorf("a refused cancel decided the scan: %+v", j)
	}
	if a := h.do(&me, "POST", "/ui/api/scans/"+id+"/cancel", nil); a.status != http.StatusAccepted {
		t.Fatalf("the submitter: %d %s", a.status, a.body)
	}
	if j, err := h.queue.Job(t.Context(), id); err != nil || j.Outcome != queue.OutcomeFailed || j.Reason != queue.ReasonCancelled {
		t.Errorf("job %+v, %v", j, err)
	}
	if a := h.do(&me, "POST", "/ui/api/scans/"+id+"/cancel", nil); a.status != http.StatusConflict || a.problem(t) != problem.AlreadyCompleted {
		t.Errorf("twice: %d %s", a.status, a.body)
	}
	done := h.scan(me.id, group, "ui", "completed")
	h.reserve(done, group) // a job that is not decided: only the row says it is done
	if a := h.do(&me, "POST", "/ui/api/scans/"+done+"/cancel", nil); a.status != http.StatusConflict || a.problem(t) != problem.AlreadyCompleted {
		t.Errorf("a completed scan: %d %s", a.status, a.body)
	}
	if j, _ := h.queue.Job(t.Context(), done); j.Outcome != "" {
		t.Errorf("the cancel of a completed scan reached the queue: %+v", j)
	}
}

// A scan waiting for its archive password says so in the list and the detail, from its job record: the row says
// running. A scan that is completed, or has no record, is what its row says.
func TestScanAwaitingAPassword(t *testing.T) {
	h := newHarness(t)
	me := h.as()
	group := h.group()
	h.member(me.id, group, "submit")

	waiting := h.scan(me.id, group, "ui", "running")
	h.reserve(waiting, group)
	active := h.scan(me.id, group, "ui", "running")
	h.reserve(active, group)
	for _, id := range []string{waiting, active} {
		err := h.queue.SetPhase(t.Context(), id, queue.PhaseChange{From: queue.PhaseReserved, To: queue.PhaseActive,
			Set: queue.Job{Stage: queue.StagePrepare, Task: queue.KindPrepare}})
		if err != nil {
			t.Fatal(err)
		}
	}
	err := h.queue.SetPhase(t.Context(), waiting, queue.PhaseChange{From: queue.PhaseActive, To: queue.PhaseAwaitingPassword,
		Set: queue.Job{WaitUntil: 99}})
	if err != nil {
		t.Fatal(err)
	}
	unrecorded := h.scan(me.id, group, "ui", "received")
	// A completed row whose job record still says it waits is what its row says.
	done := h.scan(me.id, group, "ui", "completed")
	h.reserve(done, group)
	for _, move := range []queue.PhaseChange{
		{From: queue.PhaseReserved, To: queue.PhaseActive, Set: queue.Job{Stage: queue.StagePrepare, Task: queue.KindPrepare}},
		{From: queue.PhaseActive, To: queue.PhaseAwaitingPassword, Set: queue.Job{WaitUntil: 99}},
	} {
		if err := h.queue.SetPhase(t.Context(), done, move); err != nil {
			t.Fatal(err)
		}
	}

	var list ScanList
	h.do(&me, "GET", "/ui/api/scans", nil).into(t, &list)
	got := map[string]ScanState{}
	for _, s := range list.Items {
		got[s.Id] = s.State
	}
	want := map[string]ScanState{waiting: "awaiting_password", active: Running, unrecorded: Received, done: Completed}
	if len(got) != len(want) {
		t.Errorf("list %v", got)
	}
	for id, state := range want {
		if got[id] != state {
			t.Errorf("list: %s is %q, want %q", id, got[id], state)
		}
	}
	var d ScanDetail
	h.do(&me, "GET", "/ui/api/scans/"+waiting, nil).into(t, &d)
	if d.Scan.State != "awaiting_password" || d.CanCancel == nil || !*d.CanCancel {
		t.Errorf("detail: %q, can cancel %v", d.Scan.State, d.CanCancel)
	}
	h.do(&me, "GET", "/ui/api/scans/"+active, nil).into(t, &d)
	if d.Scan.State != Running {
		t.Errorf("detail of a running scan: %q", d.Scan.State)
	}

	// The row is what /v1 says, and what the wait ends with.
	if a := h.do(&me, "POST", "/ui/api/scans/"+waiting+"/cancel", nil); a.status != http.StatusAccepted {
		t.Errorf("cancel in the wait: %d %s", a.status, a.body)
	}
	if j, _ := h.queue.Job(t.Context(), waiting); j.Outcome != queue.OutcomeFailed || j.Reason != queue.ReasonCancelled {
		t.Errorf("job %+v", j)
	}
}

func TestScanProgress(t *testing.T) {
	h := newHarness(t)
	me := h.as()
	group := h.group()
	h.member(me.id, group, "submit")

	parted := h.scan(me.id, group, "api", "running")
	h.reserve(parted, group)
	err := h.queue.SetPhase(t.Context(), parted, queue.PhaseChange{From: queue.PhaseReserved, To: queue.PhaseActive,
		Set: queue.Job{Stage: queue.StageParts, Task: queue.KindScan}})
	if err != nil {
		t.Fatal(err)
	}
	// Three parts queued, one with a result, as queue's scripts keep them.
	if err := h.vk.HSet(t.Context(), "chiton:part:"+parted+":made", "0", "", "1", "", "2", "").Err(); err != nil {
		t.Fatal(err)
	}
	if err := h.vk.HSet(t.Context(), "chiton:part:"+parted, "done", 1).Err(); err != nil {
		t.Fatal(err)
	}
	whole := h.scan(me.id, group, "api", "running")
	h.reserve(whole, group)
	err = h.queue.SetPhase(t.Context(), whole, queue.PhaseChange{From: queue.PhaseReserved, To: queue.PhaseActive,
		Set: queue.Job{Stage: queue.StagePrepare, Task: queue.KindPrepare}})
	if err != nil {
		t.Fatal(err)
	}
	unrecorded := h.scan(me.id, group, "api", "received")
	done := h.scan(me.id, group, "api", "completed")

	var list ScanList
	h.do(&me, "GET", "/ui/api/scans", nil).into(t, &list)
	got := map[string]Scan{}
	for _, s := range list.Items {
		got[s.Id] = s
	}
	if s := got[parted]; s.Stage == nil || *s.Stage != queue.StageParts || s.Part == nil || *s.Part != (PartProgress{Done: 1, Total: 3}) {
		t.Errorf("a scan in parts: %+v", s)
	}
	if s := got[whole]; s.Stage == nil || *s.Stage != queue.StagePrepare || s.Part != nil {
		t.Errorf("a scan with no parts yet: %+v", s)
	}
	for _, id := range []string{unrecorded, done} {
		if s := got[id]; s.Stage != nil || s.Part != nil {
			t.Errorf("%s has progress: %+v", id, s)
		}
	}
	var d ScanDetail
	h.do(&me, "GET", "/ui/api/scans/"+parted, nil).into(t, &d)
	if d.Scan.Part == nil || *d.Scan.Part != (PartProgress{Done: 1, Total: 3}) {
		t.Errorf("detail: %+v", d.Scan)
	}
}

func TestSignInOptions(t *testing.T) {
	h := newHarness(t)
	var got AuthOptions
	if a := h.do(nil, "GET", "/auth/options", nil); a.status != http.StatusOK || a.header.Get("Cache-Control") != "no-store" {
		t.Errorf("options: %d, %v", a.status, a.header)
	} else {
		a.into(t, &got)
	}
	if got.Oidc {
		t.Errorf("options %+v: no provider is configured here", got)
	}
}
