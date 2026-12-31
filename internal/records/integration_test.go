//go:build integration

package records

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/chitonscan/chitonscan/internal/db"
	"github.com/chitonscan/chitonscan/internal/db/dbtest"
)

// env is a migrated database with a Store for each role that uses the scan rows.
type env struct {
	name                 string
	ingress, worker, web *Store
}

func newEnv(t *testing.T) *env {
	t.Helper()
	name := dbtest.Migrated(t)
	return &env{
		name:    name,
		ingress: New(dbtest.Open(t, "chitond_ingress", name)),
		worker:  New(dbtest.Open(t, "chitond_worker", name)),
		web:     New(dbtest.Open(t, "chitond_web", name)),
	}
}

func (e *env) sql(t *testing.T, stmts ...string) { t.Helper(); dbtest.AdminExec(t, e.name, stmts...) }

// count is a number from a query, as the superuser.
func (e *env) count(t *testing.T, query string) int {
	t.Helper()
	conn, err := pgx.Connect(t.Context(), dbtest.ConnString(t, "postgres", e.name))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(t.Context()) }()
	var n int
	if err := conn.QueryRow(t.Context(), query).Scan(&n); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return n
}

func newID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func now() time.Time { return time.Now().UTC().Truncate(time.Microsecond) }

func ptr[T any](v T) *T { return &v }

func str(p *string) string {
	if p == nil {
		return "<NULL>"
	}
	return *p
}

func (e *env) user(t *testing.T, name string) string {
	t.Helper()
	id := newID()
	e.sql(t, fmt.Sprintf("INSERT INTO users (id, username, display_name) VALUES ('%s', '%s', '%s')", id, name, name))
	return id
}

func (e *env) group(t *testing.T, name string, retired bool) string {
	t.Helper()
	id := newID()
	deleted := "NULL"
	if retired {
		deleted = "now()"
	}
	e.sql(t, fmt.Sprintf("INSERT INTO groups (id, name, deleted_at) VALUES ('%s', '%s', %s)", id, name, deleted))
	return id
}

func admitted(user, group *string, at time.Time) *Scan {
	return &Scan{ID: newID(), Via: "api", Submitter: "alice", UserID: user, GroupID: group, ReceivedAt: at}
}

// TestLifecycle follows a scan from admission to a delivered callback, as the roles that make each call.
func TestLifecycle(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	user, group := e.user(t, "alice"), e.group(t, "team", false)
	sc := admitted(&user, &group, now())
	sc.CallerJobID, sc.FileName = ptr("job-7"), ptr("report.pdf")

	if err := e.ingress.Insert(ctx, sc); err != nil {
		t.Fatal(err)
	}
	got, err := e.ingress.Get(ctx, sc.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != "received" || got.Via != "api" || got.Submitter != "alice" || str(got.UserID) != user ||
		str(got.GroupID) != group || str(got.CallerJobID) != "job-7" || str(got.FileName) != "report.pdf" ||
		!got.ReceivedAt.Equal(sc.ReceivedAt) || got.Placement != "none" || got.Caution || len(got.Findings) != 0 {
		t.Errorf("after Insert: %+v", got)
	}
	for name, p := range map[string]*string{"outcome": got.Outcome, "reason": got.Reason, "resume": got.Resume,
		"sha256": got.SHA256, "callback_state": got.CallbackState} {
		if p != nil {
			t.Errorf("after Insert: %s = %q, want NULL", name, *p)
		}
	}
	if got.Size != nil || got.CompletedAt != nil {
		t.Errorf("after Insert: size %v, completed_at %v, want NULL", got.Size, got.CompletedAt)
	}

	if err := e.ingress.SetResume(ctx, sc.ID, "https://example.test/callback"); err != nil {
		t.Fatal(err)
	}
	if got, _ = e.ingress.Get(ctx, sc.ID); str(got.Resume) != "https://example.test/callback" || got.State != "received" {
		t.Errorf("after SetResume: resume %q, state %s", str(got.Resume), got.State)
	}
	if err := e.worker.SetRunning(ctx, sc.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ = e.worker.Get(ctx, sc.ID); got.State != "running" || got.CompletedAt != nil {
		t.Errorf("after SetRunning: state %s", got.State)
	}
	if err := e.worker.Event(ctx, sc.ID, "scan.started", map[string]any{"slot": 1}); err != nil {
		t.Fatal(err)
	}
	if err := e.worker.Event(ctx, sc.ID, "scan.note", nil); err != nil {
		t.Fatal(err)
	}

	until := now().Add(24 * time.Hour)
	received, err := e.worker.Complete(ctx, sc.ID, Completion{
		Outcome: "infected", Detail: "found in an archive", Mode: "archive", Coverage: "full",
		SignatureVersion: "daily-27480", DetectedType: "zip", Size: ptr(int64(48213377)), SHA256: strings.Repeat("ab", 32),
		Caution: true, CautionReasons: []string{"mismatch"},
		Cautions: json.RawMessage(`{"total":1,"items":[{"reason":"mismatch"}]}`),
		Findings: []Finding{
			{Signature: "Eicar-Signature", Kind: "malware", Severity: "critical", Location: []string{"a.tar.gz", "a.tar", "eicar.com"}},
			{Signature: "PUA.Tool", Kind: "pua", Severity: "medium"},
		},
		CallbackPending: true, CallbackUntil: &until,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !received.Equal(sc.ReceivedAt) {
		t.Errorf("Complete returned received_at %v, want %v", received, sc.ReceivedAt)
	}
	got, err = e.ingress.Get(ctx, sc.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != "completed" || got.CompletedAt == nil || str(got.Outcome) != "infected" || got.Reason != nil ||
		str(got.Detail) != "found in an archive" || str(got.Mode) != "archive" || str(got.Coverage) != "full" ||
		str(got.SignatureVersion) != "daily-27480" || str(got.DetectedType) != "zip" || !got.Caution ||
		!slices.Equal(got.CautionReasons, []string{"mismatch"}) {
		t.Errorf("after Complete: %+v", got)
	}
	if got.Size == nil || *got.Size != 48213377 || str(got.SHA256) != strings.Repeat("ab", 32) {
		t.Errorf("after Complete: size %v, sha256 %s", got.Size, str(got.SHA256))
	}
	if str(got.Resume) != "https://example.test/callback" || str(got.CallbackState) != "pending" ||
		got.CallbackUntil == nil || !got.CallbackUntil.Equal(until) {
		t.Errorf("after Complete with a callback pending: resume %q, state %s, until %v", str(got.Resume),
			str(got.CallbackState), got.CallbackUntil)
	}
	var cautions struct{ Total int }
	if err := json.Unmarshal(got.Cautions, &cautions); err != nil || cautions.Total != 1 {
		t.Errorf("cautions %s, %v", got.Cautions, err)
	}
	// A list does not carry them.
	listed, err := e.web.List(ctx, ListQuery{All: true, Limit: 100})
	if err != nil || len(listed) == 0 {
		t.Fatalf("list: %d rows, %v", len(listed), err)
	}
	for _, row := range listed {
		if row.Cautions != nil {
			t.Errorf("a list carries cautions: %s", row.Cautions)
		}
	}
	want := []Finding{
		{Signature: "Eicar-Signature", Kind: "malware", Severity: "critical", Location: []string{"a.tar.gz", "a.tar", "eicar.com"}},
		{Signature: "PUA.Tool", Kind: "pua", Severity: "medium", Location: []string{}},
	}
	if !reflect.DeepEqual(got.Findings, want) {
		t.Errorf("findings %+v, want %+v", got.Findings, want)
	}
	if n := e.count(t, "SELECT count(*) FROM scan_events WHERE scan_id = '"+sc.ID+"' AND detail = '{}'"); n != 1 {
		t.Errorf("%d events with the empty detail, want 1 (a nil detail is {})", n)
	}

	if err := e.worker.SetCallback(ctx, sc.ID, "delivered", nil); err != nil {
		t.Fatal(err)
	}
	got, _ = e.worker.Get(ctx, sc.ID)
	if got.Resume != nil || str(got.CallbackState) != "delivered" || got.CallbackUntil == nil || !got.CallbackUntil.Equal(until) {
		t.Errorf("after the callback was delivered: resume %s, state %s, until %v", str(got.Resume), str(got.CallbackState), got.CallbackUntil)
	}
}

func TestCompleteWithoutCallback(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	sc := admitted(nil, nil, now())
	must(t, e.ingress.Insert(ctx, sc))
	must(t, e.ingress.SetResume(ctx, sc.ID, "")) // the empty marker: a scan with no callback
	must(t, errOf(e.worker.Complete(ctx, sc.ID, Completion{Outcome: "clean", Mode: "whole"})))
	got, _ := e.worker.Get(ctx, sc.ID)
	if got.State != "completed" || got.Resume != nil || str(got.CallbackState) != "none" || got.CallbackUntil != nil {
		t.Errorf("resume %s, callback_state %s, until %v, want NULL, none, NULL", str(got.Resume), str(got.CallbackState), got.CallbackUntil)
	}
	if got.CautionReasons == nil || len(got.Findings) != 0 {
		t.Errorf("caution_reasons %v, findings %v", got.CautionReasons, got.Findings)
	}
}

// TestSizeAndHashAreIndependent: each is NULL only when it is not known.
func TestSizeAndHashAreIndependent(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	for _, tc := range []struct {
		size   *int64
		sha    string
		wantSz string
		wantH  string
	}{
		{ptr(int64(0)), "", "0", "<NULL>"}, // an empty file has a size of 0
		{nil, strings.Repeat("0", 64), "<nil>", strings.Repeat("0", 64)},
		{nil, "", "<nil>", "<NULL>"},
	} {
		sc := admitted(nil, nil, now())
		must(t, e.ingress.Insert(ctx, sc))
		must(t, errOf(e.worker.Complete(ctx, sc.ID, Completion{Outcome: "rejected", Reason: "type", Size: tc.size, SHA256: tc.sha})))
		got, _ := e.worker.Get(ctx, sc.ID)
		sz := "<nil>"
		if got.Size != nil {
			sz = fmt.Sprint(*got.Size)
		}
		if sz != tc.wantSz || str(got.SHA256) != tc.wantH {
			t.Errorf("size %v, sha %q: stored size %s, sha256 %s; want %s, %s", tc.size, tc.sha, sz, str(got.SHA256), tc.wantSz, tc.wantH)
		}
	}
}

// TestRepeats runs every write twice: the row and its findings are the same after the second.
func TestRepeats(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	sc := admitted(nil, nil, now())
	until := now().Add(time.Hour)
	steps := []struct {
		name string
		do   func() error
	}{
		{"Insert", func() error { return e.ingress.Insert(ctx, sc) }},
		{"SetResume", func() error { return e.ingress.SetResume(ctx, sc.ID, "https://example.test/cb") }},
		{"SetRunning", func() error { return e.worker.SetRunning(ctx, sc.ID) }},
		{"Complete", func() error {
			return errOf(e.worker.Complete(ctx, sc.ID, Completion{Outcome: "infected", Findings: []Finding{
				{Signature: "A", Kind: "malware", Severity: "critical"}, {Signature: "B", Kind: "pua", Severity: "medium"}},
				CallbackPending: true, CallbackUntil: &until}))
		}},
		{"SetPlacement", func() error {
			return e.worker.SetPlacement(ctx, sc.ID, Placement{State: "held", Reason: "infected", HeldUntil: &until})
		}},
		{"SetCallback", func() error { return e.worker.SetCallback(ctx, sc.ID, "failed", nil) }},
	}
	for _, st := range steps {
		must(t, st.do())
		first, err := e.worker.Get(ctx, sc.ID)
		must(t, err)
		must(t, st.do())
		second, err := e.worker.Get(ctx, sc.ID)
		must(t, err)
		if !reflect.DeepEqual(first, second) {
			t.Errorf("%s twice changed the row:\n first  %+v\n second %+v", st.name, first, second)
		}
	}
	got, _ := e.worker.Get(ctx, sc.ID)
	if got.Placement != "held" || str(got.PlacementReason) != "infected" || got.PlacedTo != nil || got.HeldUntil == nil || got.Resume != nil ||
		str(got.CallbackState) != "failed" || len(got.Findings) != 2 {
		t.Errorf("final row %+v", got)
	}

	// A step that comes after the row has moved on changes nothing.
	must(t, e.worker.SetRunning(ctx, sc.ID))
	if again, err := e.worker.Complete(ctx, sc.ID, Completion{Outcome: "clean"}); err != nil || !again.IsZero() {
		t.Errorf("Complete of a completed row: %v, %v; want the zero time, so it is not counted twice", again, err)
	}
	must(t, e.ingress.SetResume(ctx, sc.ID, "https://elsewhere.test"))
	if after, _ := e.worker.Get(ctx, sc.ID); !reflect.DeepEqual(got, after) {
		t.Errorf("steps after completion changed the row:\n before %+v\n after  %+v", got, after)
	}

	// Events are a timeline: a repeated one is another entry.
	must(t, e.worker.Event(ctx, sc.ID, "scan.note", nil))
	must(t, e.worker.Event(ctx, sc.ID, "scan.note", nil))
	if n := e.count(t, "SELECT count(*) FROM scan_events WHERE scan_id = '"+sc.ID+"'"); n != 2 {
		t.Errorf("%d events, want 2", n)
	}
}

func TestMissingRow(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	id := newID()
	for name, err := range map[string]error{
		"SetResume":    e.ingress.SetResume(ctx, id, "x"),
		"SetRunning":   e.worker.SetRunning(ctx, id),
		"Complete":     errOf(e.worker.Complete(ctx, id, Completion{Outcome: "clean"})),
		"SetPlacement": e.worker.SetPlacement(ctx, id, Placement{State: "done"}),
		"SetCallback":  e.worker.SetCallback(ctx, id, "delivered", nil),
		"Event":        e.worker.Event(ctx, id, "x", nil),
	} {
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("%s of a scan with no row: %v, want ErrNotFound", name, err)
		}
	}
	if _, err := e.ingress.Get(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get: %v, want ErrNotFound", err)
	}
	if err := e.ingress.Delete(ctx, id); err != nil {
		t.Errorf("Delete of a scan with no row: %v", err)
	}
	if n := e.count(t, "SELECT count(*) FROM scan_findings"); n != 0 {
		t.Errorf("%d findings written for no scan", n)
	}
}

func TestDeleteOnlyWhileReceived(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	received, running := admitted(nil, nil, now()), admitted(nil, nil, now())
	must(t, e.ingress.Insert(ctx, received))
	must(t, e.ingress.Insert(ctx, running))
	must(t, e.worker.SetRunning(ctx, running.ID))
	must(t, e.ingress.Delete(ctx, received.ID))
	must(t, e.ingress.Delete(ctx, running.ID))
	if _, err := e.ingress.Get(ctx, received.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("a received scan after Delete: %v", err)
	}
	if got, err := e.ingress.Get(ctx, running.ID); err != nil || got.State != "running" {
		t.Errorf("a running scan after Delete: %v, %v", got, err)
	}
}

// TestGrants: each function works as the role that calls it, and a role does not do another's work.
func TestGrants(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	sc := admitted(nil, nil, now())
	must(t, e.ingress.Insert(ctx, sc))
	must(t, e.ingress.SetResume(ctx, sc.ID, "x"))
	_, err := e.ingress.Get(ctx, sc.ID)
	must(t, err)
	_, err = e.web.Get(ctx, sc.ID)
	must(t, err)
	_, err = e.web.List(ctx, ListQuery{UserID: newID(), Limit: 10})
	must(t, err)
	must(t, e.worker.SetRunning(ctx, sc.ID))
	must(t, e.worker.Event(ctx, sc.ID, "x", nil))
	_, err = e.worker.Unfinished(ctx, now().Add(time.Hour))
	must(t, err)
	must(t, errOf(e.worker.Complete(ctx, sc.ID, Completion{Outcome: "clean"})))
	_, err = e.worker.Retain(ctx, now().Add(-time.Hour))
	must(t, err)
	// The web role reads findings and events of scans and may update the row; ingress and web may not complete.
	other := admitted(nil, nil, now())
	must(t, e.ingress.Insert(ctx, other))
	for name, err := range map[string]error{
		"ingress SetRunning": e.ingress.SetRunning(ctx, other.ID),
		"ingress Complete":   errOf(e.ingress.Complete(ctx, other.ID, Completion{Outcome: "clean"})),
		"ingress Event":      e.ingress.Event(ctx, other.ID, "x", nil),
		"web Insert":         e.web.Insert(ctx, admitted(nil, nil, now())),
		"web Complete":       errOf(e.web.Complete(ctx, other.ID, Completion{Outcome: "clean"})),
	} {
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != "42501" {
			t.Errorf("%s: %v, want permission denied", name, err)
		}
	}
}

// TestList: what each caller sees, the narrowing by group and outcome, and the pages.
func TestList(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	a, b := e.user(t, "alice"), e.user(t, "bob")
	g1, g2 := e.group(t, "one", false), e.group(t, "two", false)
	base := now().Add(-time.Hour)
	mk := func(i int, user, group *string, outcome string) *Scan {
		sc := admitted(user, group, base.Add(time.Duration(i)*time.Second))
		must(t, e.ingress.Insert(ctx, sc))
		if outcome != "" {
			must(t, errOf(e.worker.Complete(ctx, sc.ID, Completion{Outcome: outcome})))
		}
		return sc
	}
	aOwn := mk(1, &a, nil, "clean")
	aInG1 := mk(2, &a, &g1, "infected")
	bInG1 := mk(3, &b, &g1, "clean")
	noOwnerG1 := mk(4, nil, &g1, "")
	aInG2 := mk(5, &a, &g2, "clean")
	bInG2 := mk(6, &b, &g2, "clean")
	bOwn := mk(7, &b, nil, "clean")

	ids := func(scans []Scan) []string {
		out := make([]string, len(scans))
		for i, s := range scans {
			out[i] = s.ID
		}
		return out
	}
	list := func(q ListQuery) []string {
		q.Limit = 100
		got, err := e.web.List(ctx, q)
		must(t, err)
		return ids(got)
	}
	sees := func(q ListQuery, want ...*Scan) {
		t.Helper()
		var w []string
		for _, s := range want {
			w = append(w, s.ID)
		}
		if got := list(q); !slices.Equal(got, w) {
			t.Errorf("%+v:\n got  %v\n want %v", q, got, w)
		}
	}
	// Alice, a member of group one: her own scans, wherever assigned, and the group's; newest first.
	sees(ListQuery{UserID: a, GroupIDs: []string{g1}}, aInG2, noOwnerG1, bInG1, aInG1, aOwn)
	// Bob, a member of both groups.
	sees(ListQuery{UserID: b, GroupIDs: []string{g1, g2}}, bOwn, bInG2, aInG2, noOwnerG1, bInG1, aInG1)
	// With no group, only one's own.
	sees(ListQuery{UserID: a}, aInG2, aInG1, aOwn)
	// Group narrows, to a group she may view...
	sees(ListQuery{UserID: a, GroupIDs: []string{g1}, Group: g1}, noOwnerG1, bInG1, aInG1)
	// ...and a group she may not view gives nothing, though she has a scan assigned to it.
	sees(ListQuery{UserID: a, GroupIDs: []string{g1}, Group: g2})
	sees(ListQuery{UserID: a, Group: g2})
	// Outcome narrows.
	sees(ListQuery{UserID: a, GroupIDs: []string{g1}, Outcome: "infected"}, aInG1)
	// A caller with no user: the groups alone.
	sees(ListQuery{GroupIDs: []string{g2}}, bInG2, aInG2)
	// Nobody sees anything of a user and group that are not theirs.
	sees(ListQuery{UserID: newID(), GroupIDs: []string{newID()}})
}

// TestMetadata: the metadata of a scan is written with the row, read back as it was, and an empty one is NULL. A search
// matches the file name and the repository, component and version in any case, takes %, _ and \\ as text, looks at
// nothing across two of them, at nothing but the caller's own scans, and does not look at the other keys.
func TestMetadata(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	a, b := e.user(t, "alice"), e.user(t, "bob")
	base := now().Add(-time.Hour)
	mk := func(i int, user *string, name string, md map[string]string) *Scan {
		sc := admitted(user, nil, base.Add(time.Duration(i)*time.Second))
		sc.FileName, sc.Metadata = ptr(name), md
		must(t, e.ingress.Insert(ctx, sc))
		return sc
	}
	layer := mk(1, &a, "layer-0123456789ab.tar.gz", map[string]string{"repository": "Example/App", "component": "web", "version": "1.4.2",
		"digest": "sha256:feedbeef"})
	plain := mk(2, &a, "report.pdf", nil)
	empty := mk(3, &a, "empty.bin", map[string]string{})
	percent := mk(4, &a, "100%_done\\final.txt", map[string]string{"version": "100%"})
	theirs := mk(5, &b, "layer-ffffffffffff.tar.gz", map[string]string{"repository": "example/app"})

	got, err := e.web.Get(ctx, layer.ID)
	must(t, err)
	if len(got.Metadata) != 4 || got.Metadata["repository"] != "Example/App" || got.Metadata["digest"] != "sha256:feedbeef" {
		t.Errorf("read back %v", got.Metadata)
	}
	for _, sc := range []*Scan{plain, empty} {
		got, err := e.web.Get(ctx, sc.ID)
		must(t, err)
		if got.Metadata != nil {
			t.Errorf("%s has %v, want none", sc.ID, got.Metadata)
		}
	}
	if n := e.count(t, "SELECT count(*) FROM scans WHERE metadata IS NULL AND id IN ('"+plain.ID+"', '"+empty.ID+"')"); n != 2 {
		t.Errorf("scans with NULL metadata: %d, want 2: an empty object is stored as NULL", n)
	}

	found := func(search string, want ...*Scan) {
		t.Helper()
		rows, err := e.web.List(ctx, ListQuery{UserID: a, Limit: 100, Search: search})
		must(t, err)
		var w, g []string
		for _, s := range want {
			w = append(w, s.ID)
		}
		for _, s := range rows {
			g = append(g, s.ID)
		}
		if !slices.Equal(g, w) {
			t.Errorf("search %q: %v, want %v", search, g, w)
		}
	}
	found("layer-0123", layer)              // the file name
	found("LAYER-0123", layer)              // in any case
	found("example/app", layer)             // the repository, in any case
	found("WEB", layer)                     // the component
	found("1.4", layer)                     // the version
	found("feedbeef")                       // the digest is not searched
	found("sha256")                         // nor a key
	found("gzexample")                      // nothing across the file name and the repository
	found("appweb")                         // nor the repository and the component
	found("web1.4")                         // nor the component and the version
	found("100%", percent)                  // % is text
	found("%", percent)                     // as a pattern it would match every scan
	found("_", percent)                     // likewise
	found("0%_d", percent)                  // a % followed by _ is that text
	found("\\", percent)                    // a backslash is text
	found("nothing like this")              // nothing
	found("", percent, empty, plain, layer) // no search is no filter
	_ = theirs                              // another user's scan is never listed to alice
}

// TestListCarriesTheKeysItShows: a list has repository, component, version and digest of each scan's metadata and no
// other key, so a page does not weigh what the details of its rows hold; Get has everything.
func TestListCarriesTheKeysItShows(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	a := e.user(t, "alice")
	base := now().Add(-time.Hour)
	big := strings.Repeat("x", 8000)
	all := map[string]string{"repository": "r", "component": "c", "version": "v", "digest": "sha256:d", "note": big, "other": big}
	some := admitted(&a, nil, base)
	some.Metadata = all
	must(t, e.ingress.Insert(ctx, some))
	onlyOthers := admitted(&a, nil, base.Add(time.Second))
	onlyOthers.Metadata = map[string]string{"note": "n"}
	must(t, e.ingress.Insert(ctx, onlyOthers))

	rows, err := e.web.List(ctx, ListQuery{UserID: a, Limit: 10})
	must(t, err)
	if len(rows) != 2 || rows[0].ID != onlyOthers.ID || rows[0].Metadata != nil {
		t.Fatalf("a scan with none of the four keys: %+v", rows)
	}
	got := rows[1].Metadata
	if len(got) != 4 || got["repository"] != "r" || got["component"] != "c" || got["version"] != "v" || got["digest"] != "sha256:d" {
		t.Errorf("the list has %v", got)
	}
	full, err := e.web.Get(ctx, some.ID)
	must(t, err)
	if len(full.Metadata) != 6 || full.Metadata["note"] != big {
		t.Errorf("Get has %d keys", len(full.Metadata))
	}
}

// TestListPages: paging by cursor is stable while newer rows are added, and ties in received_at are kept apart by id.
func TestListPages(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	u := e.user(t, "alice")
	base := now().Add(-time.Hour)
	var all []*Scan
	for i := range 25 {
		sc := admitted(&u, nil, base.Add(time.Duration(i/5)*time.Second)) // five rows at each instant
		must(t, e.ingress.Insert(ctx, sc))
		all = append(all, sc)
	}
	slices.SortFunc(all, func(x, y *Scan) int {
		return cmp.Or(y.ReceivedAt.Compare(x.ReceivedAt), cmp.Compare(y.ID, x.ID))
	})
	var got []string
	var cur *Cursor
	for page := 0; ; page++ {
		rows, err := e.web.List(ctx, ListQuery{UserID: u, Limit: 7, Before: cur})
		must(t, err)
		for _, r := range rows {
			got = append(got, r.ID)
		}
		if len(rows) < 7 {
			break
		}
		last := rows[len(rows)-1]
		cur = &Cursor{ReceivedAt: last.ReceivedAt, ID: last.ID}
		// A newer scan arrives between pages; it must not shift the pages already read or yet to come.
		must(t, e.ingress.Insert(ctx, admitted(&u, nil, now())))
	}
	var want []string
	for _, s := range all {
		want = append(want, s.ID)
	}
	if !slices.Equal(got, want) {
		t.Errorf("pages gave %d rows, %d of them distinct; want the 25 scans in order, once each", len(got),
			len(slices.Compact(slices.Sorted(slices.Values(got)))))
	}
}

func TestUnfinished(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	old := now().Add(-time.Hour)
	received, running, done, fresh := admitted(nil, nil, old), admitted(nil, nil, old.Add(time.Second)), admitted(nil, nil, old.Add(2*time.Second)),
		admitted(nil, nil, now())
	for _, s := range []*Scan{received, running, done, fresh} {
		must(t, e.ingress.Insert(ctx, s))
	}
	must(t, e.worker.SetRunning(ctx, running.ID))
	must(t, errOf(e.worker.Complete(ctx, done.ID, Completion{Outcome: "clean"})))
	got, err := e.worker.Unfinished(ctx, now().Add(-time.Minute))
	must(t, err)
	if len(got) != 2 || got[0].ID != received.ID || got[1].ID != running.ID || got[0].Findings != nil {
		t.Errorf("Unfinished: %+v, want the received and the running scan, oldest first", got)
	}
}

// TestRunningInteractive: only the scans started from the web interface that are not completed, oldest first.
func TestRunningInteractive(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	at := now().Add(-time.Hour)
	ui := func(offset time.Duration) *Scan {
		s := admitted(nil, nil, at.Add(offset))
		s.Via = "ui"
		return s
	}
	received, running, done, api := ui(0), ui(time.Second), ui(2*time.Second), admitted(nil, nil, at)
	for _, s := range []*Scan{running, received, done, api} {
		must(t, e.ingress.Insert(ctx, s))
	}
	must(t, e.worker.SetRunning(ctx, running.ID))
	must(t, errOf(e.worker.Complete(ctx, done.ID, Completion{Outcome: "clean"})))
	got, err := e.web.RunningInteractive(ctx)
	must(t, err)
	if len(got) != 2 || got[0].ID != received.ID || got[1].ID != running.ID || got[0].Findings != nil {
		t.Errorf("RunningInteractive: %+v, want the received and the running ui scan, oldest first", got)
	}
}

// TestEvents: the timeline of one scan, oldest first, with each event's detail, and nothing of another scan's.
func TestEvents(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	one, other := admitted(nil, nil, now()), admitted(nil, nil, now())
	must(t, e.ingress.Insert(ctx, one))
	must(t, e.ingress.Insert(ctx, other))
	if got, err := e.web.Events(ctx, one.ID); err != nil || len(got) != 0 {
		t.Fatalf("a scan with no events: %v, %v", got, err)
	}
	at := now().Add(-time.Hour)
	e.sql(t,
		fmt.Sprintf(`INSERT INTO scan_events (scan_id, at, event, detail) VALUES ('%s', '%s', 'scan.done', '{"n":2}')`,
			one.ID, at.Add(time.Minute).Format(time.RFC3339Nano)),
		fmt.Sprintf(`INSERT INTO scan_events (scan_id, at, event) VALUES ('%s', '%s', 'scan.received')`,
			one.ID, at.Format(time.RFC3339Nano)),
		fmt.Sprintf(`INSERT INTO scan_events (scan_id, at, event) VALUES ('%s', now(), 'scan.received')`, other.ID),
	)
	got, err := e.web.Events(ctx, one.ID)
	must(t, err)
	if len(got) != 2 || got[0].Event != "scan.received" || got[1].Event != "scan.done" ||
		string(got[1].Detail) != `{"n": 2}` {
		t.Errorf("Events: %+v", got)
	}
	if got, err := e.web.Events(ctx, newID()); err != nil || len(got) != 0 {
		t.Errorf("a scan that does not exist: %v, %v", got, err)
	}
}

// TestRetain: only completed scans past the age, in batches, with their findings and events; retired groups last.
func TestRetain(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	e.group(t, "retired-empty", true)
	retiredBusy := e.group(t, "retired-busy", true)
	retiredOldOnly := e.group(t, "retired-old", true)
	e.group(t, "active", false)
	old, fresh := "now() - interval '30 days'", "now() - interval '1 hour'"
	e.sql(t,
		// 10 500 old completed scans: more than one batch.
		`INSERT INTO scans (id, via, state, submitter, outcome, received_at, completed_at)
		 SELECT gen_random_uuid(), 'api', 'completed', 'x', 'clean', `+old+`, `+old+` FROM generate_series(1, 10500)`,
		fmt.Sprintf(`INSERT INTO scans (id, via, state, submitter, outcome, group_id, received_at, completed_at)
		 VALUES ('%s', 'api', 'completed', 'x', 'clean', '%s', %s, %s)`, newID(), retiredOldOnly, old, old),
		fmt.Sprintf(`INSERT INTO scans (id, via, state, submitter, outcome, group_id, received_at, completed_at)
		 VALUES ('%s', 'api', 'completed', 'x', 'clean', '%s', %s, %s)`, newID(), retiredBusy, fresh, fresh),
	)
	keep := []string{newID(), newID(), newID()}
	e.sql(t,
		fmt.Sprintf(`INSERT INTO scans (id, via, state, submitter, outcome, received_at, completed_at) VALUES
		 ('%s', 'api', 'completed', 'x', 'clean', %s, %s)`, keep[0], fresh, fresh),
		fmt.Sprintf(`INSERT INTO scans (id, via, state, submitter, received_at) VALUES ('%s', 'api', 'running', 'x', %s)`, keep[1], old),
		fmt.Sprintf(`INSERT INTO scans (id, via, state, submitter, received_at) VALUES ('%s', 'api', 'received', 'x', %s)`, keep[2], old),
	)
	// One old completed scan with findings and events, to see them go with it.
	gone := newID()
	e.sql(t,
		fmt.Sprintf(`INSERT INTO scans (id, via, state, submitter, outcome, received_at, completed_at) VALUES
		 ('%s', 'api', 'completed', 'x', 'infected', %s, %s)`, gone, old, old),
		fmt.Sprintf(`INSERT INTO scan_findings (scan_id, n, signature, kind, severity) VALUES ('%s', 0, 'S', 'malware', 'critical')`, gone),
		fmt.Sprintf(`INSERT INTO scan_events (scan_id, at, event) VALUES ('%s', now(), 'scan.done')`, gone),
	)

	deleted, err := e.worker.Retain(ctx, now().Add(-7*24*time.Hour))
	must(t, err)
	if deleted != 10500+1+1 {
		t.Errorf("Retain deleted %d scans, want %d", deleted, 10500+2)
	}
	if n := e.count(t, "SELECT count(*) FROM scans"); n != 3+1 {
		t.Errorf("%d scans left, want the fresh completed one, the running and received ones, and the retired group's recent one", n)
	}
	if n := e.count(t, "SELECT count(*) FROM scan_findings") + e.count(t, "SELECT count(*) FROM scan_events"); n != 0 {
		t.Errorf("%d findings and events left behind", n)
	}
	for _, id := range keep {
		if _, err := e.worker.Get(ctx, id); err != nil {
			t.Errorf("scan %s kept: %v", id, err)
		}
	}
	groups := func() string {
		conn, err := pgx.Connect(ctx, dbtest.ConnString(t, "postgres", e.name))
		must(t, err)
		defer func() { _ = conn.Close(ctx) }()
		rows, err := conn.Query(ctx, "SELECT name FROM groups ORDER BY name")
		must(t, err)
		names, err := pgx.CollectRows(rows, pgx.RowTo[string])
		must(t, err)
		return strings.Join(names, " ")
	}
	// Retired and without a scan: gone, whether it never had one or its last just went. Retired with a scan, and not
	// retired: kept.
	if g := groups(); g != "active retired-busy" {
		t.Errorf("groups left: %q, want %q", g, "active retired-busy")
	}
	if n, err := e.worker.Retain(ctx, now().Add(-7*24*time.Hour)); err != nil || n != 0 {
		t.Errorf("Retain again: %d, %v", n, err)
	}
}

// TestUnavailable: a database that is down is an error that db.Unavailable recognises.
func TestUnavailable(t *testing.T) {
	pool, err := pgxpool.New(t.Context(), "postgres://chitond_worker:x@127.0.0.1:1/none?sslmode=disable&connect_timeout=2")
	must(t, err)
	defer pool.Close()
	s := New(pool)
	for name, err := range map[string]error{
		"Complete":   errOf(s.Complete(t.Context(), newID(), Completion{Outcome: "clean"})),
		"SetRunning": s.SetRunning(t.Context(), newID()),
		"Event":      s.Event(t.Context(), newID(), "x", nil),
		"Insert":     s.Insert(t.Context(), admitted(nil, nil, now())),
	} {
		if !db.Unavailable(err) {
			t.Errorf("%s with the database down: %v, want an error db.Unavailable recognises", name, err)
		}
	}
	if _, err := s.Get(t.Context(), newID()); !db.Unavailable(err) {
		t.Errorf("Get with the database down: %v", err)
	}
}

// errOf is the error of Complete, for the tests that do not need the time it returns.
func errOf(_ time.Time, err error) error { return err }

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// TestPendingCallbacks: only completed scans whose callback is pending, older than the time given, oldest first; the
// query reads the partial index.
func TestPendingCallbacks(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	until := now().Add(time.Hour)
	pending := func() *Scan {
		s := admitted(nil, nil, now().Add(-time.Hour))
		s.Metadata = map[string]string{"repository": "example/app"}
		must(t, e.ingress.Insert(ctx, s))
		must(t, e.ingress.SetResume(ctx, s.ID, "https://hooks.example/x"))
		must(t, errOf(e.worker.Complete(ctx, s.ID, Completion{Outcome: "clean", CallbackPending: true, CallbackUntil: &until})))
		return s
	}
	first, second := pending(), pending()
	delivered, fresh := pending(), pending()
	must(t, e.worker.SetCallback(ctx, delivered.ID, "delivered", nil))
	none := admitted(nil, nil, now().Add(-time.Hour))
	must(t, e.ingress.Insert(ctx, none))
	must(t, errOf(e.worker.Complete(ctx, none.ID, Completion{Outcome: "clean"})))
	running := admitted(nil, nil, now().Add(-time.Hour))
	must(t, e.ingress.Insert(ctx, running))
	e.sql(t, fmt.Sprintf(`UPDATE scans SET completed_at = now() - interval '10 minutes' WHERE id IN ('%s', '%s', '%s')`,
		second.ID, delivered.ID, none.ID),
		fmt.Sprintf(`UPDATE scans SET completed_at = now() - interval '20 minutes' WHERE id = '%s'`, first.ID),
		fmt.Sprintf(`UPDATE scans SET callback_state = 'pending' WHERE id = '%s'`, running.ID))

	got, err := e.worker.PendingCallbacks(ctx, now().Add(-2*time.Minute))
	must(t, err)
	if len(got) != 2 || got[0].ID != first.ID || got[1].ID != second.ID || got[0].Findings != nil ||
		got[0].Resume == nil || *got[0].Resume != "https://hooks.example/x" {
		t.Errorf("PendingCallbacks: %+v, want the two old pending ones, oldest first", got)
	}
	if got[0].Metadata != nil {
		t.Errorf("PendingCallbacks loaded metadata %v, which the lost-scan check has no use for", got[0].Metadata)
	}
	_ = fresh // completed now: too recent

	// The plan reads the partial index, once the planner may not scan the table instead.
	var plan strings.Builder
	conn, err := pgx.Connect(ctx, dbtest.ConnString(t, "chitond_worker", e.name))
	must(t, err)
	defer func() { _ = conn.Close(ctx) }()
	tx, err := conn.Begin(ctx)
	must(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, "SET LOCAL enable_seqscan = off")
	must(t, err)
	rows, err := tx.Query(ctx, `EXPLAIN SELECT id FROM scans WHERE callback_state = 'pending' AND state = 'completed'
		AND completed_at < now() ORDER BY completed_at`)
	must(t, err)
	for rows.Next() {
		var line string
		must(t, rows.Scan(&line))
		plan.WriteString(line + "\n")
	}
	must(t, rows.Err())
	if !strings.Contains(plan.String(), "scans_callback_pending") {
		t.Errorf("the plan does not read the partial index:\n%s", plan.String())
	}
}

// lastQuery keeps the statement and arguments of the last query sent through its pool.
type lastQuery struct {
	sql  string
	args []any
}

func (q *lastQuery) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	q.sql, q.args = d.SQL, d.Args
	return ctx
}

func (q *lastQuery) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// TestListSearchPlan: a search's condition is the expression of the index scans_search, and the search leaves no
// prepared statement behind, which PostgreSQL could give a plan made for any term.
func TestListSearchPlan(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	cfg, err := pgxpool.ParseConfig(dbtest.ConnString(t, "chitond_web", e.name))
	must(t, err)
	sent := &lastQuery{}
	cfg.ConnConfig.Tracer, cfg.MaxConns = sent, 1
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	must(t, err)
	t.Cleanup(pool.Close)

	_, err = New(pool).List(ctx, ListQuery{All: true, Search: "needle", Limit: 50})
	must(t, err)
	query, args := sent.sql, sent.args
	if len(args) > 0 {
		if _, ok := args[0].(pgx.QueryExecMode); ok {
			args = args[1:]
		}
	}

	var prepared int
	must(t, pool.QueryRow(ctx, `SELECT count(*) FROM pg_prepared_statements
		WHERE strpos(statement, 'ILI' || 'KE') > 0`).Scan(&prepared))
	if prepared != 0 {
		t.Errorf("%d prepared statements of a search, want none", prepared)
	}

	tx, err := pool.Begin(ctx)
	must(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	// With few rows the planner would read them all, or walk the index of their order.
	_, err = tx.Exec(ctx, "SET LOCAL enable_seqscan = off; SET LOCAL enable_indexscan = off")
	must(t, err)
	rows, err := tx.Query(ctx, "EXPLAIN "+query, args...)
	must(t, err)
	plan, err := pgx.CollectRows(rows, pgx.RowTo[string])
	must(t, err)
	if !strings.Contains(strings.Join(plan, "\n"), "scans_search") {
		t.Errorf("the plan does not read scans_search:\n%s", strings.Join(plan, "\n"))
	}
}

// TestPendingPlacements: only completed scans whose placement is pending, older than the time given, oldest first;
// Complete writes the placement with the completion; the query reads the partial index.
func TestPendingPlacements(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	make1 := func(placement, placedTo string) *Scan {
		s := admitted(nil, nil, now().Add(-time.Hour))
		must(t, e.ingress.Insert(ctx, s))
		must(t, errOf(e.worker.Complete(ctx, s.ID, Completion{Outcome: "clean", Placement: placement, PlacedTo: placedTo})))
		return s
	}
	first, second := make1("pending", ""), make1("pending", "")
	done, fresh, none := make1("done", ""), make1("pending", ""), make1("", "")
	e.sql(t, fmt.Sprintf(`UPDATE scans SET placement_at = now() - interval '10 minutes' WHERE id IN ('%s', '%s', '%s', '%s')`,
		second.ID, done.ID, none.ID, first.ID),
		fmt.Sprintf(`UPDATE scans SET placement_at = now() - interval '20 minutes' WHERE id = '%s'`, first.ID))

	got, err := e.worker.PendingPlacements(ctx, now().Add(-2*time.Minute))
	must(t, err)
	if len(got) != 2 || got[0].ID != first.ID || got[1].ID != second.ID || got[0].Findings != nil {
		t.Errorf("PendingPlacements: %+v, want the two old pending ones, oldest first", got)
	}
	_ = fresh // completed now: too recent
	if row, err := e.worker.Get(ctx, done.ID); err != nil || row.Placement != "done" {
		t.Errorf("a completion with placement done: %+v %v", row, err)
	}
	if row, err := e.worker.Get(ctx, none.ID); err != nil || row.Placement != "none" {
		t.Errorf("a completion with no placement leaves the row's: %+v %v", row, err)
	}
	// A repeated Complete leaves the placement the row has reached.
	must(t, e.worker.SetPlacement(ctx, first.ID, Placement{State: "done", PlacedTo: "s3"}))
	must(t, errOf(e.worker.Complete(ctx, first.ID, Completion{Outcome: "clean", Placement: "pending"})))
	if row, _ := e.worker.Get(ctx, first.ID); row.Placement != "done" {
		t.Errorf("a repeated completion reset the placement: %s", row.Placement)
	}

	var plan strings.Builder
	conn, err := pgx.Connect(ctx, dbtest.ConnString(t, "chitond_worker", e.name))
	must(t, err)
	defer func() { _ = conn.Close(ctx) }()
	tx, err := conn.Begin(ctx)
	must(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, "SET LOCAL enable_seqscan = off")
	must(t, err)
	rows, err := tx.Query(ctx, `EXPLAIN SELECT id FROM scans WHERE placement = 'pending' AND state = 'completed'
		AND placement_at < now() ORDER BY placement_at`)
	must(t, err)
	for rows.Next() {
		var line string
		must(t, rows.Scan(&line))
		plan.WriteString(line + "\n")
	}
	must(t, rows.Err())
	if !strings.Contains(plan.String(), "scans_placement_pending_at") {
		t.Errorf("the plan does not read the partial index:\n%s", plan.String())
	}
}

// placementOf is a completed scan with the placement given.
func (e *env) placementOf(t *testing.T, placement string, heldUntil *time.Time) *Scan {
	t.Helper()
	ctx := t.Context()
	s := admitted(nil, nil, now().Add(-time.Hour))
	must(t, e.ingress.Insert(ctx, s))
	must(t, errOf(e.worker.Complete(ctx, s.ID, Completion{Outcome: "clean", Placement: "pending"})))
	if placement != "pending" {
		must(t, e.worker.SetPlacement(ctx, s.ID, Placement{State: placement, HeldUntil: heldUntil}))
	}
	return s
}

func TestClaimHeld(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	held, pending, done := e.placementOf(t, "held", nil), e.placementOf(t, "pending", nil), e.placementOf(t, "done", nil)
	e.sql(t, fmt.Sprintf(`UPDATE scans SET completed_at = now() - interval '5 days',
		placement_at = now() - interval '5 days' WHERE id = '%s'`, held.ID))

	won, err := e.worker.ClaimHeld(ctx, held.ID, nil)
	must(t, err)
	again, err := e.worker.ClaimHeld(ctx, held.ID, nil)
	must(t, err)
	if !won || again {
		t.Errorf("a held upload is claimed once: %v then %v", won, again)
	}
	for _, id := range []string{pending.ID, done.ID} {
		if ok, err := e.worker.ClaimHeld(ctx, id, nil); err != nil || ok {
			t.Errorf("a scan that is not held is not claimed: %v %v", ok, err)
		}
	}
	row, err := e.worker.Get(ctx, held.ID)
	must(t, err)
	if row.Placement != "pending" || row.PlacementAt == nil || time.Since(*row.PlacementAt) > time.Minute {
		t.Errorf("claimed row: %s, placement_at %v", row.Placement, row.PlacementAt)
	}
	// Completed 5 days ago, claimed just now: not lost until 2 minutes after the claim.
	got, err := e.worker.PendingPlacements(ctx, now().Add(-2*time.Minute))
	must(t, err)
	for _, s := range got {
		if s.ID == held.ID {
			t.Errorf("a claim made now is listed as lost: %+v", s)
		}
	}
	must(t, e.worker.Unclaim(ctx, held.ID))
	must(t, e.worker.Unclaim(ctx, done.ID)) // not pending: left as it is
	if row, _ := e.worker.Get(ctx, held.ID); row.Placement != "held" {
		t.Errorf("unclaimed: %s", row.Placement)
	}
	if row, _ := e.worker.Get(ctx, done.ID); row.Placement != "done" {
		t.Errorf("a row that is not pending is left as it is: %s", row.Placement)
	}
}

// Of claims made at once, one wins: a double request, or a placing and a discard together, cannot both act.
func TestClaimHeldOnce(t *testing.T) {
	e := newEnv(t)
	for range 10 {
		held := e.placementOf(t, "held", nil)
		var wg sync.WaitGroup
		var won atomic.Int32
		for range 2 {
			wg.Go(func() {
				ok, err := e.worker.ClaimHeld(t.Context(), held.ID, nil)
				if err != nil {
					t.Error(err)
				}
				if ok {
					won.Add(1)
				}
			})
		}
		wg.Wait()
		if n := won.Load(); n != 1 {
			t.Fatalf("%d claims won", n)
		}
	}
}

// stored_at is written by done and discarded, nil being NULL, and kept by the other states.
func TestStoredAt(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	s := e.placementOf(t, "pending", nil)
	at := func() string {
		t.Helper()
		row, err := e.worker.Get(ctx, s.ID)
		must(t, err)
		return string(row.StoredAt)
	}
	must(t, e.worker.SetStored(ctx, s.ID, []byte(`{"name": "a"}`)))
	for _, state := range []string{"held", "pending"} {
		must(t, e.worker.SetPlacement(ctx, s.ID, Placement{State: state}))
		if got := at(); got != `{"name": "a"}` {
			t.Errorf("%s: stored_at %q", state, got)
		}
	}
	must(t, e.worker.SetPlacement(ctx, s.ID, Placement{State: "done", StoredAt: []byte(`{"name": "b"}`)}))
	if got := at(); got != `{"name": "b"}` {
		t.Errorf("done: stored_at %q", got)
	}
	must(t, e.worker.SetPlacement(ctx, s.ID, Placement{State: "discarded"}))
	if got := at(); got != "" {
		t.Errorf("discarded: stored_at %q", got)
	}
}

func TestHeldBefore(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	past1, past2, future := now().Add(-2*time.Hour), now().Add(-time.Hour), now().Add(time.Hour)
	b := e.placementOf(t, "held", &past2)
	a := e.placementOf(t, "held", &past1)
	e.placementOf(t, "held", &future)
	e.placementOf(t, "held", nil) // no lifecycle rule: never listed
	e.placementOf(t, "done", &past1)

	got, err := e.worker.HeldBefore(ctx, now(), 10)
	must(t, err)
	if len(got) != 2 || got[0].ID != a.ID || got[1].ID != b.ID || got[0].Findings != nil {
		t.Errorf("HeldBefore: %+v, want the two whose expiry has passed, oldest expiry first", got)
	}
	if got, err := e.worker.HeldBefore(ctx, now(), 1); err != nil || len(got) != 1 {
		t.Errorf("the limit: %d %v", len(got), err)
	}
	if n, err := e.worker.CountHeld(ctx); err != nil || n != 4 {
		t.Errorf("CountHeld %d %v, want the four held rows", n, err)
	}

	var plan strings.Builder
	conn, err := pgx.Connect(ctx, dbtest.ConnString(t, "chitond_worker", e.name))
	must(t, err)
	defer func() { _ = conn.Close(ctx) }()
	tx, err := conn.Begin(ctx)
	must(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, "SET LOCAL enable_seqscan = off")
	must(t, err)
	rows, err := tx.Query(ctx, `EXPLAIN SELECT id FROM scans WHERE placement = 'held' AND held_until < now()
		ORDER BY held_until LIMIT 10`)
	must(t, err)
	for rows.Next() {
		var line string
		must(t, rows.Scan(&line))
		plan.WriteString(line + "\n")
	}
	must(t, rows.Err())
	if !strings.Contains(plan.String(), "scans_placement_held") {
		t.Errorf("the plan does not read the partial index:\n%s", plan.String())
	}
}

func TestRetainKeepsHeldAndPending(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	held, pending, done := e.placementOf(t, "held", nil), e.placementOf(t, "pending", nil), e.placementOf(t, "done", nil)
	e.sql(t, `UPDATE scans SET completed_at = now() - interval '30 days'`)
	deleted, err := e.worker.Retain(ctx, now().Add(-7*24*time.Hour))
	must(t, err)
	if deleted != 1 {
		t.Errorf("Retain deleted %d, want only the done one", deleted)
	}
	for _, s := range []*Scan{held, pending} {
		if _, err := e.worker.Get(ctx, s.ID); err != nil {
			t.Errorf("a held or pending scan was deleted: %v", err)
		}
	}
	if _, err := e.worker.Get(ctx, done.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("the done scan is deleted: %v", err)
	}
}

func TestExpirePlacement(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	held, pending, done := e.placementOf(t, "held", nil), e.placementOf(t, "pending", nil), e.placementOf(t, "done", nil)
	for _, c := range []struct {
		s    *Scan
		from string
		want bool
	}{
		{held, "pending", false}, // a move has not claimed it: a pending expiry does not apply
		{pending, "held", false}, // a claimed one is not expired by retention
		{done, "held", false},    // a move that completed is left as it is
		{done, "pending", false},
		{held, "held", true},
		{pending, "pending", true},
	} {
		got, err := e.worker.ExpirePlacement(ctx, c.s.ID, c.from)
		must(t, err)
		if got != c.want {
			t.Errorf("ExpirePlacement(%s) of scan %s: %v, want %v", c.from, c.s.ID[:4], got, c.want)
		}
	}
	if row, _ := e.worker.Get(ctx, done.ID); row.Placement != "done" {
		t.Errorf("a completed move was overwritten: %s", row.Placement)
	}
	if row, _ := e.worker.Get(ctx, held.ID); row.Placement != "expired" {
		t.Errorf("held to expired: %s", row.Placement)
	}
}

// TestLatestBySHA256: the newest completed scan of the content among the caller's own and its groups', with its
// findings; nothing of what the caller may not see, and nothing that is not completed.
func TestLatestBySHA256(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	a, b := e.user(t, "alice"), e.user(t, "bob")
	g1, g2 := e.group(t, "one", false), e.group(t, "two", false)
	const hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	base := now().Add(-time.Hour)
	var n int
	mk := func(user, group *string, sha string, complete bool, finds ...Finding) *Scan {
		n++
		sc := admitted(user, group, base.Add(time.Duration(n)*time.Second))
		must(t, e.ingress.Insert(ctx, sc))
		if complete {
			must(t, errOf(e.worker.Complete(ctx, sc.ID, Completion{Outcome: "infected", SHA256: sha, Findings: finds})))
		}
		return sc
	}
	aOld := mk(&a, nil, hash, true)
	aNew := mk(&a, nil, hash, true, Finding{Signature: "Eicar-Signature", Kind: "malware", Severity: "critical", Location: []string{"a.zip", "e.com"}})
	bInG1 := mk(&b, &g1, hash, true)
	bInG2 := mk(&b, &g2, hash, true)
	mk(&a, nil, hash, false) // received, not completed
	mk(&a, nil, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", true)

	latest := func(user string, groups ...string) string {
		t.Helper()
		sc, err := e.ingress.LatestBySHA256(ctx, hash, user, groups)
		if errors.Is(err, ErrNotFound) {
			return ""
		}
		must(t, err)
		return sc.ID
	}
	if got := latest(a); got != aNew.ID {
		t.Errorf("alice's own: %s, want her newest completed scan %s (not %s)", got, aNew.ID, aOld.ID)
	}
	if got := latest(a, g1); got != bInG1.ID {
		t.Errorf("alice in group one: %s, want the group's newer scan %s", got, bInG1.ID)
	}
	if got := latest(b, g1, g2); got != bInG2.ID {
		t.Errorf("bob in both groups: %s, want %s", got, bInG2.ID)
	}
	if got := latest(b); got != bInG2.ID {
		t.Errorf("bob with no group: %s, want his own newest scan %s", got, bInG2.ID)
	}
	if got := latest(e.user(t, "carol")); got != "" {
		t.Errorf("a user with no scan and no group: %s, want none", got)
	}
	if got := latest("", g1); got != bInG1.ID {
		t.Errorf("a caller with groups only: %s, want %s", got, bInG1.ID)
	}
	if got := latest(newID(), newID()); got != "" {
		t.Errorf("a stranger: %s, want none", got)
	}
	sc, err := e.ingress.LatestBySHA256(ctx, hash, a, nil)
	must(t, err)
	if len(sc.Findings) != 1 || sc.Findings[0].Signature != "Eicar-Signature" ||
		!slices.Equal(sc.Findings[0].Location, []string{"a.zip", "e.com"}) {
		t.Errorf("findings: %+v", sc.Findings)
	}

	var plan strings.Builder
	conn, err := pgx.Connect(ctx, dbtest.ConnString(t, "chitond_ingress", e.name))
	must(t, err)
	defer func() { _ = conn.Close(ctx) }()
	tx, err := conn.Begin(ctx)
	must(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, "SET LOCAL enable_seqscan = off")
	must(t, err)
	rows, err := tx.Query(ctx, `EXPLAIN SELECT id FROM scans WHERE sha256 = $1 AND state = 'completed'
		ORDER BY completed_at DESC LIMIT 1`, hash)
	must(t, err)
	for rows.Next() {
		var line string
		must(t, rows.Scan(&line))
		plan.WriteString(line + "\n")
	}
	must(t, rows.Err())
	if !strings.Contains(plan.String(), "scans_sha256_completed") {
		t.Errorf("the plan does not read the partial index:\n%s", plan.String())
	}
}

// TestLatestSignatureVersion: the version of the newest completed scan that has one.
func TestLatestSignatureVersion(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	user := e.user(t, "alice")
	base := now().Add(-time.Hour)
	if got, err := e.ingress.LatestSignatureVersion(ctx); err != nil || got != "" {
		t.Errorf("with no scan: %q, %v", got, err)
	}
	for i, version := range []string{"27100", "27200", ""} {
		sc := admitted(&user, nil, base.Add(time.Duration(i)*time.Second))
		must(t, e.ingress.Insert(ctx, sc))
		must(t, errOf(e.worker.Complete(ctx, sc.ID, Completion{Outcome: "clean", SignatureVersion: version})))
	}
	if got, err := e.ingress.LatestSignatureVersion(ctx); err != nil || got != "27200" {
		t.Errorf("the newest that has one: %q, %v", got, err)
	}
}

// An administrator's list is every scan, whoever's and whatever group's, and can be narrowed to any group or to none.
func TestListAll(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	a, b := e.user(t, "alice"), e.user(t, "bob")
	g := e.group(t, "one", false)
	base := now().Add(-time.Hour)
	var ids []string // newest first
	for i, owner := range [][2]*string{{&a, nil}, {&b, &g}, {nil, &g}, {nil, nil}, {&b, nil}} {
		sc := admitted(owner[0], owner[1], base.Add(time.Duration(i)*time.Second))
		must(t, e.ingress.Insert(ctx, sc))
		ids = append([]string{sc.ID}, ids...)
	}
	list := func(q ListQuery) []string {
		t.Helper()
		rows, err := e.web.List(ctx, q)
		must(t, err)
		out := []string{}
		for _, r := range rows {
			out = append(out, r.ID)
		}
		return out
	}
	// The database is this test's own, so every row is one of these.
	for name, c := range map[string]struct {
		q    ListQuery
		want []string
	}{
		"every scan":            {ListQuery{All: true, UserID: a, Limit: 10}, ids},
		"no group":              {ListQuery{All: true, Group: NoGroup, Limit: 10}, []string{ids[0], ids[1], ids[4]}},
		"a group":               {ListQuery{All: true, Group: g, Limit: 10}, []string{ids[2], ids[3]}},
		"not a group":           {ListQuery{All: true, Group: "x' OR true", Limit: 10}, []string{}},
		"no group without All":  {ListQuery{UserID: a, Group: NoGroup, Limit: 10}, []string{}},
		"a page":                {ListQuery{All: true, Limit: 2}, ids[:2]},
		"with nothing to go on": {ListQuery{Limit: 10}, []string{}},
	} {
		if got := list(c.q); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
	first, err := e.web.List(ctx, ListQuery{All: true, Limit: 2})
	must(t, err)
	last := first[len(first)-1]
	if got := list(ListQuery{All: true, Limit: 10, Before: &Cursor{ReceivedAt: last.ReceivedAt, ID: last.ID}}); !slices.Equal(got, ids[2:]) {
		t.Errorf("the next page: %v, want %v", got, ids[2:])
	}
}

// What record writes is written with the claim: its error leaves the upload held, and it is not called for a row that
// is not claimed.
func TestClaimHeldRecords(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	held, done := e.placementOf(t, "held", nil), e.placementOf(t, "done", nil)
	boom := errors.New("boom")
	won, err := e.web.ClaimHeld(ctx, held.ID, func(pgx.Tx) error { return boom })
	if won || !errors.Is(err, boom) {
		t.Errorf("a claim whose record fails: %v %v", won, err)
	}
	row, err := e.web.Get(ctx, held.ID)
	must(t, err)
	if row.Placement != "held" {
		t.Errorf("after a failed record: %s", row.Placement)
	}
	calls := 0
	record := func(pgx.Tx) error { calls++; return nil }
	for _, c := range []struct {
		id  string
		won bool
	}{{done.ID, false}, {held.ID, true}, {held.ID, false}} {
		won, err := e.web.ClaimHeld(ctx, c.id, record)
		must(t, err)
		if won != c.won {
			t.Errorf("claim of %s: %v", c.id, won)
		}
	}
	if calls != 1 {
		t.Errorf("record was called %d times for one claim", calls)
	}
}

// What a name read from a file may hold and PostgreSQL may not, a NUL or invalid UTF-8, is replaced in every field that
// can carry one, and the writes succeed.
func TestUnstorableText(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	sc := &Scan{ID: newID(), Via: "api", Submitter: "test", ReceivedAt: now()}
	must(t, e.ingress.Insert(ctx, sc))
	const name, want = "a\x00b\xffc\\u0000", "a\uFFFDb\uFFFDc\\u0000" // a written-out escape is only text
	must(t, errOf(e.worker.Complete(ctx, sc.ID, Completion{Outcome: "infected", Detail: name,
		Findings: []Finding{{Signature: name, Kind: "malware", Severity: "critical", Location: []string{name, "plain"}}}})))
	must(t, e.worker.Event(ctx, sc.ID, "scan.note", map[string]any{name: []any{name}, "part": 12345678901234567}))

	got, err := e.worker.Get(ctx, sc.ID)
	must(t, err)
	wantFindings := []Finding{{Signature: want, Kind: "malware", Severity: "critical", Location: []string{want, "plain"}}}
	if str(got.Detail) != want || !reflect.DeepEqual(got.Findings, wantFindings) {
		t.Errorf("detail %q, findings %+v", str(got.Detail), got.Findings)
	}
	events, err := e.web.Events(ctx, sc.ID)
	must(t, err)
	var detail map[string]json.RawMessage
	var values []string
	if len(events) != 1 || json.Unmarshal(events[0].Detail, &detail) != nil ||
		json.Unmarshal(detail[want], &values) != nil || !slices.Equal(values, []string{want}) ||
		string(detail["part"]) != "12345678901234567" {
		t.Errorf("events %+v", events)
	}
}
