//go:build integration

package records

import (
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"
)

const content = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"

// scanned is a completed scan of content with a finding and a caution reason, its upload at at when given.
func (e *env) scanned(t *testing.T, at, placement string) string {
	t.Helper()
	ctx := t.Context()
	s := admitted(nil, nil, now())
	must(t, e.ingress.Insert(ctx, s))
	sum := content
	done := Completion{Outcome: "infected", SHA256: sum, CautionReasons: []string{"polyglot"},
		Findings: []Finding{{Signature: "Eicar-Test", Kind: "malware", Severity: "critical"}}}
	if placement != "" {
		done.Placement = "pending"
	}
	must(t, errOf(e.worker.Complete(ctx, s.ID, done)))
	if placement != "" {
		must(t, e.worker.SetStored(ctx, s.ID, json.RawMessage(at)))
		if placement != "pending" {
			must(t, e.worker.SetPlacement(ctx, s.ID, Placement{State: placement, StoredAt: json.RawMessage(at)}))
		}
	}
	return s.ID
}

// A release records the content's signatures and reasons, which every role that scans or answers can read; any other
// result removes them.
func TestCorrections(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	id := e.scanned(t, "", "")
	claimed, err := e.web.Correct(ctx, id, Correction{Result: ResultClean, By: "alice", Note: "a\x00b", At: now()}, nil)
	must(t, err)
	if claimed {
		t.Error("there is no upload to claim")
	}
	for name, s := range map[string]*Store{"ingress": e.ingress, "worker": e.worker, "web": e.web} {
		got, err := s.Corrections(ctx, content)
		if err != nil || !slices.Equal(got.Signatures, []string{"Eicar-Test"}) ||
			!slices.Equal(got.Reasons, []string{"polyglot"}) || got.By != "alice" {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
	row, err := e.web.Get(ctx, id)
	must(t, err)
	if row.CorrectedTo == nil || *row.CorrectedTo != ResultClean || row.Outcome == nil || *row.Outcome != "infected" {
		t.Errorf("row: %+v", row)
	}
	_, err = e.web.Correct(ctx, id, Correction{Result: "infected", By: "alice", At: now()}, nil)
	must(t, err)
	if got, err := e.web.Corrections(ctx, content); err != nil || len(got.Signatures)+len(got.Reasons) != 0 {
		t.Errorf("after another result: %+v, %v", got, err)
	}
}

func TestClaimsForAChange(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	const at = `{"path":"/q","name":"f"}`
	id := e.scanned(t, at, "done")

	if _, err := e.web.ClaimDelete(ctx, e.scanned(t, "", ""), nil); !errors.Is(err, ErrNotPlaced) {
		t.Errorf("no upload: %v", err)
	}
	if _, err := e.web.ClaimDelete(ctx, id, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := e.web.Correct(ctx, id, Correction{Result: ResultClean, At: now()}, nil); !errors.Is(err, ErrPlacing) {
		t.Errorf("while placing: %v", err)
	}
	must(t, e.worker.AbandonChange(ctx, id, "lost"))
	row, err := e.web.Get(ctx, id)
	must(t, err)
	if row.Placement != "done" || row.PlacementChange != nil || str(row.PlacementReason) != "lost" || row.StoredAt == nil {
		t.Errorf("abandoned: %+v", row)
	}

	// A deleted upload names no file.
	_, err = e.web.ClaimDelete(ctx, id, nil)
	must(t, err)
	must(t, e.worker.SetPlacement(ctx, id, Placement{State: "deleted"}))
	row, err = e.web.Get(ctx, id)
	must(t, err)
	if row.Placement != "deleted" || row.PlacementChange != nil || row.StoredAt != nil {
		t.Errorf("deleted: %+v", row)
	}
}

// Another scan of the content shares a file when it names it and its placement says the file is there.
func TestSharesFile(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	const at = `{"path":"/q","name":"f"}`
	id := e.scanned(t, at, "done")
	shares := func() bool {
		t.Helper()
		got, err := e.worker.SharesFile(ctx, id, content, json.RawMessage(at))
		must(t, err)
		return got
	}
	e.scanned(t, `{"path":"/elsewhere","name":"f"}`, "done")
	if shares() {
		t.Error("its own file, and one elsewhere, are not shared")
	}
	other := e.scanned(t, at, "held")
	if !shares() {
		t.Error("a held upload's file is in the location")
	}
	must(t, e.worker.SetPlacement(ctx, other, Placement{State: "deleted"}))
	if shares() {
		t.Error("a deleted upload names no file")
	}

	// A held upload of a tag location, whose file is in S3.
	const object = `{"url":"http://s3/b","credentials":"keys","name":"f","etag":"e1"}`
	id = e.scanned(t, object, "done")
	e.scanned(t, object, "held")
	got, err := e.worker.SharesFile(ctx, id, content, json.RawMessage(object))
	must(t, err)
	if !got {
		t.Error("a held upload of a tag location names its file")
	}
}

// A shared file is given up by one scan at a time, so that the last to delete it removes it.
func TestGiveUp(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	const at = `{"path":"/g","name":"f"}`
	give := func(id string) bool {
		t.Helper()
		given, err := e.worker.GiveUp(ctx, id, content, json.RawMessage(at), "deleted")
		must(t, err)
		return given
	}
	first, second := e.scanned(t, at, "pending"), e.scanned(t, at, "done")
	if !give(first) {
		t.Fatal("another scan names the file")
	}
	row, err := e.web.Get(ctx, first)
	must(t, err)
	if row.Placement != "deleted" || row.StoredAt != nil || row.PlacementChange != nil ||
		str(row.PlacementReason) != ReasonShared {
		t.Errorf("given up: %+v", row)
	}
	if give(second) {
		t.Error("nothing else names the file")
	}
	if row, err = e.web.Get(ctx, second); err != nil || row.StoredAt == nil || row.Placement != "done" {
		t.Errorf("the last one: %+v, %v", row, err)
	}
	must(t, e.worker.SetPlacement(ctx, second, Placement{State: "deleted"}))

	// Of two at once, exactly one takes its scan off.
	for range 20 {
		ids := []string{e.scanned(t, at, "pending"), e.scanned(t, at, "pending")}
		given := make([]bool, len(ids))
		errs := make([]error, len(ids))
		var wg sync.WaitGroup
		for i, id := range ids {
			wg.Add(1)
			go func() {
				defer wg.Done()
				given[i], errs[i] = e.worker.GiveUp(ctx, id, content, json.RawMessage(at), "deleted")
			}()
		}
		wg.Wait()
		must(t, errors.Join(errs...))
		if given[0] == given[1] {
			t.Fatalf("two at once: given up %v", given)
		}
		for i, id := range ids {
			if !given[i] {
				must(t, e.worker.SetPlacement(ctx, id, Placement{State: "deleted"}))
			}
		}
	}
}

// A move that has recorded its copy, while a delete of the other scan is under way, waits for the delete and sees that
// the other no longer names the old file.
func TestMoveWaitsForAGiveUp(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	const at, moved = `{"path":"/m","name":"f"}`, `{"path":"/new","name":"f"}`
	deleting, moving := e.scanned(t, at, "pending"), e.scanned(t, at, "pending")
	waiting := func(what, query string) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			var n int
			must(t, e.worker.pool.QueryRow(ctx, query).Scan(&n))
			if n > 0 {
				return
			}
			if time.Now().After(deadline) {
				t.Fatal(what + " is not waiting")
			}
		}
	}

	// The row lock holds GiveUp open: it has the content's lock and has looked, and cannot yet change its row.
	hold, err := e.worker.pool.Begin(ctx)
	must(t, err)
	defer func() { _ = hold.Rollback(ctx) }()
	_, err = hold.Exec(ctx, "SELECT 1 FROM scans WHERE id = $1 FOR UPDATE", deleting)
	must(t, err)

	var wg sync.WaitGroup
	var given, shared bool
	var giveErr, sharesErr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		given, giveErr = e.worker.GiveUp(ctx, deleting, content, json.RawMessage(at), "deleted")
	}()
	waiting("GiveUp", `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()
		AND wait_event_type = 'Lock' AND query LIKE 'UPDATE scans SET placement = $4%'`)

	must(t, e.worker.SetStored(ctx, moving, json.RawMessage(moved)))
	done := make(chan struct{})
	go func() {
		defer close(done)
		shared, sharesErr = e.worker.SharesFileLocked(ctx, moving, content, json.RawMessage(at))
	}()
	waiting("the move's check", `SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted
		AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`)
	select {
	case <-done:
		t.Fatal("the move did not wait")
	default:
	}

	must(t, hold.Commit(ctx))
	wg.Wait()
	<-done
	must(t, errors.Join(giveErr, sharesErr))
	if !given || shared {
		t.Errorf("given up %t, shared %t: the old file must be the move's to delete", given, shared)
	}
}
