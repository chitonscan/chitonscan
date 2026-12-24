//go:build integration

package queue

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hibiken/asynq"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/redis/go-redis/v9"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/obs"
)

var nextDB atomic.Int32

// testValkey is a client of CHITOND_TEST_VALKEY (the compose stack's Valkey, password "valkey"), on a database of
// its own, emptied before and after the test. The test is skipped when the variable is not set. Databases 1 to 12 are
// this package's: 0 is frontdoor's, 13 pipeline's, 14 cache's and 15 worker's, whose tests run at the same time.
func testValkey(t *testing.T) *redis.Client {
	t.Helper()
	addr := os.Getenv("CHITOND_TEST_VALKEY")
	if addr == "" {
		t.Skip("CHITOND_TEST_VALKEY is not set")
	}
	db := 1 + int(nextDB.Add(1))%12
	c := newValkey(&redis.Options{Addr: addr, Password: "valkey", DB: db})
	if err := c.FlushDB(t.Context()).Err(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = c.FlushDB(context.Background()).Err()
		_ = c.Close()
	})
	return c
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func reserve(t *testing.T, c *Client, scanID, owner string) {
	t.Helper()
	err := c.Reserve(t.Context(), Reservation{ScanID: scanID, Owner: owner, QueueLimit: 100, OwnerShare: 40,
		Record: Job{Via: "api", Submitter: "u"}})
	if err != nil {
		t.Fatal(err)
	}
}

func activate(t *testing.T, c *Client, scanID string) {
	t.Helper()
	err := c.SetPhase(t.Context(), scanID, PhaseChange{From: PhaseReserved, To: PhaseActive,
		Set: Job{Stage: StagePrepare, Task: KindPrepare}})
	if err != nil {
		t.Fatal(err)
	}
}

func mustJob(t *testing.T, c *Client, scanID string) *Job {
	t.Helper()
	j, err := c.Job(t.Context(), scanID)
	if err != nil {
		t.Fatal(err)
	}
	if j == nil {
		t.Fatalf("%s: no job record", scanID)
	}
	return j
}

// queued reports whether the task with id is in queue q, in any state.
func queued(t *testing.T, rdb *redis.Client, q, id string) bool {
	t.Helper()
	_, err := asynq.NewInspectorFromRedisClient(rdb).GetTaskInfo(q, id)
	if err != nil && !errors.Is(err, asynq.ErrTaskNotFound) && !errors.Is(err, asynq.ErrQueueNotFound) {
		t.Fatal(err)
	}
	return err == nil
}

func members(t *testing.T, rdb *redis.Client, key string) []string {
	t.Helper()
	m, err := rdb.ZRange(t.Context(), key, 0, -1).Result()
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestJobRecordRoundTrip(t *testing.T) {
	rdb := testValkey(t)
	c := NewClient(rdb)
	want := Job{ID: "s1", Phase: "active", Stage: "parts", Task: "scan:resume", Group: "g", Owner: "o", Submitter: "u",
		Via: "webhook", Storage: "loc", Target: "a/b", Ref: true, Origin: `{"etag":"x"}`, InPlace: true,
		SHA256: "a", SHA1: "b", MD5: "c", Size: 1 << 40, Entropy: 7.951904585977, Format: "zip", Split: `{"stride":1}`, Profile: "p",
		WebhookJSON: `{"url":"u"}`, NoCache: true, Outcome: "clean", Reason: "r", Placed: "held", QueuedUntil: 1,
		Deadline: 2, WaitUntil: 3, ExpiresAt: 4, JobID: "j"}
	if err := rdb.HSet(t.Context(), jobKey("s1"), &want).Err(); err != nil {
		t.Fatal(err)
	}
	if got := mustJob(t, c, "s1"); *got != want {
		t.Errorf("round trip:\n got %+v\nwant %+v", *got, want)
	}
	if j, err := c.Job(t.Context(), "none"); j != nil || err != nil {
		t.Errorf("no record: %v, %v", j, err)
	}
}

func TestReserve(t *testing.T) {
	rdb := testValkey(t)
	c := NewClient(rdb)
	ctx := t.Context()
	r := func(id, owner, jobID string, limit, share int) error {
		return c.Reserve(ctx, Reservation{ScanID: id, Owner: owner, JobID: jobID, QueueLimit: limit, OwnerShare: share,
			Record: Job{Via: "webhook"}})
	}
	if err := r("s1", "o1", "job", 3, 50); err != nil {
		t.Fatal(err)
	}
	j := mustJob(t, c, "s1")
	if j.Phase != PhaseReserved || j.Owner != "o1" || j.Via != "webhook" || j.JobID != "job" {
		t.Errorf("record %+v", j)
	}
	if ttl := rdb.TTL(ctx, idemKey("o1", "job")).Val(); ttl <= 0 || ttl > keep {
		t.Errorf("idem TTL %v", ttl)
	}
	if err := r("s2", "o1", "job", 3, 50); !errors.Is(err, ErrInProgress) {
		t.Errorf("repeated jobId while reserved: %v, want ErrInProgress", err)
	}
	activate(t, c, "s1")
	var dup *DuplicateError
	if err := r("s2", "o1", "job", 3, 50); !errors.As(err, &dup) || dup.ScanID != "s1" {
		t.Errorf("repeated jobId after reserved: %v, want DuplicateError for s1", err)
	}
	// The owner's share is 50 % of 3, rounded up: 2.
	if err := r("s2", "o1", "", 3, 50); err != nil {
		t.Fatal(err)
	}
	if err := r("s3", "o1", "", 3, 50); !errors.Is(err, ErrOwnerShare) {
		t.Errorf("owner at its share: %v", err)
	}
	if err := r("s4", "o2", "", 3, 50); err != nil {
		t.Fatal(err)
	}
	if err := r("s5", "o3", "", 3, 50); !errors.Is(err, ErrQueueFull) {
		t.Errorf("queue at its limit: %v", err)
	}
	if n := len(members(t, rdb, admAllKey)); n != 3 {
		t.Errorf("adm:all has %d", n)
	}
	if mustCount(t, rdb, jobKey("s3"))+mustCount(t, rdb, jobKey("s5")) != 0 {
		t.Error("a refused scan has no record")
	}
}

func mustCount(t *testing.T, rdb *redis.Client, key string) int64 {
	t.Helper()
	return rdb.Exists(t.Context(), key).Val()
}

func TestRelease(t *testing.T) {
	rdb := testValkey(t)
	c := NewClient(rdb)
	ctx := t.Context()
	if err := c.Release(ctx, "none"); !errors.Is(err, ErrNotFound) {
		t.Errorf("no record: %v", err)
	}
	if err := c.Reserve(ctx, Reservation{ScanID: "s1", Owner: "o", JobID: "j", QueueLimit: 9, OwnerShare: 100}); err != nil {
		t.Fatal(err)
	}
	if err := c.StorePasswords(ctx, "s1", []string{"pw"}); err != nil {
		t.Fatal(err)
	}
	if err := c.Release(ctx, "s1"); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{jobKey("s1"), pwKey("s1"), idemKey("o", "j")} {
		if mustCount(t, rdb, k) != 0 {
			t.Errorf("%s left after release", k)
		}
	}
	if len(members(t, rdb, admAllKey))+len(members(t, rdb, admOwnerKey("o"))) != 0 {
		t.Error("adm entries left after release")
	}

	// idem: naming another scan is kept.
	if err := c.Reserve(ctx, Reservation{ScanID: "s2", Owner: "o", JobID: "j", QueueLimit: 9, OwnerShare: 100}); err != nil {
		t.Fatal(err)
	}
	rdb.Set(ctx, idemKey("o", "j"), "other", 0)
	if err := c.Release(ctx, "s2"); err != nil {
		t.Fatal(err)
	}
	if rdb.Get(ctx, idemKey("o", "j")).Val() != "other" {
		t.Error("release removed an idem: key naming another scan")
	}

	reserve(t, c, "s3", "o")
	activate(t, c, "s3")
	if err := c.Release(ctx, "s3"); !errors.Is(err, ErrPhase) {
		t.Errorf("active scan: %v, want ErrPhase", err)
	}
	reserve(t, c, "s4", "o")
	if err := c.Decide(ctx, "s4", OutcomeFailed, "cancelled"); err != nil {
		t.Fatal(err)
	}
	if err := c.Release(ctx, "s4"); !errors.Is(err, ErrAlreadyDecided) {
		t.Errorf("decided scan: %v, want ErrAlreadyDecided", err)
	}
}

func TestDecide(t *testing.T) {
	rdb := testValkey(t)
	c := NewClient(rdb)
	ctx := t.Context()
	if err := c.Decide(ctx, "none", OutcomeClean, ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("no record: %v", err)
	}
	reserve(t, c, "s1", "o")
	if err := c.Decide(ctx, "s1", OutcomeInfected, ""); err != nil {
		t.Fatal(err)
	}
	if err := c.Decide(ctx, "s1", OutcomeClean, ""); !errors.Is(err, ErrAlreadyDecided) {
		t.Errorf("second decision: %v", err)
	}
	if j := mustJob(t, c, "s1"); j.Outcome != OutcomeInfected {
		t.Errorf("outcome %q, want the first", j.Outcome)
	}
	reserve(t, c, "s2", "o")
	rdb.HSet(ctx, jobKey("s2"), "phase", PhaseDone)
	if err := c.Decide(ctx, "s2", OutcomeClean, ""); !errors.Is(err, ErrAlreadyDecided) {
		t.Errorf("done scan: %v", err)
	}
}

func TestSetPhase(t *testing.T) {
	rdb := testValkey(t)
	c := NewClient(rdb)
	ctx := t.Context()
	if err := c.SetPhase(ctx, "none", PhaseChange{From: PhaseReserved, To: PhaseActive}); !errors.Is(err, ErrNotFound) {
		t.Errorf("no record: %v", err)
	}
	if err := c.SetPhase(ctx, "x", PhaseChange{From: PhaseActive, To: PhaseDone}); err == nil {
		t.Error("a move setPhase does not make was accepted")
	}
	reserve(t, c, "s1", "o")
	err := c.SetPhase(ctx, "s1", PhaseChange{From: PhaseReserved, To: PhaseActive, SHA256: "h", Size: 9, Entropy: 7.25,
		Set: Job{Stage: StagePrepare, Task: KindPrepare}})
	if err != nil {
		t.Fatal(err)
	}
	j := mustJob(t, c, "s1")
	if j.Phase != PhaseActive || j.Stage != StagePrepare || j.Task != KindPrepare || j.SHA256 != "h" || j.Size != 9 || j.Entropy != 7.25 {
		t.Errorf("after the move: %+v", j)
	}

	// From the wrong phase: refused, but the upload's hashes are written.
	err = c.SetPhase(ctx, "s1", PhaseChange{From: PhaseReserved, To: PhaseActive, SHA256: "h2", Set: Job{Stage: StageScan}})
	if !errors.Is(err, ErrPhase) {
		t.Errorf("wrong from: %v", err)
	}
	if j := mustJob(t, c, "s1"); j.SHA256 != "h2" || j.Stage != StagePrepare {
		t.Errorf("hashes are written move or no move, the move's fields are not: %+v", j)
	}

	err = c.SetPhase(ctx, "s1", PhaseChange{From: PhaseActive, To: PhaseAwaitingPassword, Set: Job{WaitUntil: 99}})
	if err != nil || mustJob(t, c, "s1").WaitUntil != 99 {
		t.Errorf("entering the wait: %v", err)
	}
	err = c.SetPhase(ctx, "s1", PhaseChange{From: PhaseAwaitingPassword, To: PhaseActive, Passwords: []string{"secret"},
		Set: Job{Task: KindScanResume}})
	if err != nil {
		t.Fatal(err)
	}
	if rdb.Get(ctx, pwKey("s1")).Val() != `["secret"]` || mustJob(t, c, "s1").Task != KindScanResume {
		t.Error("leaving the wait stores pw: and the new task")
	}

	// No move: an active scan's fields are written, and only an active scan's.
	err = c.SetPhase(ctx, "s1", PhaseChange{From: PhaseActive, To: PhaseActive,
		Set: Job{Stage: StageScan, Task: KindScan, Format: "zip", Deadline: 42}})
	if err != nil {
		t.Fatal(err)
	}
	if j := mustJob(t, c, "s1"); j.Phase != PhaseActive || j.Stage != StageScan || j.Task != KindScan ||
		j.Format != "zip" || j.Deadline != 42 {
		t.Errorf("no move: %+v", j)
	}
	pws, err := c.Passwords(ctx, "s1")
	if err != nil || len(pws) != 1 || string(pws[0]) != "secret" {
		t.Errorf("passwords: %v", err)
	}
	pw := pws[0]
	// However it is logged, the password is not in the line.
	var line bytes.Buffer
	l := slog.New(slog.NewJSONHandler(&line, nil))
	l.Info("m", "password", pw)
	l.Info(fmt.Sprintf("password %v %s", pw, pw))
	l.Info("m", "job", struct{ Password obs.Secret }{pw})
	if strings.Contains(line.String(), "secret") {
		t.Errorf("the password is in a log line: %s", line.String())
	}
	if pw, err := c.Passwords(ctx, "none"); err != nil || pw != nil {
		t.Errorf("no password: %q, %v", pw, err)
	}
	reserve(t, c, "s2", "o")
	if err := c.SetPhase(ctx, "s2", PhaseChange{From: PhaseActive, To: PhaseActive, Set: Job{Stage: StageScan}}); !errors.Is(err, ErrPhase) {
		t.Errorf("no move on a reserved scan: %v", err)
	}
	if err := c.SetPhase(ctx, "none", PhaseChange{From: PhaseActive, To: PhaseActive, Set: Job{Stage: StageScan}}); !errors.Is(err, ErrNotFound) {
		t.Errorf("no move on no record: %v", err)
	}
	if n := rdb.Exists(ctx, jobKey("none")).Val(); n != 0 {
		t.Error("no move created a record")
	}

	if err := c.Decide(ctx, "s1", OutcomeFailed, "cancelled"); err != nil {
		t.Fatal(err)
	}
	err = c.SetPhase(ctx, "s1", PhaseChange{From: PhaseActive, To: PhaseActive, Set: Job{Stage: StageFinish}})
	if !errors.Is(err, ErrAlreadyDecided) || mustJob(t, c, "s1").Stage != StageScan {
		t.Errorf("no move on a decided scan: %v", err)
	}
	err = c.SetPhase(ctx, "s1", PhaseChange{From: PhaseActive, To: PhaseAwaitingPassword})
	if !errors.Is(err, ErrAlreadyDecided) {
		t.Errorf("decided scan: %v", err)
	}
}

// made records n parts as queued, as emit does.
func made(t *testing.T, rdb *redis.Client, scanID string, n int) {
	t.Helper()
	for i := range n {
		if err := rdb.HSet(t.Context(), partMadeKey(scanID), strconv.Itoa(i), "").Err(); err != nil {
			t.Fatal(err)
		}
	}
}

// A walk fills more than one part at a time, so parts are queued out of number order, and one rejected part way leaves
// numbers that were never queued. Either way the scan is decided once every queued part has a result, and not before.
func TestPartsOutOfOrder(t *testing.T) {
	rdb := testValkey(t)
	c := NewClient(rdb)
	ctx := t.Context()
	for name, numbers := range map[string][]int{"out of order": {2, 0, 1}, "a number left out": {3, 0, 2}} {
		id := strings.ReplaceAll(name, " ", "-")
		reserve(t, c, id, "o")
		activate(t, c, id)
		// Chunks have no hash, and are counted as bundles are.
		for i, n := range numbers {
			if err := c.emit(ctx, id, Part{N: n, SHA256: []string{"", "h", "h"}[i]}); err != nil {
				t.Fatal(err)
			}
		}
		if err := c.PartDone(ctx, id, "walk", PartResult{}, true); err != nil {
			t.Fatal(err)
		}
		for i, n := range numbers {
			if o := mustJob(t, c, id).Outcome; o != "" {
				t.Fatalf("%s: decided %q with %d of %d parts done", name, o, i, len(numbers))
			}
			if err := c.PartDone(ctx, id, strconv.Itoa(n), PartResult{}, false); err != nil {
				t.Fatal(err)
			}
		}
		if o := mustJob(t, c, id).Outcome; o != OutcomeClean {
			t.Errorf("%s: outcome %q, want clean", name, o)
		}
	}
}

func TestPartDone(t *testing.T) {
	rdb := testValkey(t)
	c := NewClient(rdb)
	ctx := t.Context()
	pd := func(id, key string, r PartResult, end bool) {
		t.Helper()
		if err := c.PartDone(ctx, id, key, r, end); err != nil {
			t.Fatal(err)
		}
	}
	outcome := func(id string) (string, string) {
		j := mustJob(t, c, id)
		return j.Outcome, j.Reason
	}
	start := func(id string, total int) {
		reserve(t, c, id, "o")
		activate(t, c, id)
		made(t, rdb, id, total)
	}

	if err := c.PartDone(ctx, "none", "0", PartResult{}, false); !errors.Is(err, ErrNotFound) {
		t.Errorf("no record: %v", err)
	}

	// Clean: every part in and the walk done, in any order; a repeated result is not counted.
	start("clean", 2)
	pd("clean", "0", PartResult{}, false)
	pd("clean", "0", PartResult{Infected: true}, false)
	pd("clean", "walk", PartResult{}, true)
	if o, _ := outcome("clean"); o != "" {
		t.Errorf("decided with a part missing: %q", o)
	}
	pd("clean", "1", PartResult{}, false)
	if o, _ := outcome("clean"); o != OutcomeClean {
		t.Errorf("outcome %q, want clean", o)
	}
	if !queued(t, rdb, "finish", "clean:finish") {
		t.Error("deciding queues finish")
	}
	if got := rdb.HGet(ctx, partKey("clean"), "done").Val(); got != "2" {
		t.Errorf("done = %s, want 2: the walk's entry and a repeat do not count", got)
	}

	// Infected decides at once.
	start("inf", 5)
	pd("inf", "3", PartResult{Infected: true, Detail: json.RawMessage(`{"sig":"x"}`)}, false)
	if o, _ := outcome("inf"); o != OutcomeInfected {
		t.Errorf("outcome %q, want infected", o)
	}
	rs, err := c.PartResults(ctx, "inf")
	if err != nil || string(rs["3"].Detail) != `{"sig":"x"}` {
		t.Errorf("kept result %v, %v", rs, err)
	}

	// Rejected wins over failed and PUA, with the first rejection reason.
	start("rej", 3)
	pd("rej", "0", PartResult{PUA: true}, false)
	pd("rej", "1", PartResult{Failed: true}, false)
	pd("rej", "2", PartResult{Rejected: true, Reason: "encrypted_no_password"}, true)
	if o, r := outcome("rej"); o != OutcomeRejected || r != "encrypted_no_password" {
		t.Errorf("outcome %q %q", o, r)
	}

	start("fail", 2)
	pd("fail", "0", PartResult{PUA: true}, false)
	pd("fail", "1", PartResult{Failed: true}, true)
	if o, r := outcome("fail"); o != OutcomeFailed || r != "part_failed" {
		t.Errorf("outcome %q %q", o, r)
	}

	// A PUA kept under whole before a walk counts, but does not decide.
	start("pua", 1)
	pd("pua", "whole", PartResult{PUA: true}, false)
	if o, _ := outcome("pua"); o != "" {
		t.Errorf("decided before the walk: %q", o)
	}
	pd("pua", "0", PartResult{}, true)
	if o, _ := outcome("pua"); o != OutcomePUA {
		t.Errorf("outcome %q, want pua", o)
	}

	// A whole scan decides inline.
	reserve(t, c, "whole", "o")
	activate(t, c, "whole")
	pd("whole", "whole", PartResult{}, true)
	if o, _ := outcome("whole"); o != OutcomeClean {
		t.Errorf("whole scan: %q, want clean", o)
	}

	// After the decision, a result is kept but decides nothing.
	pd("whole", "prepare", PartResult{Infected: true}, false)
	if o, _ := outcome("whole"); o != OutcomeClean {
		t.Errorf("outcome changed to %q", o)
	}
}

func TestComplete(t *testing.T) {
	rdb := testValkey(t)
	c := NewClient(rdb)
	ctx := t.Context()
	if err := c.Complete(ctx, "none"); !errors.Is(err, ErrNotFound) {
		t.Errorf("no record: %v", err)
	}
	reserve(t, c, "s1", "o")
	activate(t, c, "s1")
	if err := c.StorePasswords(ctx, "s1", []string{"pw"}); err != nil {
		t.Fatal(err)
	}
	if err := c.PartDone(ctx, "s1", "whole", PartResult{}, true); err != nil {
		t.Fatal(err)
	}
	if err := c.Complete(ctx, "s1"); err != nil {
		t.Fatal(err)
	}
	if mustJob(t, c, "s1").Phase != PhaseDone || mustCount(t, rdb, pwKey("s1")) != 0 {
		t.Error("complete sets done and deletes pw:")
	}
	if len(members(t, rdb, admAllKey))+len(members(t, rdb, admOwnerKey("o"))) != 0 {
		t.Error("complete removes the adm entries")
	}
	for _, k := range []string{jobKey("s1"), partKey("s1"), partDoneKey("s1")} {
		if ttl := rdb.TTL(ctx, k).Val(); ttl <= 0 || ttl > keep {
			t.Errorf("%s TTL %v, want up to 24 h", k, ttl)
		}
	}
}

// TestRules drives random sequences of calls, as ingress and workers would make them, and checks the system design's
// three rules after each.
func TestRules(t *testing.T) {
	rdb := testValkey(t)
	c := NewClient(rdb)
	ctx := t.Context()
	seed := rand.Uint64()                 //nolint:gosec // a test's random sequence, not a secret
	t.Logf("seed %d", seed)               // shown on failure, to replay the sequence
	rng := rand.New(rand.NewPCG(seed, 0)) //nolint:gosec // as above
	var ids []string                      // the scans that exist; a scan id is never reused
	first := map[string]string{}          // the first outcome seen for each scan
	alive := map[string]bool{}            // reserved and not yet completed or released
	forget := func(id string) {
		ids = slices.DeleteFunc(ids, func(x string) bool { return x == id })
	}

	finishIfDecided := func(id string) {
		j, _ := c.Job(ctx, id)
		if j != nil && j.Outcome != "" && j.Phase != PhaseReserved {
			if err := c.Enqueue(ctx, Task{Kind: KindFinish, ScanID: id}); err != nil {
				t.Fatal(err)
			}
		}
	}
	for step := range 2000 {
		op := rng.IntN(8)
		if len(ids) == 0 {
			op = 0
		}
		var id string
		if op == 0 {
			id = "s" + strconv.Itoa(step)
		} else {
			id = ids[rng.IntN(len(ids))]
		}
		drop := ""
		switch op {
		case 0:
			if err := c.Reserve(ctx, Reservation{ScanID: id, Owner: "o" + strconv.Itoa(rng.IntN(2)), QueueLimit: 3,
				OwnerShare: 70}); err == nil {
				ids = append(ids, id)
				alive[id] = true
			}
		case 1:
			if c.Release(ctx, id) == nil {
				alive[id] = false
				drop = id // checked once more, then gone
			}
		case 2:
			if c.Decide(ctx, id, []string{OutcomeFailed, OutcomeClean}[rng.IntN(2)], "x") == nil {
				finishIfDecided(id)
			}
		case 3:
			_ = c.SetPhase(ctx, id, PhaseChange{From: PhaseReserved, To: PhaseActive})
			finishIfDecided(id) // ingress queues finish for a scan decided while it was reserved
		case 4:
			_ = c.SetPhase(ctx, id, PhaseChange{From: PhaseActive, To: PhaseAwaitingPassword})
		case 5:
			made(t, rdb, id, 2)
			_ = c.PartDone(ctx, id, strconv.Itoa(rng.IntN(2)), PartResult{Infected: rng.IntN(5) == 0}, rng.IntN(2) == 0)
		case 6:
			if j, _ := c.Job(ctx, id); j != nil && j.Outcome != "" && j.Phase != PhaseReserved && j.Phase != PhaseDone {
				if err := c.Complete(ctx, id); err != nil {
					t.Fatal(err)
				}
				alive[id] = false
			}
		case 7:
			// A completed scan's keys expire.
			if j, _ := c.Job(ctx, id); j != nil && j.Phase == PhaseDone {
				rdb.Del(ctx, jobKey(id), partKey(id), partDoneKey(id), partMadeKey(id))
				_ = asynq.NewInspectorFromRedisClient(rdb).DeleteTask("finish", id+":finish")
				forget(id)
			}
		}

		all := members(t, rdb, admAllKey)
		for _, id := range ids {
			j, err := c.Job(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			// 1. outcome is written once.
			if j != nil && j.Outcome != "" {
				if f, ok := first[id]; ok && f != j.Outcome {
					t.Fatalf("step %d: %s outcome changed from %s to %s", step, id, f, j.Outcome)
				}
				first[id] = j.Outcome
			}
			// 2. a scan counts in adm:* from reserve until complete or release, and at no other time.
			counted := false
			for _, m := range all {
				counted = counted || m == id
			}
			if counted != alive[id] {
				t.Fatalf("step %d: %s in adm:all %v, unfinished %v", step, id, counted, alive[id])
			}
			// 3. a decided scan that is not done has finish queued, or an upload still arriving.
			if j != nil && j.Outcome != "" && j.Phase != PhaseDone && j.Phase != PhaseReserved &&
				!queued(t, rdb, "finish", id+":finish") {
				t.Fatalf("step %d: %s decided in phase %s without finish queued", step, id, j.Phase)
			}
		}
		if drop != "" {
			forget(drop)
		}
	}
}

func TestParts(t *testing.T) {
	rdb := testValkey(t)
	c := NewClient(rdb)
	ctx := t.Context()
	reserve(t, c, "s", "o")
	activate(t, c, "s")
	walk := func(hashes ...string) error {
		for n, h := range hashes {
			if err := c.emit(ctx, "s", Part{N: n, SHA256: h}); err != nil {
				return err
			}
		}
		return c.PartDone(ctx, "s", "walk", PartResult{}, true)
	}
	if err := c.emit(ctx, "s", Part{N: 0, SHA256: "h0"}); err != nil {
		t.Fatal(err)
	}
	if err := c.emit(ctx, "s", Part{N: 1, SHA256: "h1"}); err != nil {
		t.Fatal(err)
	}
	if err := c.PartDone(ctx, "s", "0", PartResult{}, false); err != nil {
		t.Fatal(err)
	}
	// The retry emits again from part 0: part 0 has a result and is not queued again.
	if err := walk("h0", "h1", "h2"); err != nil {
		t.Fatal(err)
	}
	if got := rdb.HLen(ctx, partMadeKey("s")).Val(); got != 3 {
		t.Errorf("%d parts recorded, want 3", got)
	}
	info, err := asynq.NewInspectorFromRedisClient(rdb).GetQueueInfo("part")
	if err != nil || info.Size != 3 {
		t.Errorf("part queue holds %v (%v), want 3 tasks", info, err)
	}
	for _, n := range []string{"1", "2"} {
		if err := c.PartDone(ctx, "s", n, PartResult{}, false); err != nil {
			t.Fatal(err)
		}
	}
	if o := mustJob(t, c, "s").Outcome; o != OutcomeClean {
		t.Errorf("outcome %q, want clean, decided once", o)
	}

	// A different bundle under a number decides part_failed.
	reserve(t, c, "d", "o")
	activate(t, c, "d")
	if err := c.emit(ctx, "d", Part{N: 0, SHA256: "a"}); err != nil {
		t.Fatal(err)
	}
	if err := c.emit(ctx, "d", Part{N: 0, SHA256: "b"}); !errors.Is(err, ErrPartChanged) {
		t.Errorf("different bundle: %v", err)
	}
	if j := mustJob(t, c, "d"); j.Outcome != OutcomeFailed || j.Reason != "part_failed" {
		t.Errorf("after a different bundle: %q %q", j.Outcome, j.Reason)
	}
	if !queued(t, rdb, "finish", "d:finish") {
		t.Error("finish is queued")
	}

	// So does one under a number that already has a result.
	reserve(t, c, "f", "o")
	activate(t, c, "f")
	if err := c.emit(ctx, "f", Part{N: 0, SHA256: "a"}); err != nil {
		t.Fatal(err)
	}
	if err := c.PartDone(ctx, "f", "0", PartResult{}, false); err != nil {
		t.Fatal(err)
	}
	if err := c.emit(ctx, "f", Part{N: 0, SHA256: "b"}); !errors.Is(err, ErrPartChanged) {
		t.Errorf("different bundle of a finished part: %v", err)
	}
	if j := mustJob(t, c, "f"); j.Outcome != OutcomeFailed || j.Reason != "part_failed" {
		t.Errorf("after a different bundle of a finished part: %q %q", j.Outcome, j.Reason)
	}
}

// recorder is Handlers that record what they were called with.
type recorder struct {
	mu    sync.Mutex
	calls []string
}

func (r *recorder) add(s string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, s)
}

func (r *recorder) got() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.calls...)
}

func (r *recorder) handlers() Handlers {
	return Handlers{
		Prepare: func(context.Context, *Job) error { r.add("prepare"); return nil },
		Scan:    func(context.Context, *Job, func(Part) error) error { r.add("scan"); return nil },
		Part:    func(context.Context, *Job, Part) (PartResult, error) { r.add("part"); return PartResult{}, nil },
		Finish:  func(context.Context, *Job) error { r.add("finish"); return nil },
		Place: func(context.Context, string, json.RawMessage) error {
			r.add("place")
			return nil
		},
		Callback: func(context.Context, string, json.RawMessage) error { r.add("callback"); return nil },
		Periodic: map[string]func(context.Context) error{
			KindLost:      func(context.Context) error { r.add("lost"); return nil },
			KindStorage:   func(context.Context) error { r.add("storage"); return nil },
			KindRetention: func(context.Context) error { r.add("retention"); return nil },
		},
		FinishGaveUp: func(context.Context, *Job) error { r.add("finishGaveUp"); return nil },
		PlaceGaveUp:  func(context.Context, string, json.RawMessage) error { r.add("placeGaveUp"); return nil },
	}
}

func TestWrapper(t *testing.T) {
	rdb := testValkey(t)
	ctx := t.Context()
	rec := &recorder{}
	s := NewServer(rdb, rec.handlers(), 2, 2, time.Second, quiet())
	c := s.c
	max := config.MaxAttempts

	// No record: nothing to do.
	if err := s.run(ctx, Task{Kind: KindPrepare, ScanID: "none"}, 0); err != nil || len(rec.got()) != 0 {
		t.Errorf("no record: %v, %v", err, rec.got())
	}

	// Giving up prepare: fetch_failed without sha256, part_failed with it; finish queued; set aside.
	for _, tc := range []struct{ sha, reason string }{{"", "fetch_failed"}, {"h", "part_failed"}} {
		id := "give-" + tc.reason
		reserve(t, c, id, "o")
		activate(t, c, id)
		rdb.HSet(ctx, jobKey(id), "sha256", tc.sha)
		if err := s.run(ctx, Task{Kind: KindPrepare, ScanID: id}, max); !errors.Is(err, errGaveUp) {
			t.Errorf("%s: %v, want gave up", id, err)
		}
		if j := mustJob(t, c, id); j.Outcome != OutcomeFailed || j.Reason != tc.reason {
			t.Errorf("%s: %q %q", id, j.Outcome, j.Reason)
		}
		if !queued(t, rdb, "finish", id+":finish") {
			t.Errorf("%s: finish not queued", id)
		}
	}

	// Giving up a part counts it failed.
	reserve(t, c, "gp", "o")
	activate(t, c, "gp")
	made(t, rdb, "gp", 1)
	if err := c.PartDone(ctx, "gp", "walk", PartResult{}, true); err != nil {
		t.Fatal(err)
	}
	if err := s.run(ctx, Task{Kind: KindPart, ScanID: "gp", N: 0}, max); !errors.Is(err, errGaveUp) {
		t.Errorf("part: %v", err)
	}
	if j := mustJob(t, c, "gp"); j.Outcome != OutcomeFailed || j.Reason != "part_failed" {
		t.Errorf("part given up: %q %q", j.Outcome, j.Reason)
	}

	// Giving up finish and place calls their handlers; periodic tasks are set aside; callback never gives up.
	if err := s.run(ctx, Task{Kind: KindFinish, ScanID: "gp"}, max); !errors.Is(err, errGaveUp) {
		t.Errorf("finish: %v", err)
	}
	if err := s.run(ctx, Task{Kind: KindPlace, ScanID: "gp"}, max); !errors.Is(err, errGaveUp) {
		t.Errorf("place: %v", err)
	}
	if err := s.run(ctx, Task{Kind: KindLost, Period: "p"}, max); !errors.Is(err, errGaveUp) {
		t.Errorf("lost: %v", err)
	}
	if err := s.run(ctx, Task{Kind: KindCallback, ScanID: "gp"}, max*10); err != nil {
		t.Errorf("callback: %v", err)
	}
	if got := fmt.Sprint(rec.got()); got != "[finishGaveUp placeGaveUp callback]" {
		t.Errorf("handlers called: %s", got)
	}

	// A decided scan's prepare, scan and part do nothing but queue finish.
	rec.calls = nil
	reserve(t, c, "dec", "o")
	activate(t, c, "dec")
	if err := c.Decide(ctx, "dec", OutcomeFailed, "cancelled"); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{KindPrepare, KindScan, KindPart} {
		if err := s.run(ctx, Task{Kind: k, ScanID: "dec"}, 0); err != nil {
			t.Errorf("%s: %v", k, err)
		}
	}
	if len(rec.got()) != 0 || !queued(t, rdb, "finish", "dec:finish") {
		t.Errorf("decided: handlers %v", rec.got())
	}

	// Moved on: a prepare task once the scan is at scan makes sure the named task is queued, and does nothing.
	reserve(t, c, "mv", "o")
	activate(t, c, "mv")
	rdb.HSet(ctx, jobKey("mv"), "stage", StageScan, "task", KindScan)
	if err := s.run(ctx, Task{Kind: KindPrepare, ScanID: "mv"}, 0); err != nil {
		t.Fatal(err)
	}
	if len(rec.got()) != 0 || !queued(t, rdb, "scan", "mv:scan") {
		t.Errorf("moved on: handlers %v", rec.got())
	}
	// ... and a scan task once its stage is parts does nothing.
	rdb.HSet(ctx, jobKey("mv"), "stage", StageParts)
	if err := s.run(ctx, Task{Kind: KindScan, ScanID: "mv"}, 0); err != nil || len(rec.got()) != 0 {
		t.Errorf("stage past scan: %v, %v", err, rec.got())
	}
	// ... while one for the current stage runs.
	rdb.HSet(ctx, jobKey("mv"), "stage", StageScan)
	if err := s.run(ctx, Task{Kind: KindScan, ScanID: "mv"}, 0); err != nil || fmt.Sprint(rec.got()) != "[scan]" {
		t.Errorf("current stage: %v, %v", err, rec.got())
	}
}

func TestStopCheck(t *testing.T) {
	rdb := testValkey(t)
	ctx := t.Context()
	cancelled := make(chan time.Time, 1)
	h := Handlers{Prepare: func(ctx context.Context, _ *Job) error {
		<-ctx.Done()
		cancelled <- time.Now()
		return ctx.Err()
	}}
	s := NewServer(rdb, h, 1, 1, time.Second, quiet())
	s.stopCheck = 50 * time.Millisecond
	reserve(t, s.c, "s", "o")
	activate(t, s.c, "s")

	var decidedAt time.Time
	go func() {
		time.Sleep(100 * time.Millisecond)
		decidedAt = time.Now()
		_ = s.c.Decide(ctx, "s", OutcomeFailed, "cancelled")
	}()
	if err := s.run(ctx, Task{Kind: KindPrepare, ScanID: "s"}, 0); err != nil {
		t.Errorf("a stopped task ends successfully: %v", err)
	}
	if d := (<-cancelled).Sub(decidedAt); d > 2*s.stopCheck {
		t.Errorf("cancelled %v after the decision, want within stop_check (%v)", d, s.stopCheck)
	}
	if !queued(t, rdb, "finish", "s:finish") {
		t.Error("finish is queued")
	}
}

// runServer runs s until the test ends, and returns a function that stops it and waits for Run to return.
func runServer(t *testing.T, s *Server) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	var once sync.Once
	stop = func() {
		once.Do(func() {
			cancel()
			if err := <-done; err != nil {
				t.Error(err)
			}
		})
	}
	t.Cleanup(stop)
	return stop
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestNotYetDoesNotUseARetry(t *testing.T) {
	rdb := testValkey(t)
	var calls atomic.Int32
	retries := make(chan int, 2)
	h := Handlers{Prepare: func(ctx context.Context, _ *Job) error {
		n, _ := asynq.GetRetryCount(ctx)
		retries <- n
		if calls.Add(1) == 1 {
			return ErrNotYet
		}
		return nil
	}}
	s := NewServer(rdb, h, 1, 1, time.Second, quiet())
	s.retryDelay = time.Second
	reserve(t, s.c, "s", "o")
	activate(t, s.c, "s")
	runServer(t, s)
	if err := s.c.Enqueue(t.Context(), Task{Kind: KindPrepare, ScanID: "s"}); err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		select {
		case n := <-retries:
			if n != 0 {
				t.Errorf("take %d: retry count %d, want 0", i+1, n)
			}
		case <-time.After(15 * time.Second):
			t.Fatalf("take %d did not happen", i+1)
		}
	}
}

func TestPeriodic(t *testing.T) {
	rdb := testValkey(t)
	rec := &recorder{}
	s := NewServer(rdb, rec.handlers(), 1, 4, time.Second, quiet())
	runServer(t, s)
	ctx := t.Context()

	at := time.Date(2026, 12, 11, 3, 17, 0, 0, time.UTC)
	var wg sync.WaitGroup
	for range 8 { // eight workers at the same minute
		wg.Go(func() { NewClient(rdb).queuePeriod(ctx, at, allKinds, quiet()) })
	}
	wg.Wait()
	count := func(kind string) int {
		n := 0
		for _, c := range rec.got() {
			if c == kind {
				n++
			}
		}
		return n
	}
	eventually(t, "the period's tasks", func() bool { return count("lost")+count("storage")+count("retention") == 3 })
	for _, id := range []string{"lost:2026-12-11T03:17Z", "storage:2026-12-11T03:17Z", "retention:2026-12-11"} {
		if !queued(t, rdb, "maintenance", id) {
			t.Errorf("%s is not kept until its period ends", id)
		}
	}

	// A late worker, still in the same period, does not run it again.
	NewClient(rdb).queuePeriod(ctx, at.Add(40*time.Second), allKinds, quiet())
	time.Sleep(500 * time.Millisecond)
	if count("lost") != 1 || count("storage") != 1 || count("retention") != 1 {
		t.Errorf("ran %v", rec.got())
	}

	// The next minute is a new period; retention is not, until the next day.
	NewClient(rdb).queuePeriod(ctx, at.Add(time.Minute), allKinds, quiet())
	eventually(t, "the next minute", func() bool { return count("lost") == 2 && count("storage") == 2 })
	if count("retention") != 1 {
		t.Errorf("retention ran %d times", count("retention"))
	}
}

func TestShutdown(t *testing.T) {
	rdb := testValkey(t)
	started := make(chan string, 2)
	var finished atomic.Bool
	h := Handlers{Prepare: func(_ context.Context, j *Job) error {
		started <- j.ID
		time.Sleep(300 * time.Millisecond)
		finished.Store(true)
		return nil
	}}
	s := NewServer(rdb, h, 2, 1, 5*time.Second, quiet())
	ctx := t.Context()
	for _, id := range []string{"a", "b"} {
		reserve(t, s.c, id, "o")
		activate(t, s.c, id)
	}
	stop := runServer(t, s)
	if err := s.c.Enqueue(ctx, Task{Kind: KindPrepare, ScanID: "a"}); err != nil {
		t.Fatal(err)
	}
	<-started
	stopped := make(chan struct{})
	go func() { stop(); close(stopped) }()
	time.Sleep(50 * time.Millisecond) // the server has the signal
	if err := s.c.Enqueue(ctx, Task{Kind: KindPrepare, ScanID: "b"}); err != nil {
		t.Fatal(err)
	}
	<-stopped
	if !finished.Load() {
		t.Error("Run returned before the running task finished")
	}
	select {
	case id := <-started:
		t.Errorf("%s was taken after the signal", id)
	default:
	}
}

func TestValkeyHook(t *testing.T) {
	rdb := testValkey(t)
	ctx := t.Context()
	up := obs.DependencyUp.WithLabelValues("valkey")
	up.Set(0)
	if err := rdb.Ping(ctx).Err(); err != nil {
		t.Fatal(err)
	}
	if v := testutil.ToFloat64(up); v != 1 {
		t.Errorf("after a command succeeded: %v, want 1", v)
	}
	up.Set(0)
	rdb.Set(ctx, "str", "x", 0)
	up.Set(0)
	if err := rdb.HGet(ctx, "str", "f").Err(); err == nil {
		t.Fatal("HGET on a string succeeded")
	}
	if v := testutil.ToFloat64(up); v != 0 {
		t.Errorf("after an answered error: %v, want unchanged 0", v)
	}
}

func TestMetrics(t *testing.T) {
	rdb := testValkey(t)
	ctx := t.Context()
	var busy float64
	h := Handlers{Prepare: func(context.Context, *Job) error {
		busy = testutil.ToFloat64(obs.WorkerSlotsBusy)
		return nil
	}}
	s := NewServer(rdb, h, 1, 1, time.Second, quiet())
	reserve(t, s.c, "s", "o")
	activate(t, s.c, "s")

	before := testutil.ToFloat64(obs.WorkerSlotsBusy)
	if err := s.handle(ctx, envelope{Task: Task{Kind: KindPrepare, ScanID: "s"}, Queued: time.Now().UnixMilli()}, 0); err != nil {
		t.Fatal(err)
	}
	if busy != before+1 || testutil.ToFloat64(obs.WorkerSlotsBusy) != before {
		t.Errorf("worker_slots_busy %v while running, from %v", busy, before)
	}

	aside := obs.TasksSetAside.WithLabelValues("part")
	n := testutil.ToFloat64(aside)
	if err := s.handle(ctx, envelope{Task: Task{Kind: KindPart, ScanID: "s"}}, config.MaxAttempts); !errors.Is(err, errGaveUp) {
		t.Fatal(err)
	}
	if testutil.ToFloat64(aside) != n+1 {
		t.Error("giving up adds to tasks_set_aside_total")
	}

	for i := range 3 {
		if err := s.c.Enqueue(ctx, Task{Kind: KindPrepare, ScanID: "q" + strconv.Itoa(i)}); err != nil {
			t.Fatal(err)
		}
	}
	refreshQueueMetrics(asynq.NewInspectorFromRedisClient(rdb))
	if v := testutil.ToFloat64(obs.QueueDepth.WithLabelValues("prepare")); v != 3 {
		t.Errorf("queue_depth{prepare} = %v, want 3", v)
	}
	if v := testutil.ToFloat64(obs.QueueDepth.WithLabelValues("callback")); v != 0 {
		t.Errorf("queue_depth{callback} = %v, want 0", v)
	}
	if v := testutil.ToFloat64(obs.QueueOldestAge.WithLabelValues("prepare")); v < 0 {
		t.Errorf("queue_oldest_age_seconds{prepare} = %v", v)
	}
}

func TestSetNoCache(t *testing.T) {
	c := NewClient(testValkey(t))
	ctx := t.Context()
	if err := c.SetNoCache(ctx, "none"); !errors.Is(err, ErrNotFound) {
		t.Errorf("no record: %v", err)
	}
	reserve(t, c, "s1", "o")
	if j := mustJob(t, c, "s1"); j.NoCache {
		t.Fatal("nocache before it was set")
	}
	for range 2 {
		if err := c.SetNoCache(ctx, "s1"); err != nil {
			t.Fatal(err)
		}
	}
	if j := mustJob(t, c, "s1"); !j.NoCache {
		t.Error("nocache not set")
	}
	// Whatever the scan's phase and outcome.
	if err := c.Decide(ctx, "s1", OutcomeClean, ""); err != nil {
		t.Fatal(err)
	}
	if err := c.SetNoCache(ctx, "s1"); err != nil {
		t.Errorf("a decided scan: %v", err)
	}
}

// A callback that asks to be tried again is scheduled for when it says, and the wait never passes Until.
func TestCallbackRetry(t *testing.T) {
	rdb := testValkey(t)
	h := Handlers{Callback: func(_ context.Context, scanID string, _ json.RawMessage) error {
		r := &RetryError{After: 3 * time.Hour, Err: errors.New("cause")}
		if scanID == "until" {
			r.Until = time.Now().Add(20 * time.Minute)
		}
		return r
	}}
	s := NewServer(rdb, h, 1, 2, time.Second, quiet())
	runServer(t, s)
	in := asynq.NewInspectorFromRedisClient(rdb)
	for id, want := range map[string]time.Duration{"after": 3 * time.Hour, "until": 20 * time.Minute} {
		if err := s.c.Enqueue(t.Context(), Task{Kind: KindCallback, ScanID: id}); err != nil {
			t.Fatal(err)
		}
		var info *asynq.TaskInfo
		eventually(t, "the retry of "+id, func() bool {
			var err error
			info, err = in.GetTaskInfo("callback", id+":callback")
			return err == nil && info.State == asynq.TaskStateRetry
		})
		if d := time.Until(info.NextProcessAt); d > want || d < want-time.Minute {
			t.Errorf("%s: next in %v, want %v", id, d, want)
		}
		if info.Retried != 1 {
			t.Errorf("%s: retried %d", id, info.Retried)
		}
	}
}

// TestTaskQueued: a task to run is queued; none, one completed and one set aside are not, and can be queued again.
func TestTaskQueued(t *testing.T) {
	rdb := testValkey(t)
	ctx := t.Context()
	release := make(chan struct{})
	var ranDone atomic.Int32
	h := Handlers{Callback: func(ctx context.Context, scanID string, _ json.RawMessage) error {
		switch scanID {
		case "done":
			ranDone.Add(1)
		case "retry":
			return &RetryError{After: time.Hour, Err: errors.New("cause")}
		case "busy":
			select {
			case <-release:
			case <-ctx.Done():
			}
		}
		return nil
	}}
	s := NewServer(rdb, h, 1, 2, time.Second, quiet())
	c := s.c
	in := asynq.NewInspectorFromRedisClient(rdb)
	queued := func(id string) bool {
		t.Helper()
		ok, err := c.TaskQueued(ctx, KindCallback, id)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	state := func(id string) asynq.TaskState {
		info, err := in.GetTaskInfo("callback", id+":callback")
		if err != nil {
			return 0
		}
		return info.State
	}

	if queued("none") {
		t.Error("no task")
	}
	// Pending and scheduled, before any server runs.
	must(t, c.Enqueue(ctx, Task{Kind: KindCallback, ScanID: "pending"}))
	must(t, c.enqueue(ctx, Task{Kind: KindCallback, ScanID: "later"}, asynq.ProcessIn(time.Hour)))
	if !queued("pending") || !queued("later") {
		t.Errorf("pending %v, scheduled %v", queued("pending"), queued("later"))
	}
	// Set aside: not queued, and the question leaves it; Enqueue does nothing for its id, and Requeue frees it first.
	must(t, c.Enqueue(ctx, Task{Kind: KindCallback, ScanID: "aside"}))
	if err := in.ArchiveTask("callback", "aside:callback"); err != nil {
		t.Fatal(err)
	}
	if queued("aside") || state("aside") != asynq.TaskStateArchived {
		t.Errorf("a task set aside: queued %v, state %v", queued("aside"), state("aside"))
	}
	must(t, c.Enqueue(ctx, Task{Kind: KindCallback, ScanID: "aside"}))
	if state("aside") != asynq.TaskStateArchived {
		t.Errorf("Enqueue changed it: %v", state("aside"))
	}
	must(t, c.Requeue(ctx, Task{Kind: KindCallback, ScanID: "aside"}))
	if state("aside") != asynq.TaskStatePending || !queued("aside") {
		t.Errorf("Requeue: %v", state("aside"))
	}
	// One still to run is left as it is.
	must(t, c.Requeue(ctx, Task{Kind: KindCallback, ScanID: "later"}))
	if state("later") != asynq.TaskStateScheduled {
		t.Errorf("Requeue of a scheduled task: %v", state("later"))
	}
	must(t, in.DeleteTask("callback", "aside:callback"))
	must(t, in.DeleteTask("callback", "pending:callback"))

	// Running, retrying and completed, with a server.
	must(t, c.Enqueue(ctx, Task{Kind: KindCallback, ScanID: "busy"}))
	must(t, c.Enqueue(ctx, Task{Kind: KindCallback, ScanID: "retry"}))
	must(t, c.enqueue(ctx, Task{Kind: KindCallback, ScanID: "done"}, asynq.Retention(time.Hour)))
	runServer(t, s)
	eventually(t, "the three states", func() bool {
		return state("busy") == asynq.TaskStateActive && state("retry") == asynq.TaskStateRetry &&
			state("done") == asynq.TaskStateCompleted
	})
	if !queued("busy") || !queued("retry") {
		t.Errorf("running %v, retrying %v", queued("busy"), queued("retry"))
	}
	if queued("done") {
		t.Error("a completed task")
	}
	must(t, c.Requeue(ctx, Task{Kind: KindCallback, ScanID: "done"}))
	eventually(t, "the completed task queued again and run again", func() bool { return ranDone.Load() == 2 })
	close(release)

	if _, err := c.TaskQueued(ctx, "nonsense", "x"); err == nil {
		t.Error("an unknown kind")
	}
}

// TestAdmitted: Admitted lists what Reserve added, with when; Unadmit removes a scan from both sets, leaving the rest.
func TestAdmitted(t *testing.T) {
	rdb := testValkey(t)
	ctx := t.Context()
	c := NewClient(rdb)
	at := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	for i, id := range []string{"a", "b", "c"} {
		c.now = func() time.Time { return at.Add(time.Duration(i) * time.Minute) }
		must(t, c.Reserve(ctx, Reservation{ScanID: id, Owner: "g-1", QueueLimit: 10, OwnerShare: 100}))
	}
	got, err := c.Admitted(ctx)
	must(t, err)
	if len(got) != 3 || got[0].ScanID != "a" || !got[0].At.Equal(at) || got[2].ScanID != "c" || !got[2].At.Equal(at.Add(2*time.Minute)) {
		t.Errorf("Admitted %+v", got)
	}
	must(t, c.Unadmit(ctx, "b", "g-1"))
	must(t, c.Unadmit(ctx, "b", "g-1"))
	must(t, c.Unadmit(ctx, "c", ""))
	all, _ := rdb.ZRange(ctx, admAllKey, 0, -1).Result()
	owner, _ := rdb.ZRange(ctx, admOwnerKey("g-1"), 0, -1).Result()
	if !slices.Equal(all, []string{"a"}) || !slices.Equal(owner, []string{"a", "c"}) {
		t.Errorf("adm:all %v, adm:owner %v", all, owner)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// allKinds is every periodic kind.
var allKinds = []string{KindLost, KindRetention, KindStorage}

// TestPeriodicKinds: only the kinds given are queued, so none for which there is no handler; a task of a kind with
// none is an error, and counts towards giving up.
func TestPeriodicKinds(t *testing.T) {
	rdb := testValkey(t)
	ctx := t.Context()
	at := time.Date(2026, 12, 11, 3, 17, 0, 0, time.UTC)
	NewClient(rdb).queuePeriod(ctx, at, []string{KindLost, KindRetention}, quiet())
	for id, want := range map[string]bool{"lost:2026-12-11T03:17Z": true, "retention:2026-12-11": true,
		"storage:2026-12-11T03:17Z": false} {
		if got := queued(t, rdb, "maintenance", id); got != want {
			t.Errorf("%s queued: %v, want %v", id, got, want)
		}
	}
	NewClient(rdb).queuePeriod(ctx, at.Add(24*time.Hour), []string{KindLost}, quiet())
	if queued(t, rdb, "maintenance", "retention:2026-12-12") {
		t.Error("retention is queued with no handler for it")
	}
	NewClient(rdb).queuePeriod(ctx, at.Add(time.Minute), []string{KindStorage}, quiet())
	if queued(t, rdb, "maintenance", "lost:2026-12-11T03:18Z") || !queued(t, rdb, "maintenance", "storage:2026-12-11T03:18Z") {
		t.Error("only the kinds given")
	}

	s := NewServer(rdb, Handlers{Periodic: map[string]func(context.Context) error{}}, 1, 1, time.Second, quiet())
	if err := s.run(ctx, Task{Kind: KindStorage, Period: "x"}, 0); err == nil || errors.Is(err, errGaveUp) {
		t.Errorf("a periodic task with no handler: %v", err)
	}
	if err := s.run(ctx, Task{Kind: KindStorage, Period: "x"}, config.MaxAttempts); !errors.Is(err, errGaveUp) {
		t.Errorf("given up: %v", err)
	}
}

// TestAdmission: with a low queue limit, concurrent reservations never pass it, a refused one leaves nothing counted,
// and admission accepts again once scans complete or are released.
func TestAdmission(t *testing.T) {
	rdb := testValkey(t)
	c := NewClient(rdb)
	ctx := t.Context()
	const limit, tries = 5, 60
	reserve := func(id, owner string) error {
		return c.Reserve(ctx, Reservation{ScanID: id, Owner: owner, QueueLimit: limit, OwnerShare: 100, Record: Job{Via: "api"}})
	}

	// Many owners at once: exactly the limit is admitted, the rest are refused with ErrQueueFull, and nothing else.
	var wg sync.WaitGroup
	var admitted, refused, other atomic.Int32
	for i := range tries {
		wg.Go(func() {
			switch err := reserve(fmt.Sprintf("s%02d", i), fmt.Sprintf("o%02d", i%7)); {
			case err == nil:
				admitted.Add(1)
			case errors.Is(err, ErrQueueFull), errors.Is(err, ErrOwnerShare):
				refused.Add(1)
			default:
				other.Add(1)
			}
		})
	}
	wg.Wait()
	if admitted.Load() != limit || refused.Load() != tries-limit || other.Load() != 0 {
		t.Fatalf("admitted %d, refused %d, other %d; want %d, %d, 0", admitted.Load(), refused.Load(), other.Load(),
			limit, tries-limit)
	}
	ids := members(t, rdb, admAllKey)
	if len(ids) != limit {
		t.Fatalf("adm:all has %d, want %d", len(ids), limit)
	}
	// A refused scan leaves nothing: no record, no entry in either set.
	inAll := map[string]bool{}
	for _, id := range ids {
		inAll[id] = true
	}
	owners := 0
	for i := range tries {
		id := fmt.Sprintf("s%02d", i)
		if !inAll[id] && mustCount(t, rdb, jobKey(id)) != 0 {
			t.Errorf("%s was refused and has a record", id)
		}
	}
	for o := range 7 {
		owners += len(members(t, rdb, admOwnerKey(fmt.Sprintf("o%02d", o))))
	}
	if owners != limit {
		t.Errorf("the owners' sets hold %d entries, want %d", owners, limit)
	}

	// One owner's share, concurrently: never past it either.
	rdb.Del(ctx, admAllKey)
	for o := range 7 {
		rdb.Del(ctx, admOwnerKey(fmt.Sprintf("o%02d", o)))
	}
	var one atomic.Int32
	for i := range tries {
		wg.Go(func() {
			err := c.Reserve(ctx, Reservation{ScanID: fmt.Sprintf("t%02d", i), Owner: "solo", QueueLimit: 100, OwnerShare: 4})
			if err == nil {
				one.Add(1)
			}
		})
	}
	wg.Wait()
	if one.Load() != 4 {
		t.Errorf("one owner was admitted %d times, want its share of 4", one.Load())
	}

	// It accepts again once scans complete, and once they are released.
	rdb.Del(ctx, admAllKey, admOwnerKey("solo"))
	for i := range limit {
		id := fmt.Sprintf("u%d", i)
		if err := reserve(id, "o1"); err != nil {
			t.Fatal(err)
		}
	}
	if err := reserve("u-over", "o2"); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("at the limit: %v", err)
	}
	activate(t, c, "u0")
	must(t, c.Complete(ctx, "u0"))
	must(t, c.Release(ctx, "u1"))
	if err := reserve("u-after-1", "o2"); err != nil {
		t.Errorf("after a scan completed: %v", err)
	}
	if err := reserve("u-after-2", "o2"); err != nil {
		t.Errorf("after a scan was released: %v", err)
	}
	if err := reserve("u-after-3", "o2"); !errors.Is(err, ErrQueueFull) {
		t.Errorf("full again: %v", err)
	}
}

// A queue that has gone, or has not been made yet, reads zero: the gauge is not left at the value it last had.
func TestQueueMetricsOfAGoneQueue(t *testing.T) {
	rdb := testValkey(t)
	in := asynq.NewInspectorFromRedisClient(rdb)
	obs.QueueDepth.WithLabelValues("callback").Set(7)
	obs.QueueOldestAge.WithLabelValues("callback").Set(7)
	refreshQueueMetrics(in)
	if v := testutil.ToFloat64(obs.QueueDepth.WithLabelValues("callback")); v != 0 {
		t.Errorf("queue_depth{callback} = %v with no such queue", v)
	}
	if v := testutil.ToFloat64(obs.QueueOldestAge.WithLabelValues("callback")); v != 0 {
		t.Errorf("queue_oldest_age_seconds{callback} = %v with no such queue", v)
	}
}

// The passwords of a scan are kept as a list, in the order they were given; a value that is no list is an error that
// does not quote it.
func TestPasswordsAreAnOrderedList(t *testing.T) {
	rdb := testValkey(t)
	c := NewClient(rdb)
	ctx := t.Context()
	if err := c.StorePasswords(ctx, "s1", []string{"b", "a", "c d"}); err != nil {
		t.Fatal(err)
	}
	if got := rdb.Get(ctx, pwKey("s1")).Val(); got != `["b","a","c d"]` {
		t.Errorf("stored %q", got)
	}
	got, err := c.Passwords(ctx, "s1")
	if err != nil || len(got) != 3 || got[0] != "b" || got[1] != "a" || got[2] != "c d" {
		t.Errorf("read back %q, %v", got, err)
	}
	if err := rdb.Set(ctx, pwKey("old"), "plain", 0).Err(); err != nil {
		t.Fatal(err)
	}
	if got, err := c.Passwords(ctx, "old"); err == nil || got != nil || strings.Contains(err.Error(), "plain") {
		t.Errorf("a value that is no list: %q, %v", got, err)
	}
	if got, err := c.Passwords(ctx, "none"); err != nil || got != nil {
		t.Errorf("no password: %q, %v", got, err)
	}
	// Leaving a wait stores them as a list too.
	reserve(t, c, "s2", "o")
	activate(t, c, "s2")
	for _, to := range []string{PhaseAwaitingPassword} {
		if err := c.SetPhase(ctx, "s2", PhaseChange{From: PhaseActive, To: to, Set: Job{WaitUntil: 9}}); err != nil {
			t.Fatal(err)
		}
	}
	err = c.SetPhase(ctx, "s2", PhaseChange{From: PhaseAwaitingPassword, To: PhaseActive, Passwords: []string{"x", "y"},
		Set: Job{Task: KindScanResume}})
	if got, err2 := c.Passwords(ctx, "s2"); err != nil || err2 != nil || len(got) != 2 || got[1] != "y" {
		t.Errorf("after a wait: %q, %v, %v", got, err, err2)
	}
}

// Backlog counts the pending and the active tasks of the five scanning queues, and not those of the others.
func TestBacklog(t *testing.T) {
	rdb := testValkey(t)
	ctx := t.Context()
	c := NewClient(rdb)

	empty, err := c.Backlog(ctx)
	if err != nil || empty != (Backlog{}) {
		t.Fatalf("an empty deployment: %+v, %v", empty, err)
	}

	for _, task := range []Task{
		{Kind: KindPrepare, ScanID: "a"}, {Kind: KindPrepare, ScanID: "b"}, {Kind: KindScan, ScanID: "c"},
		{Kind: KindCallback, ScanID: "d"}, // not a scanning queue
	} {
		if err := c.Enqueue(ctx, task); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(1100 * time.Millisecond) // the oldest task's age is in whole seconds
	got, err := c.Backlog(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got.Waiting != 3 || got.Running != 0 || got.OldestWait < time.Second {
		t.Errorf("three tasks waiting: %+v", got)
	}
	if d := got.Demand(2); d != 2 {
		t.Errorf("demand of 3 tasks over 2 slots = %d, want 2", d)
	}
}

// A task a worker has taken is running and no longer waiting.
func TestBacklogCountsRunningTasks(t *testing.T) {
	rdb := testValkey(t)
	c := NewClient(rdb)
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	h := Handlers{Prepare: func(context.Context, *Job) error {
		started <- struct{}{}
		<-release
		return nil
	}}
	s := NewServer(rdb, h, 1, 1, time.Second, quiet())
	for _, id := range []string{"a", "b"} {
		reserve(t, s.c, id, "o")
		activate(t, s.c, id)
		if err := c.Enqueue(t.Context(), Task{Kind: KindPrepare, ScanID: id}); err != nil {
			t.Fatal(err)
		}
	}
	runServer(t, s)
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("no task started")
	}
	got, err := c.Backlog(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if got.Running != 1 || got.Waiting != 1 {
		t.Errorf("two tasks, one slot: %+v, want 1 running and 1 waiting", got)
	}
}

// The counters are shared: what one pod writes, another reads; they expire; and an idle second reads as zero.
func TestRateThroughValkey(t *testing.T) {
	rdb := testValkey(t)
	ctx := t.Context()
	at := time.Unix(2_000_000, 0)
	pod := func() *Rate { return newRate(valkeyRates{rdb}, quiet(), func() time.Time { return at }) }
	a, b := pod(), pod()
	for range 30 {
		a.Count()
	}
	for range 20 {
		b.Count()
	}
	a.flush(ctx)
	b.flush(ctx)

	for _, r := range []*Rate{a, b} {
		got, err := r.PerSecond(ctx)
		if err != nil || got != 5 {
			t.Errorf("requestsPerSecond %v, %v, want (30+20)/10 = 5 from either pod", got, err)
		}
	}
	ttl, err := rdb.TTL(ctx, rateKey(at.Unix()-1)).Result()
	if err != nil || ttl <= 0 || ttl > 30*time.Second {
		t.Errorf("counter lifetime %v, %v, want at most 30s", ttl, err)
	}
	if got, err := newRate(valkeyRates{rdb}, quiet(), func() time.Time { return at.Add(time.Minute) }).PerSecond(ctx); err != nil || got != 0 {
		t.Errorf("a minute later: %v, %v, want 0", got, err)
	}
}
