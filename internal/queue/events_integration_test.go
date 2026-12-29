//go:build integration

package queue

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
)

// A cancel decides the scan Failed with the reason it is given, queues finish once the scan is past reserved, and not
// before; a scan that is decided is not cancelled again.
func TestCancel(t *testing.T) {
	rdb := testValkey(t)
	c := NewClient(rdb)

	// Still reserved: the upload that ends later queues finish.
	reserve(t, c, "r1", "o")
	if err := c.Cancel(t.Context(), "r1", ReasonCancelled); err != nil {
		t.Fatal(err)
	}
	if j := mustJob(t, c, "r1"); j.Outcome != OutcomeFailed || j.Reason != ReasonCancelled {
		t.Errorf("reserved: %+v", j)
	}
	if queued(t, rdb, "finish", "r1:finish") {
		t.Error("a reserved scan's finish was queued by the cancel")
	}

	// Active: finish is queued, with the reason given.
	reserve(t, c, "a1", "o")
	activate(t, c, "a1")
	if err := c.Cancel(t.Context(), "a1", ReasonPermissionRevoked); err != nil {
		t.Fatal(err)
	}
	if j := mustJob(t, c, "a1"); j.Outcome != OutcomeFailed || j.Reason != ReasonPermissionRevoked {
		t.Errorf("active: %+v", j)
	}
	if !queued(t, rdb, "finish", "a1:finish") {
		t.Error("an active scan's finish was not queued")
	}

	if err := c.Cancel(t.Context(), "a1", ReasonCancelled); !errors.Is(err, ErrAlreadyDecided) {
		t.Errorf("cancelling a decided scan: %v", err)
	}
	if err := c.Cancel(t.Context(), "nobody", ReasonCancelled); !errors.Is(err, ErrNotFound) {
		t.Errorf("cancelling a scan that is not there: %v", err)
	}
	// Decided as clean first: a cancel does not undo it.
	reserve(t, c, "d1", "o")
	activate(t, c, "d1")
	if err := c.Decide(t.Context(), "d1", OutcomeClean, ""); err != nil {
		t.Fatal(err)
	}
	if err := c.Cancel(t.Context(), "d1", ReasonCancelled); !errors.Is(err, ErrAlreadyDecided) {
		t.Errorf("cancelling a clean scan: %v", err)
	}
	if j := mustJob(t, c, "d1"); j.Outcome != OutcomeClean {
		t.Errorf("the outcome changed to %q", j.Outcome)
	}
}

// An event goes to the scan's user and, when it is assigned, its group, and to no one else; a failure to publish is
// not an error.
func TestPublish(t *testing.T) {
	rdb := testValkey(t)
	c := NewClient(rdb).WithLogger(quiet())
	ps := rdb.PSubscribe(t.Context(), EventPattern)
	defer func() { _ = ps.Close() }()
	if _, err := ps.Receive(t.Context()); err != nil {
		t.Fatal(err)
	}
	ch := ps.Channel()

	got := func(n int) []string {
		var out []string
		for range n {
			select {
			case m := <-ch:
				out = append(out, m.Channel+" "+m.Payload)
			case <-time.After(5 * time.Second):
				t.Fatalf("heard %v, want %d messages", out, n)
			}
		}
		slices.Sort(out)
		return out
	}
	c.Publish(t.Context(), "u1", &Job{Group: "g1"}, Event{Type: EventCompleted, ScanID: "s1"})
	want := []string{
		`chiton:ev:group:g1 {"type":"completed","scanId":"s1"}`,
		`chiton:ev:user:u1 {"type":"completed","scanId":"s1"}`,
	}
	if g := got(2); !slices.Equal(g, want) {
		t.Errorf("assigned scan: %v", g)
	}
	c.Publish(t.Context(), "u1", &Job{}, Event{Type: EventPasswordRequired, ScanID: "s2"})
	if g := got(1); g[0] != `chiton:ev:user:u1 {"type":"password_required","scanId":"s2"}` {
		t.Errorf("unassigned scan: %v", g)
	}
	// A group token's scan has no user.
	c.Publish(t.Context(), "", &Job{Group: "g1"}, Event{Type: EventHeld, ScanID: "s3"})
	if g := got(1); g[0] != `chiton:ev:group:g1 {"type":"held","scanId":"s3"}` {
		t.Errorf("a scan with no user: %v", g)
	}
	select {
	case m := <-ch:
		t.Errorf("an extra message: %s %s", m.Channel, m.Payload)
	case <-time.After(200 * time.Millisecond):
	}

	kind, id, ok := ParseChannel(UserChannel("u9"))
	if !ok || kind != "user" || id != "u9" {
		t.Errorf("ParseChannel: %q %q %v", kind, id, ok)
	}
	for _, bad := range []string{"chiton:fin:x", "chiton:ev:user:", "chiton:ev:other:x", "x"} {
		if _, _, ok := ParseChannel(bad); ok {
			t.Errorf("ParseChannel(%q) is ok", bad)
		}
	}
	// A client that is closed cannot publish: logged, and nothing returned or thrown.
	dead := NewClient(testValkey(t)).WithLogger(quiet())
	_ = dead.rdb.Close()
	dead.Publish(t.Context(), "u1", &Job{Group: "g1"}, Event{Type: EventCompleted, ScanID: "s4"})
}

// A worker's entry is read back, goes by itself after its time to live, and is written again by the next beat.
func TestHeartbeat(t *testing.T) {
	rdb := testValkey(t)
	c := NewClient(rdb)
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return base }
	loaded := base.Add(-time.Hour)
	for _, h := range []Heartbeat{
		{Pod: "w-b", Slots: 4, Busy: 1, SignatureVersion: "daily-2", Profile: "p2", LoadedAt: loaded},
		{Pod: "w-a", Slots: 8, Busy: 0, SignatureVersion: "daily-1", Profile: "p1", LoadedAt: loaded},
	} {
		if err := c.WriteHeartbeat(t.Context(), h); err != nil {
			t.Fatal(err)
		}
	}
	got, err := c.Workers(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(got, func(a, b Heartbeat) int { return int(a.Pod[2]) - int(b.Pod[2]) })
	want := []Heartbeat{
		{Pod: "w-a", Slots: 8, Busy: 0, SignatureVersion: "daily-1", Profile: "p1", LoadedAt: loaded, Seen: base},
		{Pod: "w-b", Slots: 4, Busy: 1, SignatureVersion: "daily-2", Profile: "p2", LoadedAt: loaded, Seen: base},
	}
	if !slices.Equal(got, want) {
		t.Errorf("workers:\n got %+v\nwant %+v", got, want)
	}
	ttl, err := rdb.TTL(t.Context(), "chiton:w:w-a").Result()
	if err != nil || ttl <= 0 || ttl > HeartbeatTTL {
		t.Errorf("ttl %v, %v", ttl, err)
	}
	if HeartbeatTTL != 3*config.Heartbeat {
		t.Errorf("the time to live is %v, three beats are %v", HeartbeatTTL, 3*config.Heartbeat)
	}
	// A pod that stops writing is gone.
	if err := rdb.PExpire(t.Context(), "chiton:w:w-b", time.Millisecond).Err(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	if got, err = c.Workers(t.Context()); err != nil || len(got) != 1 || got[0].Pod != "w-a" {
		t.Errorf("after expiry: %+v, %v", got, err)
	}
}

// Stats has every queue, in name order, and zeros for one nothing was queued to.
func TestStats(t *testing.T) {
	rdb := testValkey(t)
	c := NewClient(rdb)
	reserve(t, c, "s1", "o")
	activate(t, c, "s1")
	if err := c.Enqueue(t.Context(), Task{Kind: KindPrepare, ScanID: "s1"}); err != nil {
		t.Fatal(err)
	}
	got, err := c.Stats(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, q := range got {
		names = append(names, q.Queue)
		if q.Queue == "prepare" && q.Pending != 1 {
			t.Errorf("prepare: %+v", q)
		}
		if q.Queue != "prepare" && q.Pending+q.Active+q.Scheduled+q.Retry+q.Archived != 0 {
			t.Errorf("%s: %+v", q.Queue, q)
		}
	}
	if want := []string{"callback", "copy", "finish", "maintenance", "part", "prepare", "scan", "transfer"}; !slices.Equal(names, want) {
		t.Errorf("queues %v, want %v", names, want)
	}
}

// A scan cancelled while it waits for a password is decided and finished like any other: the password posted after
// is refused and never stored, and its completion leaves no pw: whether or not one had been stored.
func TestCancelDuringThePasswordWait(t *testing.T) {
	rdb := testValkey(t)
	c := NewClient(rdb)
	ctx := t.Context()

	wait := func(id string) {
		t.Helper()
		reserve(t, c, id, "o")
		activate(t, c, id)
		err := c.SetPhase(ctx, id, PhaseChange{From: PhaseActive, To: PhaseAwaitingPassword,
			Set: Job{WaitUntil: 99, Deadline: 100, Deferred: DeferredPending}})
		if err != nil {
			t.Fatal(err)
		}
		if j := mustJob(t, c, id); j.Phase != PhaseAwaitingPassword || j.WaitUntil != 99 || j.Deadline != 100 ||
			j.Deferred != DeferredPending {
			t.Fatalf("waiting: %+v", j)
		}
	}

	// Cancelled in the wait: decided, finish queued, and a password sent after is refused and not kept.
	wait("w1")
	if err := c.Cancel(ctx, "w1", ReasonCancelled); err != nil {
		t.Fatal(err)
	}
	if j := mustJob(t, c, "w1"); j.Outcome != OutcomeFailed || j.Reason != ReasonCancelled || j.Phase != PhaseAwaitingPassword {
		t.Errorf("cancelled in the wait: %+v", j)
	}
	if !queued(t, rdb, "finish", "w1:finish") {
		t.Error("finish is not queued")
	}
	err := c.SetPhase(ctx, "w1", PhaseChange{From: PhaseAwaitingPassword, To: PhaseActive, Passwords: []string{"late"},
		Set: Job{Task: KindScanResume}})
	if !errors.Is(err, ErrAlreadyDecided) {
		t.Errorf("a password for a decided scan: %v", err)
	}
	if mustCount(t, rdb, pwKey("w1")) != 0 || mustJob(t, c, "w1").Task == KindScanResume {
		t.Error("a password for a decided scan was stored, or the scan resumed")
	}
	if err := c.Complete(ctx, "w1"); err != nil {
		t.Fatal(err)
	}
	if j := mustJob(t, c, "w1"); j.Phase != PhaseDone || mustCount(t, rdb, pwKey("w1")) != 0 {
		t.Errorf("completed: %+v", j)
	}

	// A password that was stored, and a scan decided after it: complete deletes it.
	wait("w2")
	if err := c.SetPhase(ctx, "w2", PhaseChange{From: PhaseAwaitingPassword, To: PhaseActive, Passwords: []string{"pw"},
		Set: Job{Task: KindScanResume}}); err != nil {
		t.Fatal(err)
	}
	if err := c.Cancel(ctx, "w2", ReasonCancelled); err != nil {
		t.Fatal(err)
	}
	if mustCount(t, rdb, pwKey("w2")) != 1 {
		t.Fatal("the password was not kept until the scan completes")
	}
	if err := c.Complete(ctx, "w2"); err != nil {
		t.Fatal(err)
	}
	if mustCount(t, rdb, pwKey("w2")) != 0 {
		t.Error("a decided scan's password survives its completion")
	}
}

func TestProgress(t *testing.T) {
	rdb := testValkey(t)
	c := NewClient(rdb)
	ctx := t.Context()
	reserve(t, c, "p1", "o")
	reserve(t, c, "p2", "o")
	activate(t, c, "p2")
	for n := range 3 {
		if err := c.emit(ctx, "p2", Part{N: n, SHA256: "h"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.PartDone(ctx, "p2", "0", PartResult{}, false); err != nil {
		t.Fatal(err)
	}
	got, err := c.Progress(ctx, []string{"p1", "p2", "none"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got["p1"] != (Progress{Phase: PhaseReserved}) ||
		got["p2"] != (Progress{Phase: PhaseActive, Stage: StagePrepare, Done: 1, Total: 3}) {
		t.Errorf("progress %v", got)
	}
	if got, err := c.Progress(ctx, nil); err != nil || len(got) != 0 {
		t.Errorf("none asked: %v %v", got, err)
	}
}
