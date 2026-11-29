// Package queuetest is the contract suite for queue.Queue. One suite runs
// against every implementation, as the full account and as the restricted one.
package queuetest

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/queue"
)

// Subject is a queue under test, with the inspection the suite needs.
type Subject interface {
	queue.Queue
	Get(ctx context.Context, key queue.JobKey) (queue.Job, bool, error)
	Revive(ctx context.Context, key queue.JobKey) (bool, error)
	Depths(ctx context.Context) ([]queue.LaneDepth, error)
}

// Clock is a clock the suite can move, for the reaper's eligibility rule.
type Clock struct {
	mu sync.Mutex
	t  time.Time
}

// Now is the time.
func (c *Clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }

// Advance moves the clock on.
func (c *Clock) Advance(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

// Factory makes an empty queue with the options, using the clock.
type Factory func(t *testing.T, o queue.Options, c *Clock) Subject

// Lease is the lease length the suite uses. Short, so lapsing is quick.
const Lease = 400 * time.Millisecond

type env struct {
	t   *testing.T
	ctx context.Context
	mk  Factory
}

func (e *env) newQueue(mod func(*queue.Options)) (Subject, *Clock) {
	e.t.Helper()
	o := queue.Options{Lanes: []string{"default"}, Lease: Lease, ReapInterval: 50 * time.Millisecond, MaxAttempts: 3, MaxYields: 10}
	if mod != nil {
		mod(&o)
	}
	c := &Clock{t: time.Unix(1_700_000_000, 0)}
	q := e.mk(e.t, o, c)
	c.Advance(time.Hour) // the process has been running long enough to reap
	return q, c
}

func job(consumer, id string) queue.NewJob {
	return queue.NewJob{
		Key: queue.KeyOf(consumer, id), Consumer: consumer, JobID: id, Lane: "default",
		Repo: "repo", Format: "npm", Name: "pkg", Version: "1.0.0", Opts: "archives=open",
		Sealed: "sealed-" + id, QueueLimit: 100, ConsumerLimit: 100,
	}
}

func (e *env) admit(q queue.Queue, j queue.NewJob, want queue.AdmitResult) {
	e.t.Helper()
	got, err := q.Admit(e.ctx, j)
	if err != nil || got != want {
		e.t.Fatalf("Admit(%s) = %q, %v; want %q", j.JobID, got, err, want)
	}
}

// readOne reads exactly one entry for worker.
func (e *env) readOne(q queue.Queue, worker string) queue.Entry {
	e.t.Helper()
	es, err := q.Read(e.ctx, worker, 1, time.Second)
	if err != nil || len(es) != 1 {
		e.t.Fatalf("Read = %v, %v; want one entry", es, err)
	}
	return es[0]
}

// take admits nothing; it reads and takes the next entry for worker.
func (e *env) take(q queue.Queue, worker string) queue.TakeResult {
	e.t.Helper()
	r, err := q.Take(e.ctx, worker, e.readOne(q, worker))
	if err != nil || r.Status != queue.TakeOK {
		e.t.Fatalf("Take = %+v, %v; want ok", r, err)
	}
	return r
}

func (e *env) record(q Subject, key queue.JobKey) (queue.Job, bool) {
	e.t.Helper()
	j, ok, err := q.Get(e.ctx, key)
	if err != nil {
		e.t.Fatal(err)
	}
	return j, ok
}

func (e *env) state(q Subject, key queue.JobKey) string {
	e.t.Helper()
	j, ok := e.record(q, key)
	if !ok {
		return "(none)"
	}
	return j.State
}

func (e *env) wantState(q Subject, key queue.JobKey, want string) {
	e.t.Helper()
	if got := e.state(q, key); got != want {
		e.t.Fatalf("state = %s, want %s", got, want)
	}
}

func (e *env) empty(q queue.Queue, worker string) {
	e.t.Helper()
	if es, err := q.Read(e.ctx, worker, 1, 10*time.Millisecond); err != nil || len(es) != 0 {
		e.t.Fatalf("expected an empty queue, read %v, %v", es, err)
	}
}

func lapse() { time.Sleep(Lease + 100*time.Millisecond) }

// restarted records that a newer container has started in each worker's pod, so that a job its worker held
// when it vanished is not counted as lost with the pod but as what may have killed the worker.
func (e *env) restarted(q queue.Queue, workers ...string) {
	e.t.Helper()
	for _, w := range workers {
		if err := q.SetPod(e.ctx, w+"-aaaaaa"); err != nil {
			e.t.Fatal(err)
		}
	}
}

// Run runs the whole suite.
func Run(t *testing.T, mk Factory) {
	tests := []struct {
		name string
		fn   func(*env)
	}{
		{"Admit", testAdmit},
		{"AdmitLimits", testAdmitLimits},
		{"AdmitConcurrent", testAdmitConcurrent},
		{"Take", testTake},
		{"TakeExpired", testTakeExpired},
		{"Leases", testLeases},
		{"ReportComplete", testReportComplete},
		{"Undelivered", testUndelivered},
		{"DeferRelease", testDefer},
		{"Yield", testYield},
		{"YieldExhausted", testYieldExhausted},
		{"GiveBack", testGiveBack},
		{"LanesWeighted", testLanesWeighted},
		{"LanesIdleWake", testLanesIdleWake},
		{"Reaper", testReaper},
		{"ReaperBuries", testReaperBuries},
		{"ReaperEligibility", testReaperEligibility},
		{"BuryByWorker", testBuryByWorker},
		{"Depth", testDepth},
		{"Invariants", testInvariants},
		{"Lost", testLost},
		{"WithdrawnFleet", testWithdrawnFleet},
		{"BundleResultsKept", testBundleResultsKept},
		{"Bundles", testBundles},
		{"BundleReaper", testBundleReaper},
		{"Handover", testHandover},
		{"UnpackStream", testUnpackStream},
		{"UnpackBack", testUnpackBack},
		{"SpoolLedger", testSpoolLedger},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			tc.fn(&env{t: t, ctx: ctx, mk: mk})
		})
	}
}

func testAdmit(e *env) {
	q, _ := e.newQueue(nil)
	j := job("a", "j1")
	e.admit(q, j, queue.Admitted)
	e.wantState(q, j.Key, queue.StateQueued)
	rec, _ := e.record(q, j.Key)
	if rec.Consumer != "a" || rec.JobID != "j1" || rec.Sealed != "sealed-j1" || rec.Lane != "default" || rec.Attempts != 0 || rec.Epoch != 0 || rec.SID == "" || rec.Opts != "archives=open" {
		e.t.Fatalf("record = %+v", rec)
	}
	// A repeat queues nothing.
	e.admit(q, j, queue.Duplicate)
	if n, _, _ := q.Depth(e.ctx); n != 1 {
		e.t.Fatalf("waiting = %d after a repeat", n)
	}
	// The same jobId from another consumer is another job.
	e.admit(q, job("b", "j1"), queue.Admitted)
	if n, _, _ := q.Depth(e.ctx); n != 2 {
		e.t.Fatalf("waiting = %d", n)
	}
	// Labels are cut to 128 characters.
	long := job("a", "j2")
	long.Repo = string(make([]rune, 0))
	for i := 0; i < 200; i++ {
		long.Repo += "r"
	}
	e.admit(q, long, queue.Admitted)
	if rec, _ := e.record(q, long.Key); len(rec.Repo) != 128 {
		e.t.Fatalf("repo length = %d", len(rec.Repo))
	}
}

func testAdmitLimits(e *env) {
	q, _ := e.newQueue(nil)
	// Exact boundary: with a limit of 2, the third is refused.
	for i, want := range []queue.AdmitResult{queue.Admitted, queue.Admitted, queue.Full} {
		j := job("a", fmt.Sprint("q", i))
		j.QueueLimit = 2
		e.admit(q, j, want)
	}
	// Refused jobs leave nothing behind, and a repeat is accepted whatever the load.
	if _, ok := e.record(q, queue.KeyOf("a", "q2")); ok {
		e.t.Fatal("a refused job has a record")
	}
	dup := job("a", "q0")
	dup.QueueLimit = 2
	e.admit(q, dup, queue.Duplicate)
	dup.MemoryOver = true
	e.admit(q, dup, queue.Duplicate)
	// Memory over the ceiling refuses a new job.
	m := job("a", "m1")
	m.MemoryOver = true
	e.admit(q, m, queue.Memory)

	// Running jobs do not count against the queue limit.
	q2, _ := e.newQueue(nil)
	for i := 0; i < 2; i++ {
		j := job("a", fmt.Sprint("r", i))
		j.QueueLimit = 2
		e.admit(q2, j, queue.Admitted)
	}
	e.take(q2, "w1")
	e.take(q2, "w1")
	j := job("a", "r2")
	j.QueueLimit = 2
	e.admit(q2, j, queue.Admitted)

	// A consumer at its own limit is refused; another consumer is admitted.
	q3, _ := e.newQueue(nil)
	for i, want := range []queue.AdmitResult{queue.Admitted, queue.Admitted, queue.ConsumerFull} {
		j := job("a", fmt.Sprint("c", i))
		j.ConsumerLimit = 2
		e.admit(q3, j, want)
	}
	other := job("b", "c0")
	other.ConsumerLimit = 2
	e.admit(q3, other, queue.Admitted)
	// Running jobs count against the consumer's share, and completing frees it.
	t1 := e.take(q3, "w1")
	again := job("a", "c9")
	again.ConsumerLimit = 2
	e.admit(q3, again, queue.ConsumerFull)
	e.report(q3, t1, queue.OutcomeClean)
	if ok, err := q3.Complete(e.ctx, t1.Hold, t1.Job.Key, queue.OutcomeClean); err != nil || !ok {
		e.t.Fatalf("Complete = %v, %v", ok, err)
	}
	e.admit(q3, again, queue.Admitted)

	// Delayed jobs count as waiting.
	q4, _ := e.newQueue(nil)
	d := job("a", "d0")
	d.QueueLimit = 1
	e.admit(q4, d, queue.Admitted)
	dt := e.take(q4, "w1")
	if ok, err := q4.Defer(e.ctx, dt.Hold, dt.Job.Key, time.Hour); err != nil || !ok {
		e.t.Fatalf("Defer = %v, %v", ok, err)
	}
	n := job("a", "d1")
	n.QueueLimit = 1
	e.admit(q4, n, queue.Full)
}

func (e *env) report(q queue.Queue, tr queue.TakeResult, o queue.Outcome) {
	e.t.Helper()
	ok, err := q.Report(e.ctx, tr.Hold, tr.Job.Key, queue.Result{Outcome: o, Body: `{"verdict":"` + string(o) + `"}`})
	if err != nil || !ok {
		e.t.Fatalf("Report = %v, %v", ok, err)
	}
}

func testAdmitConcurrent(e *env) {
	q, _ := e.newQueue(nil)
	var admitted atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			j := job(fmt.Sprint("c", i%2), fmt.Sprint("x", i))
			j.QueueLimit = 1
			if r, err := q.Admit(e.ctx, j); err == nil && r == queue.Admitted {
				admitted.Add(1)
			}
		}()
	}
	wg.Wait()
	if admitted.Load() != 1 {
		e.t.Fatalf("%d admissions at a limit of 1", admitted.Load())
	}
}

func testTake(e *env) {
	q, _ := e.newQueue(nil)
	j := job("a", "j1")
	e.admit(q, j, queue.Admitted)
	tr := e.take(q, "w1")
	if tr.Hold.Worker != "w1" || tr.Hold.Epoch != 1 || tr.Job.Attempts != 1 || tr.Job.State != queue.StateRunning || tr.Job.Worker != "w1" || tr.Job.Sealed != "sealed-j1" || tr.Job.Key != j.Key {
		e.t.Fatalf("take = %+v", tr)
	}
	// Nothing else to read: a running job is not queued.
	e.empty(q, "w2")

	// gone: the record has vanished.
	q2, _ := e.newQueue(nil)
	g := job("a", "g")
	e.admit(q2, g, queue.Admitted)
	en := e.readOne(q2, "w1")
	en.Key = queue.KeyOf("a", "nothing")
	if r, err := q2.Take(e.ctx, "w1", en); err != nil || r.Status != queue.TakeGone {
		e.t.Fatalf("gone: %+v %v", r, err)
	}

	// stale: the entry is not the record's current one.
	q3, _ := e.newQueue(nil)
	s := job("a", "s")
	e.admit(q3, s, queue.Admitted)
	en = e.readOne(q3, "w1")
	if err := q3.GiveBack(e.ctx, "w1", en); err != nil { // replaces the entry with a new one
		e.t.Fatal(err)
	}
	if r, err := q3.Take(e.ctx, "w1", en); err != nil || r.Status != queue.TakeStale {
		e.t.Fatalf("stale: %+v %v", r, err)
	}
	// The new entry still works.
	e.take(q3, "w1")

	// held: another worker holds a lease on the job.
	q4, _ := e.newQueue(nil)
	h := job("a", "h")
	e.admit(q4, h, queue.Admitted)
	t1 := e.take(q4, "w1")
	if err := q4.GiveBack(e.ctx, "w2", queue.Entry{Lane: "default", ID: t1.Job.SID, Key: h.Key}); err != nil {
		e.t.Fatal(err)
	}
	en = e.readOne(q4, "w2") // the entry giveback just added
	if r, err := q4.Take(e.ctx, "w2", en); err != nil || r.Status != queue.TakeHeld {
		e.t.Fatalf("held: %+v %v", r, err)
	}
	if rec, ok := e.record(q4, h.Key); !ok || rec.Worker != "w1" {
		e.t.Fatalf("the holder lost the job: %+v", rec)
	}
}

func testTakeExpired(e *env) {
	q, _ := e.newQueue(nil)
	j := job("a", "x")
	j.Expires = time.Now().Add(300 * time.Millisecond)
	e.admit(q, j, queue.Admitted)
	time.Sleep(500 * time.Millisecond)
	en := e.readOne(q, "w1")
	if r, err := q.Take(e.ctx, "w1", en); err != nil || r.Status != queue.TakeExpired {
		e.t.Fatalf("expired: %+v %v", r, err)
	}
	if _, ok := e.record(q, j.Key); ok {
		e.t.Fatal("the record of an expired job remains")
	}
	// No marker was written: sent again, the job is admitted as new.
	j.Expires = time.Time{}
	e.admit(q, j, queue.Admitted)
	if tr := e.take(q, "w1"); tr.Job.Attempts != 1 {
		e.t.Fatalf("the re-admitted job = %+v", tr.Job)
	}
}

func testLeases(e *env) {
	q, _ := e.newQueue(nil)
	e.admit(q, job("a", "j1"), queue.Admitted)
	tr := e.take(q, "w1")
	key := tr.Job.Key
	if ok, err := q.Renew(e.ctx, tr.Hold, key); err != nil || !ok {
		e.t.Fatalf("holder renew = %v, %v", ok, err)
	}
	if ok, _ := q.Renew(e.ctx, queue.Hold{Worker: "w2", Epoch: tr.Hold.Epoch}, key); ok {
		e.t.Fatal("another worker renewed")
	}
	if ok, _ := q.Renew(e.ctx, queue.Hold{Worker: "w1", Epoch: tr.Hold.Epoch + 1}, key); ok {
		e.t.Fatal("a wrong epoch renewed")
	}
	// A lapsed lease with the job still named for the worker (an outage): the worker still holds it.
	lapse()
	if ok, err := q.Renew(e.ctx, tr.Hold, key); err != nil || !ok {
		e.t.Fatalf("renew after a lapse = %v, %v", ok, err)
	}

	// Once the reaper has requeued it, the old holder no longer holds it.
	q2, _ := e.newQueue(nil)
	e.admit(q2, job("a", "j2"), queue.Admitted)
	t2 := e.take(q2, "w1")
	lapse()
	st, err := q2.Reap(e.ctx, "w9", nil)
	if err != nil || st.Requeued != 1 {
		e.t.Fatalf("reap = %+v, %v", st, err)
	}
	if ok, _ := q2.Renew(e.ctx, t2.Hold, t2.Job.Key); ok {
		e.t.Fatal("renew succeeded after a requeue")
	}
	if ok, _ := q2.Report(e.ctx, t2.Hold, t2.Job.Key, queue.Result{Outcome: queue.OutcomeClean, Body: "{}"}); ok {
		e.t.Fatal("report succeeded after a requeue")
	}
	if ok, _ := q2.Complete(e.ctx, t2.Hold, t2.Job.Key, queue.OutcomeClean); ok {
		e.t.Fatal("complete succeeded after a requeue")
	}
	// A new take gives a new epoch, and the old attempt by the same worker no longer holds the job.
	t3 := e.take(q2, "w1")
	if t3.Hold.Epoch != 2 {
		e.t.Fatalf("epoch = %d", t3.Hold.Epoch)
	}
	if ok, _ := q2.Renew(e.ctx, t2.Hold, t2.Job.Key); ok {
		e.t.Fatal("an old attempt of the same worker holds the job")
	}
}

func testReportComplete(e *env) {
	q, _ := e.newQueue(nil)
	j := job("a", "j1")
	e.admit(q, j, queue.Admitted)
	tr := e.take(q, "w1")
	if ok, err := q.Report(e.ctx, queue.Hold{Worker: "w2", Epoch: 1}, j.Key, queue.Result{Outcome: queue.OutcomeClean, Body: "{}"}); err != nil || ok {
		e.t.Fatalf("report by another worker = %v, %v", ok, err)
	}
	if _, err := q.Report(e.ctx, tr.Hold, j.Key, queue.Result{Outcome: queue.OutcomeClean, Body: string(make([]byte, queue.MaxResult+1))}); err != queue.ErrResultTooLarge {
		e.t.Fatalf("large result: %v", err)
	}
	e.report(q, tr, queue.OutcomeInfected)
	rec, _ := e.record(q, j.Key)
	if rec.State != queue.StateReported || rec.Outcome != queue.OutcomeInfected || rec.Result != `{"verdict":"infected"}` {
		e.t.Fatalf("record = %+v", rec)
	}
	if ok, err := q.Complete(e.ctx, queue.Hold{Worker: "w2", Epoch: 1}, j.Key, queue.OutcomeInfected); err != nil || ok {
		e.t.Fatalf("complete by another worker = %v, %v", ok, err)
	}
	if ok, err := q.Complete(e.ctx, tr.Hold, j.Key, queue.OutcomeInfected); err != nil || !ok {
		e.t.Fatalf("Complete = %v, %v", ok, err)
	}
	e.wantState(q, j.Key, "(none)")
	// A repeat within 24 hours is recognised and queues nothing.
	e.admit(q, j, queue.Duplicate)
	e.empty(q, "w1")
	// A second complete finds nothing held.
	if ok, _ := q.Complete(e.ctx, tr.Hold, j.Key, queue.OutcomeInfected); ok {
		e.t.Fatal("a second complete succeeded")
	}
}

func testUndelivered(e *env) {
	q, _ := e.newQueue(nil)
	j := job("a", "j1")
	e.admit(q, j, queue.Admitted)
	tr := e.take(q, "w1")
	e.report(q, tr, queue.OutcomeClean)
	if ok, err := q.Complete(e.ctx, tr.Hold, j.Key, queue.OutcomeUndelivered); err != nil || !ok {
		e.t.Fatalf("Complete = %v, %v", ok, err)
	}
	// Sent again: admitted with its stored result, so a worker delivers without scanning.
	e.admit(q, j, queue.Redelivered)
	t2 := e.take(q, "w2")
	if !t2.Job.HasResult() || t2.Job.Outcome != queue.OutcomeClean || t2.Job.Result != `{"verdict":"clean"}` {
		e.t.Fatalf("redelivered job = %+v", t2.Job)
	}
	// A second resend gets a repeat answer and nothing else.
	e.admit(q, j, queue.Duplicate)
	if ok, _ := q.Complete(e.ctx, t2.Hold, j.Key, queue.OutcomeClean); !ok {
		e.t.Fatal("complete failed")
	}
	e.admit(q, j, queue.Duplicate)
}

func testDefer(e *env) {
	q, _ := e.newQueue(nil)
	j := job("a", "h1")
	e.admit(q, j, queue.Admitted)
	tr := e.take(q, "w1")
	if ok, err := q.Defer(e.ctx, queue.Hold{Worker: "w2", Epoch: 1}, j.Key, 200*time.Millisecond); err != nil || ok {
		e.t.Fatalf("defer by another worker = %v, %v", ok, err)
	}
	if ok, err := q.Defer(e.ctx, tr.Hold, j.Key, 200*time.Millisecond); err != nil || !ok {
		e.t.Fatalf("Defer = %v, %v", ok, err)
	}
	rec, _ := e.record(q, j.Key)
	if rec.State != queue.StateDelayed || rec.Attempts != 0 || rec.SID != "" {
		e.t.Fatalf("record = %+v", rec)
	}
	e.empty(q, "w1")
	// Not due yet: nothing released.
	if st, err := q.Reap(e.ctx, "w1", nil); err != nil || st.Released != 0 {
		e.t.Fatalf("early reap = %+v, %v", st, err)
	}
	time.Sleep(300 * time.Millisecond)
	if st, err := q.Reap(e.ctx, "w1", nil); err != nil || st.Released != 1 {
		e.t.Fatalf("reap = %+v, %v", st, err)
	}
	e.wantState(q, j.Key, queue.StateQueued)
	t2 := e.take(q, "w1")
	if t2.Job.Attempts != 1 || t2.Hold.Epoch != 2 { // the epoch never goes down
		e.t.Fatalf("after defer: attempts %d epoch %d", t2.Job.Attempts, t2.Hold.Epoch)
	}
}

func testYield(e *env) {
	q, _ := e.newQueue(nil)
	j := job("a", "y1")
	e.admit(q, j, queue.Admitted)
	tr := e.take(q, "w1")
	e.report(q, tr, queue.OutcomeClean)
	if r, err := q.Yield(e.ctx, queue.Hold{Worker: "w2", Epoch: 1}, j.Key); err != nil || r != queue.NotHeld {
		e.t.Fatalf("yield by another worker = %v, %v", r, err)
	}
	if r, err := q.Yield(e.ctx, tr.Hold, j.Key); err != nil || r != queue.Requeued {
		e.t.Fatalf("Yield = %v, %v", r, err)
	}
	rec, _ := e.record(q, j.Key)
	if rec.State != queue.StateQueued || rec.Attempts != 0 || rec.Yields != 1 || rec.Worker != "" || rec.Result != `{"verdict":"clean"}` {
		e.t.Fatalf("record = %+v", rec)
	}
	// Ten yields in a row do not bury the job, whatever the attempt limit.
	q2, _ := e.newQueue(func(o *queue.Options) { o.MaxAttempts = 1 })
	k := job("a", "y2")
	e.admit(q2, k, queue.Admitted)
	for i := 1; i <= 10; i++ {
		t := e.take(q2, "w1")
		if r, err := q2.Yield(e.ctx, t.Hold, k.Key); err != nil || r != queue.Requeued {
			e.t.Fatalf("yield %d = %v, %v", i, r, err)
		}
	}
	if rec, _ := e.record(q2, k.Key); rec.Attempts != 0 || rec.Yields != 10 {
		e.t.Fatalf("after ten yields: %+v", rec)
	}
}

func testYieldExhausted(e *env) {
	q, _ := e.newQueue(func(o *queue.Options) { o.MaxAttempts = 1; o.MaxYields = 1 })
	j := job("a", "y3")
	e.admit(q, j, queue.Admitted)
	t1 := e.take(q, "w1")
	if r, _ := q.Yield(e.ctx, t1.Hold, j.Key); r != queue.Requeued { // within the limit: the attempt is given back
		e.t.Fatalf("first yield = %v", r)
	}
	t2 := e.take(q, "w1")
	// Beyond the limit the attempt counts; at the limit with no result the job is exhausted.
	if r, err := q.Yield(e.ctx, t2.Hold, j.Key); err != nil || r != queue.Exhausted {
		e.t.Fatalf("second yield = %v, %v", r, err)
	}
	if ok, err := q.Bury(e.ctx, &t2.Hold, j.Key, "gave up after 1 attempts"); err != nil || !ok {
		e.t.Fatalf("Bury = %v, %v", ok, err)
	}
	rec, _ := e.record(q, j.Key)
	if rec.State != queue.StateDead || rec.Error != "gave up after 1 attempts" {
		e.t.Fatalf("record = %+v", rec)
	}
	e.empty(q, "w1")
	if rec.Yields != 1 { // the refused second yield was not counted
		e.t.Fatalf("yields = %d, want 1", rec.Yields)
	}

	// A job that already holds a stored result is handed back, not buried.
	q2, _ := e.newQueue(func(o *queue.Options) { o.MaxAttempts = 1; o.MaxYields = 0 })
	k := job("a", "y4")
	e.admit(q2, k, queue.Admitted)
	t := e.take(q2, "w1")
	e.report(q2, t, queue.OutcomeClean)
	if r, err := q2.Yield(e.ctx, t.Hold, k.Key); err != nil || r != queue.Requeued {
		e.t.Fatalf("yield with a result = %v, %v", r, err)
	}
}

func testGiveBack(e *env) {
	q, _ := e.newQueue(nil)
	j := job("a", "g1")
	e.admit(q, j, queue.Admitted)
	en := e.readOne(q, "w1")
	if err := q.GiveBack(e.ctx, "w1", en); err != nil {
		e.t.Fatal(err)
	}
	rec, _ := e.record(q, j.Key)
	if rec.SID == en.ID || rec.Attempts != 0 || rec.State != queue.StateQueued {
		e.t.Fatalf("record = %+v", rec)
	}
	tr := e.take(q, "w2")
	if tr.Job.Attempts != 1 {
		e.t.Fatalf("attempts = %d", tr.Job.Attempts)
	}
	// A giveback for a job that is gone only removes the entry.
	if err := q.GiveBack(e.ctx, "w1", queue.Entry{Lane: "default", ID: "1-1", Key: queue.KeyOf("a", "nope")}); err != nil {
		e.t.Fatal(err)
	}
}

func testReaper(e *env) {
	q, _ := e.newQueue(nil)
	live, dead := job("a", "live"), job("a", "dead")
	e.admit(q, live, queue.Admitted)
	e.admit(q, dead, queue.Admitted)
	tl := e.take(q, "w1")
	_ = e.take(q, "w2")
	e.restarted(q, "w1", "w2") // their containers restarted in place, so the takes count
	// A worker that keeps renewing is passed over.
	time.Sleep(Lease / 2)
	if ok, _ := q.Renew(e.ctx, tl.Hold, tl.Job.Key); !ok {
		e.t.Fatal("renew")
	}
	time.Sleep(Lease/2 + 100*time.Millisecond) // w2's lease has lapsed, w1's has not
	st, err := q.Reap(e.ctx, "w9", nil)
	if err != nil {
		e.t.Fatal(err)
	}
	if st.Requeued != 1 || st.Live != 1 {
		e.t.Fatalf("reap = %+v", st)
	}
	e.wantState(q, tl.Job.Key, queue.StateRunning)
	// The abandoned job is queued again and keeps its attempt count.
	var abandoned queue.JobKey = dead.Key
	if tl.Job.Key == dead.Key {
		abandoned = live.Key
	}
	rec, _ := e.record(q, abandoned)
	if rec.State != queue.StateQueued || rec.Attempts != 1 || rec.Worker != "" {
		e.t.Fatalf("abandoned = %+v", rec)
	}
	// Redelivery after a report: the stored result is kept, so there is no rescan.
	q2, _ := e.newQueue(nil)
	r := job("a", "rep")
	e.admit(q2, r, queue.Admitted)
	t := e.take(q2, "w1")
	e.report(q2, t, queue.OutcomeInfected)
	lapse()
	if st, err := q2.Reap(e.ctx, "w9", nil); err != nil || st.Requeued != 1 {
		e.t.Fatalf("reap = %+v, %v", st, err)
	}
	t2 := e.take(q2, "w2")
	if !t2.Job.HasResult() || t2.Job.Outcome != queue.OutcomeInfected {
		e.t.Fatalf("redelivered = %+v", t2.Job)
	}
}

func testReaperBuries(e *env) {
	q, _ := e.newQueue(func(o *queue.Options) { o.MaxAttempts = 2 })
	j := job("a", "poison")
	e.admit(q, j, queue.Admitted)
	e.take(q, "w1")
	e.restarted(q, "w1")
	lapse()
	if st, _ := q.Reap(e.ctx, "w9", nil); st.Requeued != 1 {
		e.t.Fatalf("first reap = %+v", st)
	}
	e.take(q, "w1")
	e.restarted(q, "w1")
	lapse()
	var buried []queue.Job
	time.Sleep(60 * time.Millisecond) // the lock of the last cycle
	st, err := q.Reap(e.ctx, "w9", func(j queue.Job) error { buried = append(buried, j); return nil })
	if err != nil || st.Buried != 1 || len(buried) != 1 {
		e.t.Fatalf("second reap = %+v, %v, %v", st, err, buried)
	}
	if buried[0].Sealed != "sealed-poison" || buried[0].State != queue.StateDead || buried[0].Error != "gave up after 2 attempts" {
		e.t.Fatalf("callback got %+v", buried[0])
	}
	e.wantState(q, j.Key, queue.StateDead)
	e.empty(q, "w1")
	// Revival: only a dead job, with attempts reset.
	if ok, err := q.(Subject).Revive(e.ctx, j.Key); err != nil || !ok {
		e.t.Fatalf("Revive = %v, %v", ok, err)
	}
	if ok, _ := q.(Subject).Revive(e.ctx, j.Key); ok {
		e.t.Fatal("revived a job that is not dead")
	}
	tr := e.take(q, "w1")
	if tr.Job.Attempts != 1 || tr.Hold.Epoch != 3 {
		e.t.Fatalf("revived: attempts %d epoch %d", tr.Job.Attempts, tr.Hold.Epoch)
	}

	// A job completed in the meantime is never buried and never gets a callback.
	q2, _ := e.newQueue(func(o *queue.Options) { o.MaxAttempts = 1 })
	k := job("a", "done")
	e.admit(q2, k, queue.Admitted)
	t := e.take(q2, "w1")
	e.report(q2, t, queue.OutcomeClean)
	if ok, _ := q2.Complete(e.ctx, t.Hold, k.Key, queue.OutcomeClean); !ok {
		e.t.Fatal("complete")
	}
	lapse()
	called := false
	if st, _ := q2.Reap(e.ctx, "w9", func(queue.Job) error { called = true; return nil }); st.Buried != 0 || called {
		e.t.Fatalf("a completed job was buried: %+v", st)
	}
	if ok, _ := q2.Bury(e.ctx, nil, k.Key, "x"); ok {
		e.t.Fatal("bury created something for a completed job")
	}
	e.wantState(q2, k.Key, "(none)")
}

func testReaperEligibility(e *env) {
	q, c := e.newQueue(nil)
	// One winner of the lock per cycle.
	if st, _ := q.Reap(e.ctx, "w1", nil); st.Skipped {
		e.t.Fatal("the first reaper was skipped")
	}
	if st, _ := q.Reap(e.ctx, "w2", nil); !st.Skipped {
		e.t.Fatal("a second reaper ran within the lock's lifetime")
	}
	time.Sleep(80 * time.Millisecond)
	if st, _ := q.Reap(e.ctx, "w2", nil); st.Skipped {
		e.t.Fatal("the lock did not expire")
	}
	// A worker that has not run for a lease length does not reap.
	young := e.fresh(func(o *queue.Options) {}, false)
	if st, _ := young.Reap(e.ctx, "w3", nil); !st.Skipped {
		e.t.Fatal("a young process reaped")
	}
	_ = c
}

// fresh is a queue whose clock has not advanced.
func (e *env) fresh(mod func(*queue.Options), advance bool) Subject {
	o := queue.Options{Lanes: []string{"default"}, Lease: Lease, ReapInterval: 50 * time.Millisecond, MaxAttempts: 3, MaxYields: 10}
	mod(&o)
	c := &Clock{t: time.Unix(1_700_000_000, 0)}
	q := e.mk(e.t, o, c)
	if advance {
		c.Advance(time.Hour)
	}
	return q
}

func testBuryByWorker(e *env) {
	q, _ := e.newQueue(nil)
	j := job("a", "b1")
	e.admit(q, j, queue.Admitted)
	tr := e.take(q, "w1")
	if ok, _ := q.Bury(e.ctx, &queue.Hold{Worker: "w2", Epoch: 1}, j.Key, "x"); ok {
		e.t.Fatal("buried by a worker that does not hold it")
	}
	// The reaper's call needs the job unleased at the attempt limit.
	if ok, _ := q.Bury(e.ctx, nil, j.Key, "x"); ok {
		e.t.Fatal("the reaper buried a leased job")
	}
	if ok, err := q.Bury(e.ctx, &tr.Hold, j.Key, "cannot open credentials"); err != nil || !ok {
		e.t.Fatalf("Bury = %v, %v", ok, err)
	}
	rec, _ := e.record(q, j.Key)
	if rec.State != queue.StateDead || rec.Error != "cannot open credentials" {
		e.t.Fatalf("record = %+v", rec)
	}
	// A bury from an old epoch returns 0.
	if ok, _ := q.Bury(e.ctx, &queue.Hold{Worker: "w1", Epoch: 0}, j.Key, "x"); ok {
		e.t.Fatal("old epoch buried")
	}
	// The dead job's consumer share is free again.
	k := job("a", "b2")
	k.ConsumerLimit = 1
	e.admit(q, k, queue.Admitted)
}

func testDepth(e *env) {
	q, _ := e.newQueue(nil)
	if n, age, err := q.Depth(e.ctx); err != nil || n != 0 || age != 0 {
		e.t.Fatalf("empty: %d %v %v", n, age, err)
	}
	e.admit(q, job("a", "d1"), queue.Admitted)
	time.Sleep(200 * time.Millisecond)
	e.admit(q, job("a", "d2"), queue.Admitted)
	n, age, err := q.Depth(e.ctx)
	if err != nil || n != 2 || age < 150*time.Millisecond || age > 5*time.Second {
		e.t.Fatalf("depth = %d, %v, %v", n, age, err)
	}
	// A running job is not waiting, and a long scan does not raise the age.
	e.take(q, "w1")
	n, age, _ = q.Depth(e.ctx)
	if n != 1 || age > 150*time.Millisecond {
		e.t.Fatalf("after a take: %d, %v", n, age)
	}
	ds, err := q.Depths(e.ctx)
	if err != nil || len(ds) != 1 || ds[0].Lane != "default" || ds[0].Waiting != 1 {
		e.t.Fatalf("depths = %+v, %v", ds, err)
	}
	// A job put back for a while (a heavy one) is still waiting work: it counts in its lane.
	t2 := e.take(q, "w1")
	if ok, err := q.Defer(e.ctx, t2.Hold, t2.Job.Key, time.Minute); err != nil || !ok {
		e.t.Fatalf("Defer = %v, %v", ok, err)
	}
	ds, _ = q.Depths(e.ctx)
	if n, _, _ := q.Depth(e.ctx); n != 1 || len(ds) != 1 || ds[0].Waiting != 1 {
		e.t.Fatalf("a deferred job: depth %d, depths %+v", n, ds)
	}
}

// testInvariants drives a long pseudo-random sequence of operations by several
// simulated workers and checks the lifecycle's invariants after every step.
func testInvariants(e *env) {
	q, _ := e.newQueue(func(o *queue.Options) { o.MaxAttempts = 3; o.Lease = Lease })
	rng := newRand(1)
	type held struct {
		hold queue.Hold
		key  queue.JobKey
		rep  bool
	}
	var running []held
	keys := map[queue.JobKey]bool{}
	finished := map[queue.JobKey]bool{}
	for step := 0; step < 400; step++ {
		switch rng.Intn(8) {
		case 0, 1:
			j := job(fmt.Sprint("c", rng.Intn(2)), fmt.Sprint("j", rng.Intn(40)))
			if r, err := q.Admit(e.ctx, j); err != nil {
				e.t.Fatal(err)
			} else if r == queue.Admitted || r == queue.Redelivered {
				keys[j.Key] = true
				delete(finished, j.Key)
			}
		case 2, 3:
			es, err := q.Read(e.ctx, fmt.Sprint("w", rng.Intn(3)), 1, 0)
			if err != nil {
				e.t.Fatal(err)
			}
			for _, en := range es {
				w := fmt.Sprint("w", rng.Intn(3))
				if tr, err := q.Take(e.ctx, w, en); err != nil {
					e.t.Fatal(err)
				} else if tr.Status == queue.TakeOK {
					running = append(running, held{hold: tr.Hold, key: en.Key})
				}
			}
		case 4:
			if len(running) > 0 {
				i := rng.Intn(len(running))
				h := &running[i]
				if ok, _ := q.Report(e.ctx, h.hold, h.key, queue.Result{Outcome: queue.OutcomeClean, Body: "{}"}); ok {
					h.rep = true
				}
			}
		case 5:
			if len(running) > 0 {
				i := rng.Intn(len(running))
				h := running[i]
				if ok, _ := q.Complete(e.ctx, h.hold, h.key, queue.OutcomeClean); ok {
					finished[h.key] = true
				}
				running = append(running[:i], running[i+1:]...)
			}
		case 6:
			if len(running) > 0 {
				i := rng.Intn(len(running))
				_, _ = q.Yield(e.ctx, running[i].hold, running[i].key)
				running = append(running[:i], running[i+1:]...)
			}
		case 7:
			if rng.Intn(4) == 0 {
				lapse()
				_, _ = q.Reap(e.ctx, "reaper", nil)
			}
		}
		// Invariants 1 to 4 on every known job.
		for k := range keys {
			rec, ok, err := q.Get(e.ctx, k)
			if err != nil {
				e.t.Fatal(err)
			}
			if finished[k] && ok {
				e.t.Fatalf("step %d: job %s has a record after it finished", step, k)
			}
			if ok && rec.Attempts < 0 {
				e.t.Fatalf("step %d: negative attempts: %+v", step, rec)
			}
			if ok && (rec.State == queue.StateRunning || rec.State == queue.StateReported) && rec.Worker == "" {
				e.t.Fatalf("step %d: a held job names no worker: %+v", step, rec)
			}
			if ok && rec.State == queue.StateQueued && rec.SID == "" {
				e.t.Fatalf("step %d: a queued job has no entry: %+v", step, rec)
			}
		}
	}
}

// lanesQueue is a queue with a lane "a" of weight 3 and a lane "b" of weight 1.
func lanesQueue(e *env) Subject {
	q, _ := e.newQueue(func(o *queue.Options) {
		o.Lanes = []string{"a", "b"}
		o.Weights = map[string]int{"a": 3, "b": 1}
	})
	return q
}

func inLane(lane, id string) queue.NewJob {
	j := job("c-"+lane, id)
	j.Lane = lane
	j.QueueLimit, j.ConsumerLimit = 1000, 1000
	return j
}

// FR-26: with a backlog in both lanes, free slots go to the lanes in proportion to their weights,
// and an entry read but not wanted goes back without costing the job anything.
func testLanesWeighted(e *env) {
	q := lanesQueue(e)
	for i := 0; i < 100; i++ {
		e.admit(q, inLane("a", fmt.Sprintf("a%d", i)), queue.Admitted)
		e.admit(q, inLane("b", fmt.Sprintf("b%d", i)), queue.Admitted)
	}
	got := map[string]int{}
	for i := 0; i < 40; i++ {
		got[e.readOne(q, "w1").Lane]++ // one free slot at a time
	}
	if got["a"] < 28 || got["a"] > 32 || got["a"]+got["b"] != 40 {
		e.t.Fatalf("40 reads with weights 3:1 gave %v", got)
	}
	// Several free slots at once keep the weights too.
	got = map[string]int{}
	for i := 0; i < 10; i++ {
		es, err := q.Read(e.ctx, "w2", 4, time.Second)
		if err != nil || len(es) != 4 {
			e.t.Fatalf("Read = %v, %v", es, err)
		}
		for _, en := range es {
			got[en.Lane]++
		}
	}
	if got["a"] < 28 || got["a"] > 32 {
		e.t.Fatalf("10 reads of 4 gave %v", got)
	}
	// Nothing was lost to the give-backs: every job is queued or read exactly once.
	seen := map[queue.JobKey]bool{}
	for lane := range map[string]bool{"a": true, "b": true} {
		for i := 0; i < 100; i++ {
			k := queue.KeyOf("c-"+lane, fmt.Sprintf("%s%d", lane, i))
			if rec, ok := e.record(q, k); !ok || rec.Attempts != 0 {
				e.t.Fatalf("job %s: %+v, %v", k, rec, ok)
			}
			seen[k] = true
		}
	}
	if len(seen) != 200 {
		e.t.Fatalf("%d jobs", len(seen))
	}
}

// FR-26: an idle worker waits on all lanes at once, and a new job in any lane wakes it at once.
func testLanesIdleWake(e *env) {
	q := lanesQueue(e)
	if es, err := q.Read(e.ctx, "w1", 2, 200*time.Millisecond); err != nil || len(es) != 0 {
		e.t.Fatalf("an empty queue gave %v, %v", es, err)
	}
	go func() {
		time.Sleep(300 * time.Millisecond)
		_, _ = q.Admit(e.ctx, inLane("b", "late"))
	}()
	start := time.Now()
	es, err := q.Read(e.ctx, "w1", 2, 5*time.Second)
	if err != nil || len(es) != 1 || es[0].Lane != "b" {
		e.t.Fatalf("Read = %v, %v", es, err)
	}
	if d := time.Since(start); d > 2*time.Second {
		e.t.Fatalf("a new job took %v to wake an idle worker", d)
	}
}

// bundleOf queues bundle n of the archive held by h, and returns the aggregate.
func (e *env) bundleOf(q queue.Queue, h queue.Hold, parent queue.JobKey, n int) queue.Aggregate {
	e.t.Helper()
	a, _, ok, err := q.AdmitBundle(e.ctx, h, parent, n, fmt.Sprintf("sha-%d", n), "tar", false, 1, time.Hour)
	if err != nil || !ok {
		e.t.Fatalf("AdmitBundle(%d) = %+v, %v, %v", n, a, ok, err)
	}
	return a
}

// A bundle job is a record of its own in a stream of its own: it is read before the lane's jobs, is
// not counted as waiting, never reaches a consumer, and its result goes into the archive's aggregate.
func testBundles(e *env) {
	q, _ := e.newQueue(nil)
	arc, other := job("a", "archive"), job("a", "other")
	e.admit(q, arc, queue.Admitted)
	pt := e.take(q, "unpacker")
	e.admit(q, other, queue.Admitted)
	for n := 0; n < 3; n++ {
		if a := e.bundleOf(q, pt.Hold, arc.Key, n); a.Queued != int64(n+1) || a.Epoch != pt.Hold.Epoch {
			e.t.Fatalf("aggregate after bundle %d: %+v", n, a)
		}
	}
	// Only the archive's holder may queue a bundle.
	if _, _, ok, err := q.AdmitBundle(e.ctx, queue.Hold{Worker: "w9", Epoch: pt.Hold.Epoch}, arc.Key, 9, "sha-9", "tar", false, 1, time.Hour); err != nil || ok {
		e.t.Fatalf("AdmitBundle by another worker = %v, %v", ok, err)
	}
	// Bundles are not counted as waiting: only the other job is.
	if w, _, err := q.Depth(e.ctx); err != nil || w != 1 {
		e.t.Fatalf("Depth = %d, %v; want 1", w, err)
	}
	// A free worker is given the bundles before the lane's job.
	es, err := q.Read(e.ctx, "w2", 2, time.Second)
	if err != nil || len(es) != 2 || !es[0].Bundle() || !es[1].Bundle() {
		e.t.Fatalf("Read = %+v, %v; want two bundle entries", es, err)
	}
	tr, err := q.Take(e.ctx, "w2", es[0])
	if err != nil || tr.Status != queue.TakeOK {
		e.t.Fatalf("Take bundle = %+v, %v", tr, err)
	}
	b := tr.Job
	if !b.IsBundle() || b.Parent != arc.Key || b.PEpoch != pt.Hold.Epoch || b.Consumer != "" || b.Sealed != "" || b.Form != "tar" || b.SHA != "sha-0" || b.Lane != "default" {
		e.t.Fatalf("bundle record = %+v", b)
	}
	// A bundle is clean: it counts, and the archive goes on.
	a, held, err := q.BundleDone(e.ctx, tr.Hold, b.Key, queue.BundleResult{Outcome: queue.OutcomeClean, Entry: 0, NotOpened: []string{"archives"}})
	if err != nil || !held || a.Done != 1 || a.Stop || a.First.Outcome != queue.OutcomeClean || len(a.NotOpened) != 1 || a.NotOpened[0] != "archives" {
		e.t.Fatalf("BundleDone clean = %+v, %v, %v", a, held, err)
	}
	if pr, err := q.Present(e.ctx, []queue.JobKey{b.Key, queue.BundleKey(arc.Key, 1)}); err != nil || pr[0] || !pr[1] {
		e.t.Fatalf("Present = %v, %v", pr, err)
	}
	if _, held, _ := q.BundleDone(e.ctx, tr.Hold, b.Key, queue.BundleResult{Outcome: queue.OutcomeClean}); held {
		e.t.Fatal("a bundle was ended twice")
	}
	// Another bundle is infected: the archive stops, and the entry number and name are kept.
	t2, err := q.Take(e.ctx, "w2", es[1])
	if err != nil || t2.Status != queue.TakeOK {
		e.t.Fatalf("Take = %+v, %v", t2, err)
	}
	a, held, err = q.BundleDone(e.ctx, t2.Hold, t2.Job.Key, queue.BundleResult{Outcome: queue.OutcomeInfected, Entry: 7, Name: "Test.Sig-1", NotOpened: []string{"zstd"}})
	if err != nil || !held || !a.Stop || a.First != (queue.Best{Outcome: queue.OutcomeInfected, Entry: 7, Name: "Test.Sig-1"}) || len(a.NotOpened) != 2 {
		e.t.Fatalf("BundleDone infected = %+v, %v, %v", a, held, err)
	}
	// The third bundle is not wanted any more.
	e3 := e.readOne(q, "w3")
	if !e3.Bundle() {
		e.t.Fatalf("expected the third bundle, read %+v", e3)
	}
	if tr, err := q.Take(e.ctx, "w3", e3); err != nil || tr.Status != queue.TakeGone {
		e.t.Fatalf("Take after stop = %+v, %v; want gone", tr, err)
	}
	// The unpacker's own result merges by rank: a limit does not replace a detection, but a lower entry number does.
	a, ok, err := q.UnpackState(e.ctx, pt.Hold, arc.Key, true, false, &queue.BundleResult{Outcome: queue.OutcomeLimit, Entry: 1, Name: "ExtractSize"})
	if err != nil || !ok || !a.Walked || a.First.Entry != 7 {
		e.t.Fatalf("UnpackState limit = %+v, %v, %v", a, ok, err)
	}
	a, _, _ = q.UnpackState(e.ctx, pt.Hold, arc.Key, false, false, &queue.BundleResult{Outcome: queue.OutcomeInfected, Entry: 2, Name: "Other.Sig"})
	if a.First.Entry != 2 || a.First.Name != "Other.Sig" {
		e.t.Fatalf("a lower entry number lost the tie: %+v", a)
	}
	if _, ok, _ := q.UnpackState(e.ctx, queue.Hold{Worker: "w9", Epoch: pt.Hold.Epoch}, arc.Key, true, false, nil); ok {
		e.t.Fatal("UnpackState by another worker")
	}
	// The archive's end deletes the aggregate.
	e.report(q, pt, queue.OutcomeInfected)
	if ok, err := q.Complete(e.ctx, pt.Hold, arc.Key, queue.OutcomeInfected); err != nil || !ok {
		e.t.Fatalf("Complete = %v, %v", ok, err)
	}
	if _, ok, _ := q.UnpackState(e.ctx, pt.Hold, arc.Key, true, false, nil); ok {
		e.t.Fatal("the aggregate outlived the archive")
	}
	// The consumer never saw a bundle: its job is the only one it has.
	if w, _, _ := q.Depth(e.ctx); w != 1 {
		e.t.Fatalf("Depth = %d", w)
	}
}

// A bundle that no worker finishes is requeued by the reaper like a job, and one that gives up ends as a
// failed result of its archive, with no callback and no dead-set entry. When the archive is yielded, its
// bundles are no longer wanted and a new attempt starts a new aggregate.
func testBundleReaper(e *env) {
	q, _ := e.newQueue(func(o *queue.Options) { o.MaxAttempts = 2 })
	arc := job("a", "arch2")
	e.admit(q, arc, queue.Admitted)
	pt := e.take(q, "unpacker")
	e.bundleOf(q, pt.Hold, arc.Key, 0)
	t1 := e.take(q, "w2") // the first attempt of the bundle
	if !t1.Job.IsBundle() {
		e.t.Fatalf("took %+v", t1.Job)
	}
	e.restarted(q, "w2", "w3")
	called := 0
	reap := func() {
		e.t.Helper()
		lapse()
		// the unpacker keeps its own lease alive
		if ok, err := q.Renew(e.ctx, pt.Hold, arc.Key); err != nil || !ok {
			e.t.Fatalf("Renew = %v, %v", ok, err)
		}
		if _, err := q.Reap(e.ctx, "reaper", func(queue.Job) error { called++; return nil }); err != nil {
			e.t.Fatal(err)
		}
	}
	reap()                                           // the bundle is requeued
	if t2 := e.take(q, "w3"); t2.Job.Attempts != 2 { // the second and last attempt
		e.t.Fatalf("attempts = %d", t2.Job.Attempts)
	}
	reap() // it gives up
	if called != 0 {
		e.t.Fatal("a bundle had a callback")
	}
	a, ok, err := q.UnpackState(e.ctx, pt.Hold, arc.Key, true, false, nil)
	if err != nil || !ok || a.Done != 1 || a.First.Outcome != queue.OutcomeFailed {
		e.t.Fatalf("aggregate after the bundle gave up: %+v, %v, %v", a, ok, err)
	}
	if pr, _ := q.Present(e.ctx, []queue.JobKey{queue.BundleKey(arc.Key, 0)}); pr[0] {
		e.t.Fatal("the bundle's record outlived it")
	}
	// Yield the archive: a new bundle queued before the next take is not wanted.
	e.bundleOf(q, pt.Hold, arc.Key, 1)
	if r, err := q.Yield(e.ctx, pt.Hold, arc.Key); err != nil || r != queue.Requeued {
		e.t.Fatalf("Yield = %v, %v", r, err)
	}
	be := e.readOne(q, "w4")
	if tr, err := q.Take(e.ctx, "w4", be); err != nil || tr.Status != queue.TakeGone {
		e.t.Fatalf("a bundle of a yielded archive: %+v, %v", tr, err)
	}
	pt2 := e.take(q, "unpacker2")
	if a := e.bundleOf(q, pt2.Hold, arc.Key, 0); a.Queued != 1 || a.Stop || a.Epoch != pt2.Hold.Epoch {
		e.t.Fatalf("a new attempt did not start a new aggregate: %+v", a)
	}
}

// Losing a pod is not an attempt: a job whose worker's pod has gone is given back its take, and set aside only
// after CHITOND_MAX_LOST losses. A job whose worker's container restarted in place is counted as an attempt,
// since it may be what killed the worker.
func testLost(e *env) {
	q, _ := e.newQueue(func(o *queue.Options) { o.MaxAttempts = 3; o.MaxLost = 4 })
	j := job("a", "lost")
	e.admit(q, j, queue.Admitted)

	// The pod is gone (no record, or its own): the take is given back.
	for i, setup := range []func(){func() {}, func() { _ = q.SetPod(e.ctx, "w2") }} {
		e.take(q, fmt.Sprintf("w%d", i+1))
		setup()
		lapse()
		st, err := q.Reap(e.ctx, "reaper", nil)
		if err != nil || st.Requeued != 1 || st.Lost != 1 {
			e.t.Fatalf("reap %d = %+v, %v", i, st, err)
		}
		rec, _ := e.record(q, j.Key)
		if rec.Attempts != 0 || rec.Lost != int64(i+1) || rec.State != queue.StateQueued {
			e.t.Fatalf("after loss %d: %+v", i, rec)
		}
		time.Sleep(60 * time.Millisecond) // the reaper's lock
	}
	// A live worker that dropped the job itself (its status is still there) is not a lost pod: the take counts.
	if sw, ok := q.(interface {
		WriteStatus(context.Context, string, map[string]any) error
	}); ok {
		e.take(q, "w5")
		_ = sw.WriteStatus(e.ctx, "w5", map[string]any{"pod": "w5"})
		lapse()
		_ = sw.WriteStatus(e.ctx, "w5", map[string]any{"pod": "w5"}) // it keeps reporting while it has dropped the job
		if st, _ := q.Reap(e.ctx, "reaper", nil); st.Requeued != 1 || st.Lost != 0 {
			e.t.Fatalf("a live worker dropped the job: %+v", st)
		}
		if rec, _ := e.record(q, j.Key); rec.Attempts != 1 || rec.Lost != 2 {
			e.t.Fatalf("after a drop by a live worker: %+v", rec)
		}
		// Its attempt is given back below, so that the rest of this test counts as before.
		_ = q.SetPod(e.ctx, "w6")
		time.Sleep(60 * time.Millisecond)
		e.take(q, "w6")
		lapse()
		if st, _ := q.Reap(e.ctx, "reaper", nil); st.Requeued != 1 || st.Lost != 1 {
			e.t.Fatalf("a vanished pod: %+v", st)
		}
		time.Sleep(60 * time.Millisecond)
	}
	// The pod's container restarted: the take counts, and a loss is not added.
	e.take(q, "w3")
	e.restarted(q, "w3")
	lapse()
	if st, _ := q.Reap(e.ctx, "reaper", nil); st.Requeued != 1 || st.Lost != 0 {
		e.t.Fatalf("a restarted container: %+v", st)
	}
	if rec, _ := e.record(q, j.Key); rec.Attempts != 2 || rec.Lost != 3 {
		e.t.Fatalf("after a restart: %+v", rec)
	}
	time.Sleep(60 * time.Millisecond)
	// One more loss reaches the limit of 4: the job is set aside, naming the losses.
	e.take(q, "w4")
	lapse()
	var buried []queue.Job
	st, err := q.Reap(e.ctx, "reaper", func(j queue.Job) error { buried = append(buried, j); return nil })
	if err != nil || st.Buried != 1 || len(buried) != 1 || !strings.Contains(buried[0].Error, "lost 4 times") {
		e.t.Fatalf("reap = %+v, %v, %+v", st, err, buried)
	}
	e.wantState(q, j.Key, queue.StateDead)

	// The pod is told from the worker id: its trailing hyphen and six characters are the container's.
	if got := queue.PodOf("chitond-worker-7d9f-x2k4p-abc123"); got != "chitond-worker-7d9f-x2k4p" {
		e.t.Fatalf("PodOf = %q", got)
	}
	if got := queue.PodOf("w1"); got != "w1" {
		e.t.Fatalf("PodOf(w1) = %q", got)
	}
}

// A fleet that is withdrawn again and again, at a steady rate, does not set good jobs aside: every loss is
// given back, so after many of them every job still finishes with its attempts untouched.
func testWithdrawnFleet(e *env) {
	q, _ := e.newQueue(func(o *queue.Options) { o.MaxAttempts = 2; o.MaxLost = 8 })
	const n = 4
	var keys []queue.JobKey
	for i := 0; i < n; i++ {
		j := job("a", fmt.Sprintf("fleet%d", i))
		e.admit(q, j, queue.Admitted)
		keys = append(keys, j.Key)
	}
	for round := 1; round <= 5; round++ {
		for i := 0; i < n; i++ {
			e.take(q, fmt.Sprintf("w%d-%d", round, i)) // taken by a worker whose pod is withdrawn before it finishes
		}
		lapse()
		st, err := q.Reap(e.ctx, "reaper", func(queue.Job) error { e.t.Fatal("a job was set aside"); return nil })
		if err != nil || st.Requeued != n || st.Lost != n || st.Buried != 0 {
			e.t.Fatalf("round %d: %+v, %v", round, st, err)
		}
		time.Sleep(60 * time.Millisecond) // the reaper's lock
	}
	for i := 0; i < n; i++ {
		tr := e.take(q, "survivor")
		if tr.Job.Attempts != 1 || tr.Job.Lost != 5 {
			e.t.Fatalf("after five withdrawals: %+v", tr.Job)
		}
		e.report(q, tr, queue.OutcomeClean)
		if ok, err := q.Complete(e.ctx, tr.Hold, tr.Job.Key, queue.OutcomeClean); err != nil || !ok {
			e.t.Fatalf("Complete = %v, %v", ok, err)
		}
	}
}

// What an earlier attempt at an archive scanned is kept, under the verdict cache's rules: a detection or a rejection of
// the same bytes stands; a clean result stands on the same signature set, or, when its coverage was whole, while it
// is younger than the reuse age; a failure or a limit is never kept; a bundle whose bytes changed is scanned.
func testBundleResultsKept(e *env) {
	q, _ := e.newQueue(func(o *queue.Options) { o.MaxAttempts = 5 })
	arc := job("a", "kept")
	e.admit(q, arc, queue.Admitted)
	pt := e.take(q, "u1")
	results := []queue.BundleResult{
		{Outcome: queue.OutcomeClean, SigVersion: 5},                                                // 0: clean, whole coverage
		{Outcome: queue.OutcomeClean, SigVersion: 5, NotOpened: []string{"zstd"}},                   // 1: clean, content not opened
		{Outcome: queue.OutcomeInfected, Entry: 7, Name: "Sig.One", SigVersion: 5},                  // 2
		{Outcome: queue.OutcomeRejected, Entry: 9, Name: "Heuristics.Encrypted.Zip", SigVersion: 5}, // 3
		{Outcome: queue.OutcomeLimit, Entry: 11, Name: "MaxScanTime", SigVersion: 5},                // 4: not kept
		{Outcome: queue.OutcomeFailed, Name: "scan timed out", SigVersion: 5},                       // 5: not kept
	}
	for n := range results {
		e.bundleOf(q, pt.Hold, arc.Key, n)
	}
	var taken []queue.TakeResult // all are taken first: a detection stops the attempt, and later bundles would be dropped
	for range results {
		taken = append(taken, e.takeBundle(q, "b1"))
	}
	for _, bt := range taken {
		if _, held, err := q.BundleDone(e.ctx, bt.Hold, bt.Job.Key, results[bt.Job.Seq]); err != nil || !held {
			e.t.Fatalf("BundleDone %d = %v, %v", bt.Job.Seq, held, err)
		}
	}
	// The unpacker is lost; the archive is requeued and walked again.
	walk := func(worker string) queue.TakeResult {
		e.restarted(q, "u1")
		lapse()
		if st, _ := q.Reap(e.ctx, "reaper", nil); st.Requeued != 1 {
			e.t.Fatalf("reap = %+v", st)
		}
		time.Sleep(60 * time.Millisecond)
		for { // bundles of the earlier attempt are dropped as they are met
			tr, err := q.Take(e.ctx, worker, e.readOne(q, worker))
			if err != nil {
				e.t.Fatal(err)
			}
			if tr.Status == queue.TakeOK {
				return tr
			}
		}
	}
	known := func(tr queue.TakeResult, n int, sha string, sig int64, reuse time.Duration) bool {
		e.t.Helper()
		_, k, ok, err := q.AdmitBundle(e.ctx, tr.Hold, arc.Key, n, sha, "tar", false, sig, reuse)
		if err != nil || !ok {
			e.t.Fatalf("AdmitBundle(%d) = known %v, ok %v, %v", n, k, ok, err)
		}
		return k
	}
	// (A detection or a rejection that is reused stops the attempt, so each walk checks such a bundle last.)
	// On the same signature set, what was kept is reused, and a failure and a limit are not.
	pt2 := walk("u2")
	for _, c := range []struct {
		n    int
		want bool
	}{{0, true}, {1, true}, {4, false}, {5, false}} {
		if got := known(pt2, c.n, fmt.Sprintf("sha-%d", c.n), 5, 0); got != c.want {
			e.t.Fatalf("same signatures, bundle %d: known = %v, want %v", c.n, got, c.want)
		}
	}
	a, k, _, _ := q.AdmitBundle(e.ctx, pt2.Hold, arc.Key, 3, "sha-3", "tar", false, 5, 0)
	if !k || !a.Stop || a.First.Outcome != queue.OutcomeRejected || a.First.Entry != 9 {
		e.t.Fatalf("a known rejection: %+v known=%v", a, k)
	}
	// A bundle whose bytes changed is not known, however it was scanned.
	pt3 := walk("u3")
	if known(pt3, 2, "sha-other", 5, time.Hour) {
		e.t.Fatal("a bundle with other bytes was taken as known")
	}
	// On a newer signature set a clean result stands only while it is young and was whole, and a detection stands.
	pt4 := walk("u4")
	for _, c := range []struct {
		n    int
		want bool
	}{{0, true}, {1, false}} {
		if got := known(pt4, c.n, fmt.Sprintf("sha-%d", c.n), 6, time.Hour); got != c.want {
			e.t.Fatalf("newer signatures, bundle %d: known = %v, want %v", c.n, got, c.want)
		}
	}
	a, k, _, _ = q.AdmitBundle(e.ctx, pt4.Hold, arc.Key, 2, "sha-2", "tar", false, 6, time.Hour)
	if !k || !a.Stop || a.First.Outcome != queue.OutcomeInfected || a.First.Entry != 7 || a.First.Name != "Sig.One" {
		e.t.Fatalf("a known detection: %+v known=%v", a, k)
	}
	// With no reuse age, a clean result is reused only on the same signature set.
	pt5 := walk("u5")
	for n := 0; n < 2; n++ {
		if known(pt5, n, fmt.Sprintf("sha-%d", n), 6, 0) {
			e.t.Fatalf("no reuse age, bundle %d was reused", n)
		}
	}
	if es, _ := q.Read(e.ctx, "b9", 8, 10*time.Millisecond); len(es) == 0 {
		e.t.Fatal("bundles that were not known were not queued")
	}
}

// takeBundle reads and takes the next entry, which must be a bundle job.
func (e *env) takeBundle(q queue.Queue, worker string) queue.TakeResult {
	e.t.Helper()
	tr := e.take(q, worker)
	if !tr.Job.IsBundle() {
		e.t.Fatalf("took %+v, not a bundle job", tr.Job)
	}
	return tr
}

// beat makes an unpacker alive.
func (e *env) beat(q queue.Queue, unpacker string) {
	e.t.Helper()
	if err := q.UnpackBeat(e.ctx, unpacker); err != nil {
		e.t.Fatal(err)
	}
}

// A worker hands an archive to the unpackers only when one is alive; the archive then waits in the unpack stream, counts as a
// waiting job, and is read by an unpacker and by no worker.
func testHandover(e *env) {
	q, _ := e.newQueue(nil)
	arc := job("a", "archive")
	e.admit(q, arc, queue.Admitted)
	pt := e.take(q, "w1")

	// No unpacker is alive: the worker is told, and the archive stays its own.
	if handed, held, err := q.Handover(e.ctx, pt.Hold, arc.Key); err != nil || handed || !held {
		e.t.Fatalf("Handover with no unpacker = %v, %v, %v; want not handed, still held", handed, held, err)
	}
	e.wantState(q, arc.Key, queue.StateRunning)

	e.beat(q, "u1")
	// Only the holder may hand over.
	if handed, held, err := q.Handover(e.ctx, queue.Hold{Worker: "w9", Epoch: pt.Hold.Epoch}, arc.Key); err != nil || handed || held {
		e.t.Fatalf("Handover by another worker = %v, %v, %v", handed, held, err)
	}
	if handed, held, err := q.Handover(e.ctx, pt.Hold, arc.Key); err != nil || !handed || !held {
		e.t.Fatalf("Handover = %v, %v, %v", handed, held, err)
	}
	rec, _ := e.record(q, arc.Key)
	if rec.Stage != "unpack" || rec.State != queue.StateQueued || rec.Attempts != 0 || rec.Worker != "" {
		e.t.Fatalf("after the handover: %+v; want queued for an unpacker, with no attempt counted", rec)
	}
	// It is still waiting work, and the worker no longer holds it.
	if w, _, err := q.Depth(e.ctx); err != nil || w != 0 {
		e.t.Fatalf("lane depth = %d, %v: the archive is in the unpack stream", w, err)
	}
	if n, err := q.UnpackDemand(e.ctx); err != nil || n != 1 {
		e.t.Fatalf("UnpackDemand = %d, %v", n, err)
	}
	if ok, err := q.Renew(e.ctx, pt.Hold, arc.Key); err != nil || ok {
		e.t.Fatalf("the worker still holds a handed-over job: %v, %v", ok, err)
	}
	// No worker's read gets it.
	if es, err := q.Read(e.ctx, "w2", 1, 50*time.Millisecond); err != nil || len(es) != 0 {
		e.t.Fatalf("a worker read an archive in the unpack stream: %v, %v", es, err)
	}
	// An unpacker's does.
	es, err := q.ReadUnpack(e.ctx, "u1", 1, time.Second)
	if err != nil || len(es) != 1 || es[0].Key != arc.Key || !strings.HasPrefix(es[0].Lane, queue.UnpackMark) {
		e.t.Fatalf("ReadUnpack = %+v, %v", es, err)
	}
}

// An unpacker takes an archive with a lease and an epoch as a worker takes a job, and every way a job leaves the queue works on
// an archive in the unpack stream: yield puts it back there, defer and release too, and complete ends it.
func testUnpackStream(e *env) {
	q, _ := e.newQueue(nil)
	e.beat(q, "u1")
	arc := job("a", "archive")
	e.admit(q, arc, queue.Admitted)
	pt := e.take(q, "w1")
	if handed, _, err := q.Handover(e.ctx, pt.Hold, arc.Key); err != nil || !handed {
		e.t.Fatalf("Handover = %v, %v", handed, err)
	}
	read := func() queue.Entry {
		es, err := q.ReadUnpack(e.ctx, "u1", 1, time.Second)
		if err != nil || len(es) != 1 {
			e.t.Fatalf("ReadUnpack = %+v, %v", es, err)
		}
		return es[0]
	}
	tr, err := q.Take(e.ctx, "u1", read())
	if err != nil || tr.Status != queue.TakeOK || tr.Job.Stage != "unpack" || tr.Job.Epoch != pt.Hold.Epoch+1 {
		e.t.Fatalf("Take = %+v, %v", tr, err)
	}
	if ok, err := q.Renew(e.ctx, tr.Hold, arc.Key); err != nil || !ok {
		e.t.Fatalf("Renew = %v, %v", ok, err)
	}
	// Yield: back in the unpack stream, no attempt counted.
	if r, err := q.Yield(e.ctx, tr.Hold, arc.Key); err != nil || r != queue.Requeued {
		e.t.Fatalf("Yield = %v, %v", r, err)
	}
	if n, _ := q.UnpackDemand(e.ctx); n != 1 {
		e.t.Fatalf("UnpackDemand after a yield = %d", n)
	}
	tr, err = q.Take(e.ctx, "u1", read())
	if err != nil || tr.Status != queue.TakeOK {
		e.t.Fatalf("Take after yield = %+v, %v", tr, err)
	}
	// Defer (the spool has no room): not a failure, and it returns to the unpack stream when due.
	if ok, err := q.Defer(e.ctx, tr.Hold, arc.Key, 50*time.Millisecond); err != nil || !ok {
		e.t.Fatalf("Defer = %v, %v", ok, err)
	}
	if es, _ := q.ReadUnpack(e.ctx, "u1", 1, 10*time.Millisecond); len(es) != 0 {
		e.t.Fatalf("a deferred archive was read at once: %v", es)
	}
	time.Sleep(80 * time.Millisecond)
	if _, err := q.Reap(e.ctx, "w1", nil); err != nil {
		e.t.Fatal(err)
	}
	tr, err = q.Take(e.ctx, "u1", read())
	if err != nil || tr.Status != queue.TakeOK || tr.Job.Stage != "unpack" {
		e.t.Fatalf("Take after the deferral = %+v, %v", tr, err)
	}
	// Report and complete end it, and take nothing else with it.
	if ok, err := q.Report(e.ctx, tr.Hold, arc.Key, queue.Result{Outcome: queue.OutcomeClean, Body: "{}"}); err != nil || !ok {
		e.t.Fatalf("Report = %v, %v", ok, err)
	}
	if ok, err := q.Complete(e.ctx, tr.Hold, arc.Key, queue.OutcomeClean); err != nil || !ok {
		e.t.Fatalf("Complete = %v, %v", ok, err)
	}
	if n, _ := q.UnpackDemand(e.ctx); n != 0 {
		e.t.Fatalf("UnpackDemand after complete = %d", n)
	}
	// An unpacker that stops is not alive, and a lapsed lease puts the archive back in the unpack stream, at the cost of an attempt.
	arc2 := job("a", "archive2")
	e.admit(q, arc2, queue.Admitted)
	pt2 := e.take(q, "w1")
	if handed, _, _ := q.Handover(e.ctx, pt2.Hold, arc2.Key); !handed {
		e.t.Fatal("handover")
	}
	tr2, _ := q.Take(e.ctx, "u1", read())
	time.Sleep(Lease + 100*time.Millisecond)
	if st, err := q.Reap(e.ctx, "w1", nil); err != nil || st.Requeued != 1 {
		e.t.Fatalf("Reap = %+v, %v", st, err)
	}
	rec, _ := e.record(q, arc2.Key)
	// (The unpacker's pod is not known to be there, so the take is given back, as for a worker that was lost.)
	if rec.Stage != "unpack" || rec.State != queue.StateQueued || rec.Attempts > tr2.Job.Attempts {
		e.t.Fatalf("after the lease lapsed: %+v", rec)
	}
	if es, _ := q.ReadUnpack(e.ctx, "u2", 1, time.Second); len(es) != 1 || es[0].Key != arc2.Key {
		e.t.Fatalf("the archive is not back in the unpack stream: %v", es)
	}
}

// An archive that has waited in the unpack stream with no unpacker alive goes back to its lane, with no attempt counted, and
// is scanned inline; with one alive it stays.
func testUnpackBack(e *env) {
	q, _ := e.newQueue(func(o *queue.Options) { o.UnpackWait = 100 * time.Millisecond })
	e.beat(q, "u1")
	arc := job("a", "archive")
	e.admit(q, arc, queue.Admitted)
	pt := e.take(q, "w1")
	if handed, _, _ := q.Handover(e.ctx, pt.Hold, arc.Key); !handed {
		e.t.Fatal("handover")
	}
	time.Sleep(150 * time.Millisecond)
	// An unpacker is alive: it will come to it.
	if _, err := q.Reap(e.ctx, "w1", nil); err != nil {
		e.t.Fatal(err)
	}
	if rec, _ := e.record(q, arc.Key); rec.Stage != "unpack" {
		e.t.Fatalf("an archive moved back while an unpacker was alive: %+v", rec)
	}
	// The unpacker leaves, as one does when it stops or its spool is out of reach.
	if err := q.UnpackLeave(e.ctx, "u1"); err != nil {
		e.t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond) // the reaper's lock lasts one reap interval
	if _, err := q.Reap(e.ctx, "w1", nil); err != nil {
		e.t.Fatal(err)
	}
	rec, _ := e.record(q, arc.Key)
	if rec.Stage != "" || rec.State != queue.StateQueued || rec.Attempts != 0 {
		e.t.Fatalf("after the move back: %+v; want queued in its lane, no attempt counted", rec)
	}
	if n, _ := q.UnpackDemand(e.ctx); n != 0 {
		e.t.Fatalf("UnpackDemand = %d", n)
	}
	if w, _, _ := q.Depth(e.ctx); w != 1 {
		e.t.Fatalf("lane depth = %d", w)
	}
	// With no unpacker alive a worker takes it and scans it inline: a handover now says so.
	pt = e.take(q, "w2")
	if handed, held, err := q.Handover(e.ctx, pt.Hold, arc.Key); err != nil || handed || !held {
		e.t.Fatalf("Handover = %v, %v, %v", handed, held, err)
	}
}

// The spool ledger: reservations count against the limit, every call names the epoch of a job the caller holds, a reservation of
// an earlier epoch is replaced and cannot be changed by a stale unpacker, and the janitor frees only what has no job.
func testSpoolLedger(e *env) {
	q, _ := e.newQueue(nil)
	e.beat(q, "u1")
	if err := q.SpoolSetLimit(e.ctx, 1000); err != nil {
		e.t.Fatal(err)
	}
	hold := func(id string) (queue.NewJob, queue.Hold) {
		j := job("a", id)
		e.admit(q, j, queue.Admitted)
		pt := e.take(q, "w1")
		if handed, _, _ := q.Handover(e.ctx, pt.Hold, j.Key); !handed {
			e.t.Fatal("handover")
		}
		es, _ := q.ReadUnpack(e.ctx, "u1", 1, time.Second)
		tr, err := q.Take(e.ctx, "u1", es[0])
		if err != nil || tr.Status != queue.TakeOK {
			e.t.Fatalf("take %+v %v", tr, err)
		}
		return j, tr.Hold
	}
	a, ha := hold("a1")
	b, hb := hold("b1")
	want := func(limit int64, rs map[queue.JobKey]int64) {
		e.t.Helper()
		l, got, err := q.SpoolState(e.ctx)
		if err != nil || l != limit || len(got) != len(rs) {
			e.t.Fatalf("SpoolState = %d, %v, %v; want %d, %v", l, got, err, limit, rs)
		}
		for k, v := range rs {
			if got[k] != v {
				e.t.Fatalf("SpoolState = %v; want %v", got, rs)
			}
		}
	}
	yes := func(ok bool, err error) {
		e.t.Helper()
		if err != nil || !ok {
			e.t.Fatalf("refused: %v, %v", ok, err)
		}
	}
	no := func(ok bool, err error) {
		e.t.Helper()
		if err != nil || ok {
			e.t.Fatalf("allowed: %v, %v", ok, err)
		}
	}
	yes(q.SpoolReserve(e.ctx, ha, a.Key, 600))
	no(q.SpoolReserve(e.ctx, hb, b.Key, 500)) // 600 + 500 is over 1000
	yes(q.SpoolReserve(e.ctx, hb, b.Key, 400))
	no(q.SpoolGrow(e.ctx, ha, a.Key, 1)) // the limit is reached
	want(1000, map[queue.JobKey]int64{a.Key: 600, b.Key: 400})
	// Setting a reservation again replaces it, within the limit.
	yes(q.SpoolReserve(e.ctx, ha, a.Key, 300))
	yes(q.SpoolGrow(e.ctx, hb, b.Key, 300))
	want(1000, map[queue.JobKey]int64{a.Key: 300, b.Key: 700})
	// Shrinking never takes it below the archive's minimum.
	yes(q.SpoolShrink(e.ctx, hb, b.Key, 500, 400))
	want(1000, map[queue.JobKey]int64{a.Key: 300, b.Key: 400})
	// A caller that does not hold the job at that epoch changes nothing.
	stale := queue.Hold{Worker: "u1", Epoch: ha.Epoch - 1}
	no(q.SpoolGrow(e.ctx, stale, a.Key, 10))
	no(q.SpoolReserve(e.ctx, queue.Hold{Worker: "u9", Epoch: ha.Epoch}, a.Key, 10))
	no(q.SpoolShrink(e.ctx, stale, a.Key, 10, 0))
	no(q.SpoolFree(e.ctx, &stale, a.Key))
	want(1000, map[queue.JobKey]int64{a.Key: 300, b.Key: 400})
	// The janitor may free a reservation only when the job's record is gone.
	no(q.SpoolFree(e.ctx, nil, a.Key))
	yes(q.SpoolFree(e.ctx, &ha, a.Key))
	want(1000, map[queue.JobKey]int64{b.Key: 400})
	if ok, err := q.Complete(e.ctx, hb, b.Key, queue.OutcomeClean); err != nil || !ok {
		e.t.Fatalf("complete: %v %v", ok, err)
	}
	yes(q.SpoolFree(e.ctx, nil, b.Key))
	want(1000, map[queue.JobKey]int64{})
}
