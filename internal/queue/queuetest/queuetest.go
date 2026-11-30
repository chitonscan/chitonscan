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
	Depths(ctx context.Context) (queue.StreamDepth, error)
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
	o := queue.Options{Lease: Lease, ReapInterval: 50 * time.Millisecond, MaxAttempts: 3, MaxYields: 10}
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
		Key: queue.KeyOf(consumer, id), Consumer: consumer, JobID: id,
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
		{"Reaper", testReaper},
		{"ReaperBuries", testReaperBuries},
		{"ReaperEligibility", testReaperEligibility},
		{"BuryByWorker", testBuryByWorker},
		{"Depth", testDepth},
		{"Invariants", testInvariants},
		{"Lost", testLost},
		{"WithdrawnFleet", testWithdrawnFleet},
		{"Fanout", testFanout},
		{"Bundles", testBundles},
		{"WalkedFinish", testWalkedFinish},
		{"Resume", testResume},
		{"BundleReaper", testBundleReaper},
		{"FannedDeadline", testFannedDeadline},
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
	if rec.Consumer != "a" || rec.JobID != "j1" || rec.Sealed != "sealed-j1" || rec.Attempts != 0 || rec.Epoch != 0 || rec.SID == "" || rec.Opts != "archives=open" {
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
	stale := queue.Entry{Stream: queue.QueueMark, ID: "1-1", Key: s.Key}
	if r, err := q3.Take(e.ctx, "w1", stale); err != nil || r.Status != queue.TakeStale {
		e.t.Fatalf("stale: %+v %v", r, err)
	}
	// The current entry still works.
	e.take(q3, "w1")

	// held: another worker holds a lease on the job.
	q4, _ := e.newQueue(nil)
	h := job("a", "h")
	e.admit(q4, h, queue.Admitted)
	t1 := e.take(q4, "w1")
	en = queue.Entry{Stream: queue.QueueMark, ID: t1.Job.SID, Key: h.Key} // a second read of the same entry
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
	o := queue.Options{Lease: Lease, ReapInterval: 50 * time.Millisecond, MaxAttempts: 3, MaxYields: 10}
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
	if err != nil || ds.Waiting != 1 {
		e.t.Fatalf("depths = %+v, %v", ds, err)
	}
	// A job put back for a while is still waiting work.
	t2 := e.take(q, "w1")
	if ok, err := q.Defer(e.ctx, t2.Hold, t2.Job.Key, time.Minute); err != nil || !ok {
		e.t.Fatalf("Defer = %v, %v", ok, err)
	}
	ds, _ = q.Depths(e.ctx)
	if n, _, _ := q.Depth(e.ctx); n != 1 || ds.Waiting != 1 {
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

// fanned takes the next entry as an archive and gives it a place among those fanned out.
func (e *env) fanned(q queue.Queue, worker string, max int) (queue.TakeResult, queue.FanStart) {
	e.t.Helper()
	tr := e.take(q, worker)
	st, err := q.Fanout(e.ctx, tr.Hold, tr.Job.Key, max, false)
	if err != nil || st.Status == queue.FanBusy {
		e.t.Fatalf("Fanout = %+v, %v", st, err)
	}
	return tr, st
}

// bundleOf queues bundle n of the archive held by h, of generation gen.
func (e *env) bundleOf(q queue.Queue, h queue.Hold, parent queue.JobKey, gen int64, n int) {
	e.t.Helper()
	ok, err := q.AdmitBundle(e.ctx, h, parent, gen, n, "tar", fmt.Sprintf("sha-%d", n), int64(100*(n+1)), fmt.Sprintf("at-%d", n))
	if err != nil || !ok {
		e.t.Fatalf("AdmitBundle(%d) = %v, %v", n, ok, err)
	}
}

func (e *env) agg(q queue.Queue, key queue.JobKey) queue.Aggregate {
	e.t.Helper()
	a, ok, err := q.Aggregate(e.ctx, key)
	if err != nil || !ok {
		e.t.Fatalf("Aggregate = %+v, %v, %v", a, ok, err)
	}
	return a
}

// At most max archives are fanned out at once; one beyond it is told to wait, and the archive's own holder keeps its place.
// A new aggregate is of a generation no earlier one had; a second call by the same holder finds it.
func testFanout(e *env) {
	q, _ := e.newQueue(nil)
	a1, a2 := job("a", "arc1"), job("a", "arc2")
	e.admit(q, a1, queue.Admitted)
	e.admit(q, a2, queue.Admitted)
	t1, st := e.fanned(q, "w1", 1)
	if st.Status != queue.FanFresh || st.Agg.Gen < 1 || st.Agg.Queued != 0 || st.Agg.Walked || st.Agg.Stop {
		e.t.Fatalf("a first fan-out: %+v", st)
	}
	t2 := e.take(q, "w2")
	if st2, err := q.Fanout(e.ctx, t2.Hold, a2.Key, 1, false); err != nil || st2.Status != queue.FanBusy {
		e.t.Fatalf("a second archive beyond the limit: %+v, %v", st2, err)
	}
	if n, err := q.Fanned(e.ctx); err != nil || n != 1 {
		e.t.Fatalf("Fanned = %d, %v", n, err)
	}
	// Only the holder may ask.
	if st3, _ := q.Fanout(e.ctx, queue.Hold{Worker: "w9", Epoch: t1.Hold.Epoch}, a1.Key, 1, false); st3.Status != queue.FanBusy {
		e.t.Fatalf("Fanout by another worker = %+v", st3)
	}
	again, err := q.Fanout(e.ctx, t1.Hold, a1.Key, 1, false)
	if err != nil || again.Status != queue.FanResume || again.Agg.Gen != st.Agg.Gen {
		e.t.Fatalf("Fanout again = %+v, %v", again, err)
	}
	afresh, err := q.Fanout(e.ctx, t1.Hold, a1.Key, 1, true)
	if err != nil || afresh.Status != queue.FanFresh || afresh.Agg.Gen <= st.Agg.Gen {
		e.t.Fatalf("Fanout afresh = %+v, %v", afresh, err)
	}
	// The archive's end gives its place back.
	e.report(q, t1, queue.OutcomeClean)
	if ok, err := q.Complete(e.ctx, t1.Hold, a1.Key, queue.OutcomeClean); err != nil || !ok {
		e.t.Fatalf("Complete = %v, %v", ok, err)
	}
	if _, ok, _ := q.Aggregate(e.ctx, a1.Key); ok {
		e.t.Fatal("the aggregate outlived the archive")
	}
	if st2, err := q.Fanout(e.ctx, t2.Hold, a2.Key, 1, false); err != nil || st2.Status != queue.FanFresh {
		e.t.Fatalf("Fanout once a place is free = %+v, %v", st2, err)
	}
}

// A bundle job is a record of its own in a stream of its own: it is read before the queue's jobs, is not counted as waiting,
// never reaches a consumer, and its result goes into the archive's aggregate. The walk lets the archive go; a detection stops
// it; the last piece of work queues it to be finished, and its end deletes the aggregate.
func testBundles(e *env) {
	q, _ := e.newQueue(nil)
	arc, other := job("a", "archive"), job("a", "other")
	e.admit(q, arc, queue.Admitted)
	pt, st := e.fanned(q, "walker", 4)
	gen := st.Agg.Gen
	e.admit(q, other, queue.Admitted)
	for n := 0; n < 3; n++ {
		e.bundleOf(q, pt.Hold, arc.Key, gen, n)
	}
	if a := e.agg(q, arc.Key); a.Queued != 3 || a.ResumeAt != 300 || a.ResumeSHA != "at-2" {
		e.t.Fatalf("aggregate after three bundles: %+v", a)
	}
	// A bundle already queued is not queued again; one out of order is an error; another worker, or another generation, may not.
	if ok, err := q.AdmitBundle(e.ctx, pt.Hold, arc.Key, gen, 1, "tar", "x", 1, "x"); err != nil || !ok {
		e.t.Fatalf("AdmitBundle of a queued bundle = %v, %v", ok, err)
	}
	if _, err := q.AdmitBundle(e.ctx, pt.Hold, arc.Key, gen, 5, "tar", "x", 1, "x"); err == nil {
		e.t.Fatal("a bundle out of order was queued")
	}
	if ok, _ := q.AdmitBundle(e.ctx, queue.Hold{Worker: "w9", Epoch: pt.Hold.Epoch}, arc.Key, gen, 3, "tar", "x", 1, "x"); ok {
		e.t.Fatal("AdmitBundle by another worker")
	}
	if ok, _ := q.AdmitBundle(e.ctx, pt.Hold, arc.Key, gen+1, 3, "tar", "x", 1, "x"); ok {
		e.t.Fatal("AdmitBundle of another generation")
	}
	if a := e.agg(q, arc.Key); a.Queued != 3 {
		e.t.Fatalf("queued = %d", a.Queued)
	}
	// Bundles are not counted as waiting: only the other job is.
	if w, _, err := q.Depth(e.ctx); err != nil || w != 1 {
		e.t.Fatalf("Depth = %d, %v; want 1", w, err)
	}
	// A free worker is given the bundles before the queue's job.
	es, err := q.Read(e.ctx, "w2", 2, time.Second)
	if err != nil || len(es) != 2 || !es[0].Bundle() || !es[1].Bundle() {
		e.t.Fatalf("Read = %+v, %v; want two bundle entries", es, err)
	}
	tr, err := q.Take(e.ctx, "w2", es[0])
	if err != nil || tr.Status != queue.TakeOK {
		e.t.Fatalf("Take bundle = %+v, %v", tr, err)
	}
	b := tr.Job
	if !b.IsBundle() || b.Parent != arc.Key || b.Gen != gen || b.Seq != 0 || b.Consumer != "" || b.Sealed != "" || b.Form != "tar" || b.SHA != "sha-0" {
		e.t.Fatalf("bundle record = %+v", b)
	}
	// A clean bundle counts, and the archive goes on.
	if held, err := q.BundleDone(e.ctx, tr.Hold, b.Key, queue.BundleResult{Outcome: queue.OutcomeClean, NotOpened: []string{"archives"}}); err != nil || !held {
		e.t.Fatalf("BundleDone clean = %v, %v", held, err)
	}
	if a := e.agg(q, arc.Key); a.Done != 1 || a.Stop || a.First.Outcome != queue.OutcomeClean || len(a.NotOpened) != 1 {
		e.t.Fatalf("aggregate after a clean bundle: %+v", a)
	}
	if held, _ := q.BundleDone(e.ctx, tr.Hold, b.Key, queue.BundleResult{Outcome: queue.OutcomeClean}); held {
		e.t.Fatal("a bundle was ended twice")
	}
	// Another is infected: the archive stops, and the entry, the bundle and the name are kept.
	t2, err := q.Take(e.ctx, "w2", es[1])
	if err != nil || t2.Status != queue.TakeOK {
		e.t.Fatalf("Take = %+v, %v", t2, err)
	}
	if held, err := q.BundleDone(e.ctx, t2.Hold, t2.Job.Key, queue.BundleResult{Outcome: queue.OutcomeInfected, Entry: 7, Name: "Test.Sig-1", NotOpened: []string{"rar"}}); err != nil || !held {
		e.t.Fatalf("BundleDone infected = %v, %v", held, err)
	}
	a := e.agg(q, arc.Key)
	if !a.Stop || a.First != (queue.Best{Outcome: queue.OutcomeInfected, Entry: 7, Seq: 1, Name: "Test.Sig-1"}) || len(a.NotOpened) != 2 {
		e.t.Fatalf("aggregate after a detection: %+v", a)
	}
	// Nothing more is queued once the archive has stopped.
	if ok, _ := q.AdmitBundle(e.ctx, pt.Hold, arc.Key, gen, 3, "tar", "x", 1, "x"); ok {
		e.t.Fatal("a bundle was queued after a detection")
	}
	// The walk ends with its own result, which ranks below the detection: the archive is fanned, held by no worker and in no stream.
	if ws, err := q.Walked(e.ctx, pt.Hold, arc.Key, gen, "", 4096, &queue.BundleResult{Outcome: queue.OutcomeLimit, Entry: 9, Name: "ExtractSize"}); err != nil || ws != queue.WalkedFanned {
		e.t.Fatalf("Walked = %q, %v", ws, err)
	}
	rec, _ := e.record(q, arc.Key)
	if rec.State != queue.StateFanned || rec.SID != "" || rec.Worker != "" {
		e.t.Fatalf("a fanned archive: %+v", rec)
	}
	if a := e.agg(q, arc.Key); !a.Walked || a.Size != 4096 || a.First.Entry != 7 {
		e.t.Fatalf("aggregate after the walk: %+v", a)
	}
	if ok, _ := q.Renew(e.ctx, pt.Hold, arc.Key); ok {
		e.t.Fatal("the walking worker still holds a fanned archive")
	}
	// The last bundle is taken and ended unscanned, as the archive has stopped: the archive is queued to be finished.
	e3 := e.readOne(q, "w3")
	t3, err := q.Take(e.ctx, "w3", e3)
	if err != nil || t3.Status != queue.TakeOK || t3.Job.Seq != 2 {
		e.t.Fatalf("Take the last bundle = %+v, %v", t3, err)
	}
	if held, err := q.BundleDone(e.ctx, t3.Hold, t3.Job.Key, queue.BundleResult{Outcome: queue.OutcomeSkipped}); err != nil || !held {
		e.t.Fatalf("BundleDone skipped = %v, %v", held, err)
	}
	if a := e.agg(q, arc.Key); a.Done != 3 || a.First.Outcome != queue.OutcomeInfected {
		e.t.Fatalf("aggregate after a skipped bundle: %+v", a)
	}
	// The archive to be finished is in the bundle stream, read before the queue's job.
	fe := e.readOne(q, "w4")
	if !fe.Bundle() || fe.Key != arc.Key {
		e.t.Fatalf("read %+v; want the archive to be finished", fe)
	}
	ft, err := q.Take(e.ctx, "w4", fe)
	if err != nil || ft.Status != queue.TakeOK || ft.Job.Stage != queue.StageFinish || ft.Job.Sealed != arc.Sealed {
		e.t.Fatalf("Take the archive to finish = %+v, %v", ft, err)
	}
	e.report(q, ft, queue.OutcomeInfected)
	if ok, err := q.Complete(e.ctx, ft.Hold, arc.Key, queue.OutcomeInfected); err != nil || !ok {
		e.t.Fatalf("Complete = %v, %v", ok, err)
	}
	if _, ok, _ := q.Aggregate(e.ctx, arc.Key); ok {
		e.t.Fatal("the aggregate outlived the archive")
	}
	if n, _ := q.Fanned(e.ctx); n != 0 {
		e.t.Fatalf("Fanned = %d after the end", n)
	}
	// The consumer never saw a bundle: its job is the only one it has.
	if w, _, _ := q.Depth(e.ctx); w != 1 {
		e.t.Fatalf("Depth = %d", w)
	}
}

// A walk whose bundles are all done by its end, or that queued none, queues the archive to be finished at once.
func testWalkedFinish(e *env) {
	q, _ := e.newQueue(nil)
	arc := job("a", "quick")
	e.admit(q, arc, queue.Admitted)
	pt, st := e.fanned(q, "walker", 4)
	e.bundleOf(q, pt.Hold, arc.Key, st.Agg.Gen, 0)
	bt := e.take(q, "w2")
	if held, err := q.BundleDone(e.ctx, bt.Hold, bt.Job.Key, queue.BundleResult{Outcome: queue.OutcomeClean}); err != nil || !held {
		e.t.Fatalf("BundleDone = %v, %v", held, err)
	}
	// Not walked yet: the archive is still the walking worker's.
	if rec, _ := e.record(q, arc.Key); rec.State != queue.StateRunning {
		e.t.Fatalf("before the walk's end: %+v", rec)
	}
	if ws, err := q.Walked(e.ctx, queue.Hold{Worker: "w9", Epoch: pt.Hold.Epoch}, arc.Key, st.Agg.Gen, "sum", 1, nil); err != nil || ws != queue.WalkedNotHeld {
		e.t.Fatalf("Walked by another worker = %q, %v", ws, err)
	}
	if ws, err := q.Walked(e.ctx, pt.Hold, arc.Key, st.Agg.Gen, "sum", 1, nil); err != nil || ws != queue.WalkedFinish {
		e.t.Fatalf("Walked = %q, %v", ws, err)
	}
	ft := e.take(q, "w3")
	if ft.Job.Key != arc.Key || ft.Job.Stage != queue.StageFinish {
		e.t.Fatalf("took %+v; want the archive to finish", ft.Job)
	}
	if a := e.agg(q, arc.Key); a.SHA != "sum" || a.First.Outcome != queue.OutcomeClean {
		e.t.Fatalf("aggregate = %+v", a)
	}
	// A finishing worker that is lost leaves the archive in the bundle stream for the next.
	if r, err := q.Yield(e.ctx, ft.Hold, arc.Key); err != nil || r != queue.Requeued {
		e.t.Fatalf("Yield = %v, %v", r, err)
	}
	if again := e.readOne(q, "w4"); !again.Bundle() || again.Key != arc.Key {
		e.t.Fatalf("the yielded archive to finish went to %+v", again)
	}
}

// The walking worker lost part way leaves its bundles standing: the next take of the archive resumes the walk from where the last
// queued bundle ended. A walk started afresh drops the bundles of the earlier generation.
func testResume(e *env) {
	q, _ := e.newQueue(nil)
	arc := job("a", "resumed")
	e.admit(q, arc, queue.Admitted)
	pt, st := e.fanned(q, "walker", 4)
	for n := 0; n < 2; n++ {
		e.bundleOf(q, pt.Hold, arc.Key, st.Agg.Gen, n)
	}
	// The walking worker stops: the archive goes back to the queue, and its bundles stand.
	if r, err := q.Yield(e.ctx, pt.Hold, arc.Key); err != nil || r != queue.Requeued {
		e.t.Fatalf("Yield = %v, %v", r, err)
	}
	b0 := e.take(q, "w2")
	if !b0.Job.IsBundle() || b0.Job.Seq != 0 {
		e.t.Fatalf("took %+v; want bundle 0", b0.Job)
	}
	if held, err := q.BundleDone(e.ctx, b0.Hold, b0.Job.Key, queue.BundleResult{Outcome: queue.OutcomeClean}); err != nil || !held {
		e.t.Fatalf("BundleDone = %v, %v", held, err)
	}
	b1 := e.take(q, "w2") // still being scanned when the walk is resumed
	// The next walk resumes.
	pt2, st2 := e.fanned(q, "walker2", 4)
	if pt2.Job.Key != arc.Key || st2.Status != queue.FanResume || st2.Agg.Gen != st.Agg.Gen || st2.Agg.Queued != 2 || st2.Agg.Done != 1 ||
		st2.Agg.ResumeAt != 200 || st2.Agg.ResumeSHA != "at-1" {
		e.t.Fatalf("a resumed walk: %+v %+v", pt2.Job, st2)
	}
	e.bundleOf(q, pt2.Hold, arc.Key, st2.Agg.Gen, 2)
	// It finds the archive changed: a new generation, whose old bundles are dropped at their take.
	st3, err := q.Fanout(e.ctx, pt2.Hold, arc.Key, 4, true)
	if err != nil || st3.Status != queue.FanFresh || st3.Agg.Gen <= st.Agg.Gen || st3.Agg.Queued != 0 || st3.Agg.Done != 0 {
		e.t.Fatalf("afresh = %+v, %v", st3, err)
	}
	en := e.readOne(q, "w3")
	if tr, err := q.Take(e.ctx, "w3", en); err != nil || tr.Status != queue.TakeGone {
		e.t.Fatalf("a bundle of an earlier generation: %+v, %v", tr, err)
	}
	// One of them that was being scanned ends, and its result is not counted.
	if held, err := q.BundleDone(e.ctx, b1.Hold, b1.Job.Key, queue.BundleResult{Outcome: queue.OutcomeInfected, Name: "Old.Sig"}); err != nil || !held {
		e.t.Fatalf("BundleDone of an earlier generation = %v, %v", held, err)
	}
	if a := e.agg(q, arc.Key); a.Done != 0 || a.Stop {
		e.t.Fatalf("an earlier generation's result was counted: %+v", a)
	}
	// The new generation's bundle 0 takes the place of the old one's.
	e.bundleOf(q, pt2.Hold, arc.Key, st3.Agg.Gen, 0)
	if bt := e.take(q, "w4"); bt.Job.Gen != st3.Agg.Gen || bt.Job.Seq != 0 {
		e.t.Fatalf("took %+v", bt.Job)
	}
}

// A bundle that no worker finishes is requeued by the reaper like a job, and one that gives up ends as a failed result of its
// archive, with no callback and no dead-set entry; when it was the last piece of work, the archive is queued to be finished.
func testBundleReaper(e *env) {
	q, _ := e.newQueue(func(o *queue.Options) { o.MaxAttempts = 2 })
	arc := job("a", "arch2")
	e.admit(q, arc, queue.Admitted)
	pt, st := e.fanned(q, "walker", 4)
	e.bundleOf(q, pt.Hold, arc.Key, st.Agg.Gen, 0)
	if ws, err := q.Walked(e.ctx, pt.Hold, arc.Key, st.Agg.Gen, "sum", 1, nil); err != nil || ws != queue.WalkedFanned {
		e.t.Fatalf("Walked = %q, %v", ws, err)
	}
	t1 := e.take(q, "w2") // the first attempt of the bundle
	if !t1.Job.IsBundle() {
		e.t.Fatalf("took %+v", t1.Job)
	}
	e.restarted(q, "w2", "w3")
	called := 0
	reap := func() {
		e.t.Helper()
		lapse()
		if _, err := q.Reap(e.ctx, "reaper", func(queue.Job) error { called++; return nil }); err != nil {
			e.t.Fatal(err)
		}
		time.Sleep(60 * time.Millisecond) // the reaper's lock
	}
	reap()                                           // the bundle is requeued
	if t2 := e.take(q, "w3"); t2.Job.Attempts != 2 { // the second and last attempt
		e.t.Fatalf("attempts = %d", t2.Job.Attempts)
	}
	reap() // it gives up
	if called != 0 {
		e.t.Fatal("a bundle had a callback")
	}
	if a := e.agg(q, arc.Key); a.Done != 1 || a.First.Outcome != queue.OutcomeFailed {
		e.t.Fatalf("aggregate after the bundle gave up: %+v", a)
	}
	if _, ok := e.record(q, queue.BundleKey(arc.Key, 0)); ok {
		e.t.Fatal("the bundle's record outlived it")
	}
	if ft := e.take(q, "w4"); ft.Job.Key != arc.Key || ft.Job.Stage != queue.StageFinish {
		e.t.Fatalf("took %+v; want the archive to finish", ft.Job)
	}
}

// An archive whose bundles have not all ended by the job deadline is buried as timed out by the reaper, with its callback.
func testFannedDeadline(e *env) {
	q, _ := e.newQueue(func(o *queue.Options) { o.JobTimeout = 300 * time.Millisecond })
	arc := job("a", "slow")
	e.admit(q, arc, queue.Admitted)
	pt, st := e.fanned(q, "walker", 4)
	e.bundleOf(q, pt.Hold, arc.Key, st.Agg.Gen, 0)
	if ws, err := q.Walked(e.ctx, pt.Hold, arc.Key, st.Agg.Gen, "sum", 1, nil); err != nil || ws != queue.WalkedFanned {
		e.t.Fatalf("Walked = %q, %v", ws, err)
	}
	// Within the deadline nothing happens.
	if st, err := q.Reap(e.ctx, "reaper", nil); err != nil || st.Buried != 0 {
		e.t.Fatalf("reap within the deadline = %+v, %v", st, err)
	}
	time.Sleep(400 * time.Millisecond)
	var buried []queue.Job
	rs, err := q.Reap(e.ctx, "reaper", func(j queue.Job) error { buried = append(buried, j); return nil })
	if err != nil || rs.Buried != 1 || len(buried) != 1 || buried[0].Error != "scan timed out" || buried[0].Sealed != arc.Sealed {
		e.t.Fatalf("reap past the deadline = %+v, %v, %+v", rs, err, buried)
	}
	e.wantState(q, arc.Key, queue.StateDead)
	if n, _ := q.Fanned(e.ctx); n != 0 {
		e.t.Fatalf("Fanned = %d", n)
	}
	// Its bundle is dropped at its take.
	en := e.readOne(q, "w2")
	if tr, err := q.Take(e.ctx, "w2", en); err != nil || tr.Status != queue.TakeGone {
		e.t.Fatalf("a bundle of a buried archive: %+v, %v", tr, err)
	}
}
