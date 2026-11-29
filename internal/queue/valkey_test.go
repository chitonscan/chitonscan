package queue_test

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/queue/queuetest"
	"github.com/redis/go-redis/v9"
)

// The contract tests need a real Valkey (7.2 or later). Set CHITOND_TEST_VALKEY
// to its host:port; the instance is emptied by every test, so use a throwaway
// one. CI starts one as a service container.
func admin(t *testing.T) *redis.Client {
	t.Helper()
	addr := os.Getenv("CHITOND_TEST_VALKEY")
	if addr == "" {
		t.Skip("CHITOND_TEST_VALKEY is not set")
	}
	c := redis.NewClient(&redis.Options{Addr: addr, Protocol: 2, DisableIdentity: true})
	t.Cleanup(func() { _ = c.Close() })
	if err := c.Ping(context.Background()).Err(); err != nil {
		t.Fatalf("cannot reach the test Valkey: %v", err)
	}
	return c
}

func reset(t *testing.T, a *redis.Client) {
	t.Helper()
	ctx := context.Background()
	if err := a.FlushDB(ctx).Err(); err != nil {
		t.Fatal(err)
	}
	if err := a.ConfigSet(ctx, "maxmemory-policy", "noeviction").Err(); err != nil {
		t.Fatal(err)
	}
}

// restrictedClient creates the account `chitonscan` with the rules the queue documents and connects as it.
func restrictedClient(t *testing.T, a *redis.Client) *redis.Client {
	t.Helper()
	args := append([]any{"ACL", "SETUSER", "chitonscan", "reset", "on", ">test-password"}, toAny(strings.Fields(queue.ACLRules))...)
	if err := a.Do(context.Background(), args...).Err(); err != nil {
		t.Fatal(err)
	}
	c := redis.NewClient(&redis.Options{Addr: a.Options().Addr, Username: "chitonscan", Password: "test-password", Protocol: 2, DisableIdentity: true})
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func toAny(s []string) []any {
	out := make([]any, len(s))
	for i, v := range s {
		out[i] = v
	}
	return out
}

func factory(restricted bool) queuetest.Factory {
	return func(t *testing.T, o queue.Options, c *queuetest.Clock) queuetest.Subject {
		a := admin(t)
		reset(t, a)
		rdb := a
		if restricted {
			rdb = restrictedClient(t, a)
		}
		o.Clock = c.Now
		q, _, err := queue.New(context.Background(), rdb, o)
		if err != nil {
			t.Fatal(err)
		}
		return q
	}
}

func TestContractFullAccount(t *testing.T)       { queuetest.Run(t, factory(false)) }
func TestContractRestrictedAccount(t *testing.T) { queuetest.Run(t, factory(true)) }

func TestAccessRefusesOtherCommands(t *testing.T) {
	a := admin(t)
	reset(t, a)
	r := restrictedClient(t, a)
	ctx := context.Background()
	for name, err := range map[string]error{
		"FLUSHALL":    r.FlushAll(ctx).Err(),
		"outside key": r.Set(ctx, "other:key", "x", 0).Err(),
		"EVAL":        r.Eval(ctx, "return 1", nil).Err(),
		"KEYS":        r.Keys(ctx, "*").Err(),
	} {
		if err == nil || !strings.Contains(err.Error(), "NOPERM") {
			t.Errorf("%s: %v, want NOPERM", name, err)
		}
	}
	if err := r.Set(ctx, "chiton:x", "x", time.Minute).Err(); err != nil {
		t.Errorf("an allowed command on an allowed key: %v", err)
	}
}

func TestLifetimes(t *testing.T) {
	a := admin(t)
	reset(t, a)
	ctx := context.Background()
	q, _, err := queue.New(ctx, a, queue.Options{Lanes: []string{"default"}, Lease: 90 * time.Second, ReapInterval: 15 * time.Second, MaxAttempts: 1, MaxYields: 1})
	if err != nil {
		t.Fatal(err)
	}
	j := queue.NewJob{Key: queue.KeyOf("a", "1"), Consumer: "a", JobID: "1", Lane: "default", Sealed: "s", QueueLimit: 10, ConsumerLimit: 10}
	if _, err := q.Admit(ctx, j); err != nil {
		t.Fatal(err)
	}
	within := func(key string, want time.Duration) {
		t.Helper()
		ttl, err := a.PTTL(ctx, key).Result()
		if err != nil || ttl <= 0 || ttl > want || ttl < want-time.Minute {
			t.Errorf("%s lifetime = %v, %v; want about %v", key, ttl, err, want)
		}
	}
	jk := "chiton:job:" + string(j.Key)
	within(jk, queue.RecordTTL)
	es, _ := q.Read(ctx, "w", 1, time.Second)
	tr, _ := q.Take(ctx, "w", es[0])
	within("chiton:lease:"+string(j.Key), 90*time.Second)
	_, _ = q.Report(ctx, tr.Hold, j.Key, queue.Result{Outcome: queue.OutcomeClean, Body: "{}"})
	_, _ = q.Complete(ctx, tr.Hold, j.Key, queue.OutcomeUndelivered)
	within("chiton:done:"+string(j.Key), queue.DoneTTL)
	within("chiton:undel:"+string(j.Key), queue.DoneTTL)
	if n, _ := a.Exists(ctx, jk).Result(); n != 0 {
		t.Error("the record outlived complete")
	}
	// A buried job's record lives 7 days, and the layout version is recorded.
	k := queue.NewJob{Key: queue.KeyOf("a", "2"), Consumer: "a", JobID: "2", Lane: "default", Sealed: "s", QueueLimit: 10, ConsumerLimit: 10}
	_, _ = q.Admit(ctx, k)
	es, _ = q.Read(ctx, "w", 1, time.Second)
	tr, _ = q.Take(ctx, "w", es[0])
	if ok, _ := q.Bury(ctx, &tr.Hold, k.Key, "x"); !ok {
		t.Fatal("bury")
	}
	within("chiton:job:"+string(k.Key), queue.DeadTTL)
	if v, _ := a.HGet(ctx, "chiton:meta", "schema").Result(); v != "1" {
		t.Errorf("schema = %q", v)
	}
}

// Start-up rule 18 and the layout version.
func TestServerChecks(t *testing.T) {
	a := admin(t)
	reset(t, a)
	ctx := context.Background()
	opt := queue.Options{Lanes: []string{"default"}, Lease: time.Second, ReapInterval: time.Second, MaxAttempts: 3, MaxYields: 10}
	if err := a.ConfigSet(ctx, "maxmemory-policy", "allkeys-lru").Err(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := queue.New(ctx, a, opt); err == nil || !strings.Contains(err.Error(), "rule 18") {
		t.Fatalf("eviction policy accepted: %v", err)
	}
	reset(t, a)
	if _, unbounded, err := queue.New(ctx, a, opt); err != nil || !unbounded {
		t.Fatalf("maxmemory 0 must warn: %v %v", unbounded, err)
	}
	if err := a.HSet(ctx, "chiton:meta", "schema", 99).Err(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := queue.New(ctx, a, opt); err == nil || !strings.Contains(err.Error(), "newer") {
		t.Fatalf("a newer schema was accepted: %v", err)
	}
}

// NFR-5: admitted jobs survive a Valkey restart is a deployment property (the
// append-only file); here, the queue survives a new process on the same data.
func TestNewProcessSeesQueuedJobs(t *testing.T) {
	a := admin(t)
	reset(t, a)
	ctx := context.Background()
	opt := queue.Options{Lanes: []string{"default"}, Lease: time.Second, ReapInterval: time.Second, MaxAttempts: 3, MaxYields: 10}
	q1, _, _ := queue.New(ctx, a, opt)
	j := queue.NewJob{Key: queue.KeyOf("a", "1"), Consumer: "a", JobID: "1", Lane: "default", Sealed: "s", QueueLimit: 10, ConsumerLimit: 10}
	if _, err := q1.Admit(ctx, j); err != nil {
		t.Fatal(err)
	}
	q2, _, err := queue.New(ctx, a, opt)
	if err != nil {
		t.Fatal(err)
	}
	es, err := q2.Read(ctx, "w", 1, time.Second)
	if err != nil || len(es) != 1 || es[0].Key != j.Key {
		t.Fatalf("second process read %v, %v", es, err)
	}
}

// A lost stream or group is made again, and the next read works.
func TestReadRecoversALostGroup(t *testing.T) {
	a := admin(t)
	reset(t, a)
	ctx := context.Background()
	opt := queue.Options{Lanes: []string{"default"}, Lease: time.Second, ReapInterval: time.Second, MaxAttempts: 3, MaxYields: 10}
	q, _, err := queue.New(ctx, a, opt)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Del(ctx, "chiton:q:default").Err(); err != nil {
		t.Fatal(err)
	}
	if _, err := q.Read(ctx, "w", 1, 50*time.Millisecond); err == nil {
		t.Fatal("the read of a lost group reported no error")
	}
	j := queue.NewJob{Key: queue.KeyOf("a", "1"), Consumer: "a", JobID: "1", Lane: "default", Sealed: "s", QueueLimit: 10, ConsumerLimit: 10}
	if _, err := q.Admit(ctx, j); err != nil {
		t.Fatal(err)
	}
	es, err := q.Read(ctx, "w", 1, time.Second)
	if err != nil || len(es) != 1 {
		t.Fatalf("read after recovery: %v, %v", es, err)
	}
}

func TestKeyOf(t *testing.T) {
	a, b := queue.KeyOf("a", "x"), queue.KeyOf("b", "x")
	if len(a) != 32 || a == b || a != queue.KeyOf("a", "x") || queue.KeyOf("ab", "c") == queue.KeyOf("a", "bc") {
		t.Fatalf("keys: %s %s", a, b)
	}
}

var _ = config.Valkey{}

// FR-30: the keys of the exceptions are outside the chiton: prefix, so that the account that works the queue cannot
// write one. With exceptions on, the workers' account may read them and write only the rejection records; the
// approval console's account writes the exceptions and cannot touch the queue.
func TestWaiverAccounts(t *testing.T) {
	a := admin(t)
	reset(t, a)
	ctx := context.Background()
	user := func(name, rules string) *redis.Client {
		args := append([]any{"ACL", "SETUSER", name, "reset", "on", ">test-password"}, toAny(strings.Fields(rules))...)
		if err := a.Do(ctx, args...).Err(); err != nil {
			t.Fatal(err)
		}
		c := redis.NewClient(&redis.Options{Addr: a.Options().Addr, Username: name, Password: "test-password", Protocol: 2, DisableIdentity: true})
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	// Exceptions off: the worker account cannot even read one.
	off := user("worker-off", queue.ACLRules)
	if err := off.HSet(ctx, "chitonw:c:abc", "ref", "x").Err(); err == nil {
		t.Fatal("the queue's account wrote an exception")
	}
	on := user("worker-on", queue.ACLRules+queue.WaiverACLRules)
	console := user("console", queue.ConsoleACLRules)

	if err := console.HSet(ctx, "chitonw:c:abc", "ref", "SEC-1", "ack", "v1", "at", 1, "expires", time.Now().Add(time.Hour).Unix()).Err(); err != nil {
		t.Fatalf("the console cannot write an exception: %v", err)
	}
	if err := console.HSet(ctx, "chiton:job:x", "state", "queued").Err(); err == nil {
		t.Fatal("the console wrote under chiton:")
	}
	if err := on.HSet(ctx, "chitonw:c:abc", "ref", "forged").Err(); err == nil {
		t.Fatal("a worker wrote an exception")
	}
	if err := on.Del(ctx, "chitonw:c:abc").Err(); err == nil {
		t.Fatal("a worker deleted an exception")
	}
	q, _, err := queue.New(ctx, on, queue.Options{Lanes: []string{"default"}, Lease: time.Minute, ReapInterval: time.Second, MaxAttempts: 3, MaxYields: 10})
	if err != nil {
		t.Fatal(err)
	}
	w, ok, err := q.Waiver(ctx, "c", "abc")
	if err != nil || !ok || w.Ref != "SEC-1" || w.Ack != "v1" {
		t.Fatalf("the worker's lookup: %+v %v %v", w, ok, err)
	}
	if err := q.NoteRejection(ctx, "c", "abc", queue.Rejection{Name: "lodash", Entry: "a/b\x1b.zip"}); err != nil {
		t.Fatalf("the worker cannot note a rejection: %v", err)
	}
	if err := q.NoteRejection(ctx, "c", "abc", queue.Rejection{Name: "lodash", Entry: "a/b.zip"}); err != nil {
		t.Fatal(err)
	}
	got, _ := a.HGetAll(ctx, "chitonr:c:abc").Result()
	if got["seen"] != "2" || got["entry"] != "a/b.zip" || got["at"] == "" || got["last"] == "" {
		t.Fatalf("the rejection record: %v", got)
	}
	if err := console.HSet(ctx, "chitonr:c:abc", "seen", 9).Err(); err == nil {
		t.Fatal("the console wrote a rejection record")
	}
	if _, err := console.HGetAll(ctx, "chitonr:c:abc").Result(); err != nil {
		t.Fatalf("the console cannot read a rejection record: %v", err)
	}
}

// Ingress reads the workers' `scratch` field to know whether every worker is out of scratch space, and admit refuses on
// the flag it is given, after the check for a repeat, so that a repeat of a queued job still gets its answer. Both run
// with the account's own rights.
func TestWorkerScratchAndAdmitRefusal(t *testing.T) {
	for name, restricted := range map[string]bool{"full account": false, "restricted account": true} {
		t.Run(name, func(t *testing.T) {
			a := admin(t)
			reset(t, a)
			rdb := a
			if restricted {
				rdb = restrictedClient(t, a)
			}
			q, _, err := queue.New(context.Background(), rdb, queue.Options{Lanes: []string{"default"}, Lease: time.Minute, ReapInterval: 10 * time.Second, MaxAttempts: 3, MaxYields: 10})
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			if n, low, err := q.WorkerScratch(ctx); err != nil || n != 0 || low != 0 {
				t.Fatalf("no workers: %d %d %v", n, low, err)
			}
			for w, state := range map[string]string{"a": "low", "b": "ok", "c": "low"} {
				if err := q.WriteStatus(ctx, w, map[string]any{"scratch": state, "pod": w}); err != nil {
					t.Fatal(err)
				}
			}
			// A worker of an older release has no such field: it does not report, and is not counted.
			if err := q.WriteStatus(ctx, "old", map[string]any{"pod": "old"}); err != nil {
				t.Fatal(err)
			}
			if n, low, err := q.WorkerScratch(ctx); err != nil || n != 3 || low != 2 {
				t.Fatalf("workers: %d reporting, %d low, %v; want 3 and 2", n, low, err)
			}

			job := queue.NewJob{Key: "c:j1", Consumer: "c", JobID: "j1", Lane: "default", Sealed: "x", QueueLimit: 100, ConsumerLimit: 100}
			job.ScratchOver = true
			if res, err := q.Admit(ctx, job); err != nil || res != queue.Scratch {
				t.Fatalf("admit with every worker low: %v %v, want scratch", res, err)
			}
			job.ScratchOver = false
			if res, err := q.Admit(ctx, job); err != nil || res != queue.Admitted {
				t.Fatalf("admit: %v %v", res, err)
			}
			job.ScratchOver = true
			if res, err := q.Admit(ctx, job); err != nil || res != queue.Duplicate {
				t.Fatalf("a repeat of a queued job: %v %v, want duplicate", res, err)
			}
		})
	}
}
