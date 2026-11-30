package queue

import (
	"context"
	"crypto/sha1" //nolint:gosec // Valkey names scripts by their SHA-1; it is not used for security
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/redis/go-redis/v9"
)

// Group is the consumer group of the queue and the bundle stream, and UnpackGroup that of the unpack stream.
const (
	Group       = "workers"
	UnpackGroup = "unpackers"
)

// groupOf is the consumer group that reads the stream with this mark.
func groupOf(mark string) string {
	if mark == UnpackMark {
		return UnpackGroup
	}
	return Group
}

// SchemaVersion is the version of the data layout this code writes.
const SchemaVersion = 1

// ACLRules are the rules of the queue's account `chitonscan`: only keys that
// begin chiton:, read-only access to the API-key mirror (chitona:), and only these
// commands. Scripts run with the account's own rights, so every command a script
// calls is on this list.
const ACLRules = "~chiton:* %R~chitona:* &* -@all " +
	"+xadd +xreadgroup +xack +xdel +xlen +xpending +xrange +xinfo|groups +xinfo|consumers +xgroup|create +xgroup|delconsumer " +
	"+evalsha +script|load " +
	"+set +get +exists +del +expire +pexpire +scan +ttl " +
	"+hset +hget +hgetall +hmget +hincrby " +
	"+sadd +smembers +zadd +zrem +zcard +zcount +zrangebyscore +zremrangebyscore " +
	"+wait +ping +time +info " +
	// The spool ledger's hash is the one place that a field is removed, when an archive ends: HDEL is allowed on that key alone.
	"(+hdel ~chiton:spool)"

// Options configure a Valkey queue.
type Options struct {
	Lease        time.Duration // CHITOND_LEASE
	ReapInterval time.Duration // CHITOND_REAP_INTERVAL, also the reaper lock's lifetime
	MaxAttempts  int           // CHITOND_MAX_ATTEMPTS
	MaxYields    int           // CHITOND_MAX_YIELDS
	MaxLost      int           // CHITOND_MAX_LOST; zero means 10
	// UnpackWait is how long an archive waits in the unpack stream, with no unpacker alive, before the reaper moves it back to the
	// queue; zero means 60 seconds.
	UnpackWait time.Duration
	// Clock is the process clock, used only to decide whether the reaper is
	// eligible. Job times come from the server. Nil means time.Now.
	Clock func() time.Time
}

// Valkey is the Queue stored in a Valkey instance.
type Valkey struct {
	rdb  *redis.Client
	opt  Options
	shas map[string]string

	started  time.Time
	lastFail atomic.Int64 // Unix nanoseconds of the last failed call, 0 for none
	loadMu   sync.Mutex
}

var _ Queue = (*Valkey)(nil)

// Dial connects with the account and TLS settings. The password is read from
// its file and never logged.
func Dial(c config.Valkey) (*redis.Client, error) {
	o, err := ClientOptions(c)
	if err != nil {
		return nil, err
	}
	return redis.NewClient(o), nil
}

// ClientOptions are the connection options for an account: the plain protocol, no client
// info, the password read from its file, and TLS when asked for.
func ClientOptions(c config.Valkey) (*redis.Options, error) {
	o := &redis.Options{
		Addr:     c.Addr,
		Username: c.User,
		// The account may not call HELLO or CLIENT, so use the plain protocol and send no client info.
		Protocol:        2,
		DisableIdentity: true,
		ReadTimeout:     2 * time.Second,
		WriteTimeout:    2 * time.Second,
	}
	if c.PasswordFile != "" {
		b, err := os.ReadFile(c.PasswordFile)
		if err != nil {
			return nil, fmt.Errorf("valkey password file: %w", err)
		}
		o.Password = strings.TrimRight(string(b), "\r\n")
	}
	if c.TLS {
		tc := &tls.Config{MinVersion: tls.VersionTLS12}
		if c.CAFile != "" {
			pem, err := os.ReadFile(c.CAFile)
			if err != nil {
				return nil, fmt.Errorf("valkey CA file: %w", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return nil, errors.New("valkey CA file holds no certificate")
			}
			tc.RootCAs = pool
		}
		o.TLSConfig = tc
	}
	return o, nil
}

// New prepares a queue on a connection: it checks the server (start-up rule
// 18), checks the data layout's version, creates the consumer group on every
// stream and loads the scripts. The warning flag is true when the server has no
// maxmemory, so there is no memory ceiling (event valkey.unbounded).
func New(ctx context.Context, rdb *redis.Client, opt Options) (q *Valkey, unbounded bool, err error) {
	if opt.Clock == nil {
		opt.Clock = time.Now
	}
	q = &Valkey{rdb: rdb, opt: opt, shas: map[string]string{}, started: opt.Clock()}
	if unbounded, err = q.checkServer(ctx); err != nil {
		return nil, false, err
	}
	if err = q.checkSchema(ctx); err != nil {
		return nil, false, err
	}
	if err = q.ensureGroups(ctx); err != nil {
		return nil, false, err
	}
	for name, body := range scriptSources {
		src := prelude + body
		sum := sha1.Sum([]byte(src)) //nolint:gosec
		q.shas[name] = hex.EncodeToString(sum[:])
	}
	if err = q.loadScripts(ctx); err != nil {
		return nil, false, err
	}
	return q, unbounded, nil
}

// stream is the key of the stream with this mark.
func stream(mark string) string {
	switch mark {
	case BundleMark:
		return "chiton:b"
	case UnpackMark:
		return "chiton:u"
	}
	return "chiton:q"
}

// marks are the three streams.
var marks = []string{QueueMark, BundleMark, UnpackMark}

// checkServer is start-up rule 18: the eviction policy must be noeviction.
func (q *Valkey) checkServer(ctx context.Context) (unbounded bool, err error) {
	info, err := q.rdb.Info(ctx, "memory").Result()
	if err != nil {
		return false, fmt.Errorf("read INFO memory: %w", err)
	}
	fields := infoFields(info)
	if p := fields["maxmemory_policy"]; p != "noeviction" {
		return false, fmt.Errorf("rule 18: the queue's Valkey has eviction policy %q; it must be noeviction", p)
	}
	return fields["maxmemory"] == "0", nil
}

func infoFields(info string) map[string]string {
	m := map[string]string{}
	for _, line := range strings.Split(info, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), ":"); ok {
			m[k] = v
		}
	}
	return m
}

// checkSchema refuses data written by a newer layout and records ours if none.
// Two processes starting together both write the same value, which is harmless.
func (q *Valkey) checkSchema(ctx context.Context) error {
	v, err := q.rdb.HGet(ctx, "chiton:meta", "schema").Int()
	switch {
	case errors.Is(err, redis.Nil):
		return q.rdb.HSet(ctx, "chiton:meta", "schema", SchemaVersion).Err()
	case err != nil:
		return err
	case v > SchemaVersion:
		return fmt.Errorf("%w: schema %d, this process knows %d", ErrSchema, v, SchemaVersion)
	}
	return nil
}

// call runs a script by its hash, loading it again if the server does not know it.
func (q *Valkey) call(ctx context.Context, name string, args ...any) (any, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	res, err := q.rdb.EvalSha(ctx, q.shas[name], nil, args...).Result()
	if err != nil && strings.HasPrefix(err.Error(), "NOSCRIPT") {
		if err = q.loadScripts(ctx); err == nil {
			res, err = q.rdb.EvalSha(ctx, q.shas[name], nil, args...).Result()
		}
	}
	return res, q.note(err)
}

func (q *Valkey) loadScripts(ctx context.Context) error {
	q.loadMu.Lock()
	defer q.loadMu.Unlock()
	for name, body := range scriptSources {
		sha, err := q.rdb.ScriptLoad(ctx, prelude+body).Result()
		if err != nil {
			return q.note(fmt.Errorf("load script %s: %w", name, err))
		}
		if sha != q.shas[name] {
			return fmt.Errorf("script %s: server hash %s differs from %s", name, sha, q.shas[name])
		}
	}
	return nil
}

// note records a failed call to Valkey (not a refusal by a script) so the
// reaper knows whether this worker has seen an outage.
func (q *Valkey) note(err error) error {
	if err == nil || errors.Is(err, redis.Nil) {
		return err
	}
	var re redis.Error
	if errors.As(err, &re) {
		return err // the server answered
	}
	q.lastFail.Store(q.opt.Clock().UnixNano())
	return err
}

func ms(d time.Duration) int64 { return d.Milliseconds() }

func millis(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

func cut(s string) string {
	if r := []rune(s); len(r) > 128 {
		return string(r[:128])
	}
	return s
}

// Admit implements Queue.
func (q *Valkey) Admit(ctx context.Context, j NewJob) (AdmitResult, error) {
	mem, scr := "0", "0"
	if j.MemoryOver {
		mem = "1"
	}
	if j.ScratchOver {
		scr = "1"
	}
	res, err := q.call(ctx, "admit", string(j.Key), j.Consumer, j.JobID, "", cut(j.Repo), cut(j.Format), cut(j.Name), cut(j.Version),
		j.Opts, j.Sealed, millis(j.Expires), j.QueueLimit, j.ConsumerLimit, mem, scr)
	if err != nil {
		return "", err
	}
	switch s, _ := res.(string); s {
	case "ok":
		return Admitted, nil
	case "duplicate", "redelivered", "full", "consumer_full", "memory", "scratch":
		return AdmitResult(s), nil
	default:
		return "", fmt.Errorf("admit: unexpected reply %v", res)
	}
}

// ensureGroups creates each stream and its consumer group if it is missing.
func (q *Valkey) ensureGroups(ctx context.Context) error {
	for _, m := range marks {
		s := stream(m)
		err := q.rdb.XGroupCreateMkStream(ctx, s, groupOf(m), "0").Err()
		if err != nil && !strings.HasPrefix(err.Error(), "BUSYGROUP") {
			return fmt.Errorf("create group on %s: %w", s, err)
		}
	}
	return nil
}

// Read implements Queue: the bundle stream first, without blocking, so that an archive that has started finishes before new work
// begins, then one blocking read of the queue for what is left. A read never returns more entries than it asked for.
func (q *Valkey) Read(ctx context.Context, worker string, max int, block time.Duration) ([]Entry, error) {
	if max < 1 {
		return nil, nil
	}
	bs, err := q.ReadBundles(ctx, worker, max, 0)
	if err != nil || len(bs) >= max {
		return bs, err
	}
	if len(bs) > 0 {
		block = 0
	}
	rest, err := q.readStream(ctx, Group, worker, QueueMark, max-len(bs), block)
	return append(bs, rest...), err
}

// ReadBundles reads up to max entries from the bundle stream, blocking up to block (not at all when it is zero) when there are
// none.
func (q *Valkey) ReadBundles(ctx context.Context, worker string, max int, block time.Duration) ([]Entry, error) {
	return q.readStream(ctx, Group, worker, BundleMark, max, block)
}

// readStream reads up to max entries of one stream as the group's consumer, blocking up to block (not at all when it is zero).
func (q *Valkey) readStream(ctx context.Context, group, consumer, mark string, max int, block time.Duration) ([]Entry, error) {
	if max < 1 {
		return nil, nil
	}
	b := block
	if b <= 0 {
		b = -1
	}
	cctx, cancel := context.WithTimeout(ctx, block+2*time.Second)
	defer cancel()
	res, err := q.rdb.XReadGroup(cctx, &redis.XReadGroupArgs{
		Group: group, Consumer: consumer, Streams: []string{stream(mark), ">"}, Count: int64(max), Block: b,
	}).Result()
	if errors.Is(err, redis.Nil) {
		return nil, nil
	}
	if err != nil {
		return nil, q.readErr(ctx, err)
	}
	var all []Entry
	for _, s := range res {
		for _, m := range s.Messages {
			k, _ := m.Values["j"].(string)
			all = append(all, Entry{Stream: mark, ID: m.ID, Key: JobKey(k)})
		}
	}
	return all, nil
}

// readErr turns the error of a read into the queue's: a lost stream or group is made again.
func (q *Valkey) readErr(ctx context.Context, err error) error {
	if strings.HasPrefix(err.Error(), "NOGROUP") {
		// The stream or the group was lost (a flush, an old snapshot): make them again.
		// Jobs whose entries are gone come back through the reaper.
		if gerr := q.ensureGroups(ctx); gerr != nil {
			return q.note(gerr)
		}
	}
	return q.note(err)
}

// Take implements Queue.
func (q *Valkey) Take(ctx context.Context, worker string, e Entry) (TakeResult, error) {
	res, err := q.call(ctx, "take", string(e.Key), e.Stream, e.ID, worker, ms(q.opt.Lease))
	if err != nil {
		return TakeResult{}, err
	}
	arr, _ := res.([]any)
	if len(arr) == 0 {
		return TakeResult{}, fmt.Errorf("take: unexpected reply %v", res)
	}
	st, _ := arr[0].(string)
	if TakeStatus(st) != TakeOK {
		return TakeResult{Status: TakeStatus(st)}, nil
	}
	flat, _ := arr[1].([]any)
	j, err := parseJob(e.Key, flat)
	if err != nil {
		return TakeResult{}, err
	}
	return TakeResult{Status: TakeOK, Job: j, Hold: Hold{Worker: worker, Epoch: j.Epoch}}, nil
}

func parseJob(key JobKey, flat []any) (Job, error) {
	f := map[string]string{}
	for i := 0; i+1 < len(flat); i += 2 {
		k, _ := flat[i].(string)
		v, _ := flat[i+1].(string)
		f[k] = v
	}
	num := func(k string) int64 { n, _ := strconv.ParseInt(f[k], 10, 64); return n }
	at := func(k string) time.Time {
		if n := num(k); n > 0 {
			return time.UnixMilli(n)
		}
		return time.Time{}
	}
	if len(f) == 0 {
		return Job{}, errors.New("empty job record")
	}
	return Job{
		Key: key, State: f["state"], Consumer: f["consumer"], JobID: f["jobId"],
		Repo: f["repo"], Format: f["format"], Name: f["name"], Version: f["version"],
		Opts: f["opts"], Sealed: f["sealed"], Admitted: at("admitted"), Expires: at("expires"),
		Attempts: num("attempts"), Epoch: num("epoch"), Yields: num("yields"), Lost: num("lost"), SID: f["sid"], Worker: f["worker"],
		Started: at("started"), Outcome: Outcome(f["outcome"]), Result: f["result"], Error: f["error"],
		Kind: f["kind"], Parent: JobKey(f["parent"]), PEpoch: num("pepoch"), Seq: num("seq"),
		Stage: f["stage"], Form: f["form"], SHA: f["sha"],
	}, nil
}

func asInt(res any) int64 { n, _ := res.(int64); return n }

// Renew implements Queue.
func (q *Valkey) Renew(ctx context.Context, h Hold, key JobKey) (bool, error) {
	res, err := q.call(ctx, "renew", string(key), h.Worker, h.Epoch, ms(q.opt.Lease))
	return asInt(res) == 1, err
}

// Defer implements Queue.
func (q *Valkey) Defer(ctx context.Context, h Hold, key JobKey, delay time.Duration) (bool, error) {
	res, err := q.call(ctx, "defer", string(key), h.Worker, h.Epoch, ms(delay))
	return asInt(res) == 1, err
}

// Yield implements Queue.
func (q *Valkey) Yield(ctx context.Context, h Hold, key JobKey) (YieldResult, error) {
	res, err := q.call(ctx, "yield", string(key), h.Worker, h.Epoch, q.opt.MaxYields, q.opt.MaxAttempts)
	if err != nil {
		return "", err
	}
	switch s, _ := res.(string); YieldResult(s) {
	case Requeued, Exhausted, NotHeld:
		return YieldResult(s), nil
	}
	return "", fmt.Errorf("yield: unexpected reply %v", res)
}

// Bury implements Queue.
func (q *Valkey) Bury(ctx context.Context, h *Hold, key JobKey, reason string) (bool, error) {
	mode, worker, epoch := "reaper", "", int64(0)
	if h != nil {
		mode, worker, epoch = "worker", h.Worker, h.Epoch
	}
	res, err := q.call(ctx, "bury", string(key), mode, worker, epoch, q.opt.MaxAttempts, reason, q.maxLost())
	return asInt(res) == 1, err
}

// Report implements Queue.
func (q *Valkey) Report(ctx context.Context, h Hold, key JobKey, r Result) (bool, error) {
	if len(r.Body) > MaxResult {
		return false, ErrResultTooLarge
	}
	res, err := q.call(ctx, "report", string(key), h.Worker, h.Epoch, string(r.Outcome), r.Body)
	return asInt(res) == 1, err
}

// Complete implements Queue.
func (q *Valkey) Complete(ctx context.Context, h Hold, key JobKey, outcome Outcome) (bool, error) {
	res, err := q.call(ctx, "complete", string(key), h.Worker, h.Epoch, string(outcome))
	return asInt(res) == 1, err
}

// Revive queues a dead job again with its attempts reset, for chitonctl.
// It reports false when the job is not dead.
func (q *Valkey) Revive(ctx context.Context, key JobKey) (bool, error) {
	res, err := q.call(ctx, "revive", string(key))
	if err != nil {
		return false, err
	}
	s, _ := res.(string)
	return s == "ok", nil
}

// Get reads a job record, for tools and tests; ok is false when there is none.
func (q *Valkey) Get(ctx context.Context, key JobKey) (j Job, ok bool, err error) {
	m, err := q.rdb.HGetAll(ctx, "chiton:job:"+string(key)).Result()
	if err != nil || len(m) == 0 {
		return Job{}, false, q.note(err)
	}
	flat := make([]any, 0, 2*len(m))
	for k, v := range m {
		flat = append(flat, k, v)
	}
	j, err = parseJob(key, flat)
	return j, err == nil, err
}

// Depths reports the waiting jobs, delayed ones included, and the age of the oldest job waiting to be taken: the first entry
// after the group's last delivered one. Running jobs are not counted, so one long scan does not raise it.
func (q *Valkey) Depths(ctx context.Context) (StreamDepth, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	nowT, err := q.rdb.Time(ctx).Result()
	if err != nil {
		return StreamDepth{}, q.note(err)
	}
	d, err := q.streamDepth(ctx, nowT, QueueMark)
	if err != nil {
		return StreamDepth{}, err
	}
	// Deferred jobs wait too: a job put back for a while is work that is not yet running.
	n, err := q.rdb.ZCard(ctx, "chiton:delayed").Result()
	if err != nil {
		return StreamDepth{}, q.note(err)
	}
	d.Waiting += int(n)
	return d, nil
}

// streamDepth is the waiting entries of one stream and the age of its oldest.
func (q *Valkey) streamDepth(ctx context.Context, nowT time.Time, mark string) (StreamDepth, error) {
	key := stream(mark)
	groups, err := q.rdb.XInfoGroups(ctx, key).Result()
	if err != nil {
		return StreamDepth{}, q.note(err)
	}
	var d StreamDepth
	length, err := q.rdb.XLen(ctx, key).Result()
	if err != nil {
		return StreamDepth{}, q.note(err)
	}
	last := "0"
	for _, g := range groups {
		if g.Name == groupOf(mark) {
			d.Waiting = max(0, int(length-g.Pending))
			last = g.LastDeliveredID
		}
	}
	if d.Waiting > 0 {
		msgs, err := q.rdb.XRangeN(ctx, key, "("+last, "+", 1).Result()
		if err != nil {
			return StreamDepth{}, q.note(err)
		}
		if len(msgs) == 1 {
			if t, ok := idTime(msgs[0].ID); ok {
				d.Oldest = max(0, nowT.Sub(t))
			}
		}
	}
	return d, nil
}

func idTime(id string) (time.Time, bool) {
	a, _, _ := strings.Cut(id, "-")
	n, err := strconv.ParseInt(a, 10, 64)
	return time.UnixMilli(n), err == nil
}

// Depth implements Queue: the waiting jobs, delayed ones included, and the age of the oldest waiting.
func (q *Valkey) Depth(ctx context.Context) (int, time.Duration, error) {
	d, err := q.Depths(ctx)
	return d.Waiting, d.Oldest, err
}

// Ping checks that Valkey answers.
func (q *Valkey) Ping(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return q.note(q.rdb.Ping(ctx).Err())
}

// WorkerStatusTTL is the lifetime of a worker's status hash.
const WorkerStatusTTL = 30 * time.Second

// WriteStatus stores a worker's status for the admin tool, in
// chiton:w:{worker}, with a 30-second lifetime. Nothing on the job path reads it.
func (q *Valkey) WriteStatus(ctx context.Context, worker string, fields map[string]any) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	key := "chiton:w:" + worker
	args := make([]any, 0, 2*len(fields))
	for k, v := range fields {
		args = append(args, k, v)
	}
	if err := q.rdb.HSet(ctx, key, args...).Err(); err != nil {
		return q.note(err)
	}
	return q.note(q.rdb.PExpire(ctx, key, WorkerStatusTTL).Err())
}

// WorkerScratch reads the status of every worker that is reporting and counts them, and those that say their
// scratch space is low (the field `scratch` of the status hash is `low`).
func (q *Valkey) WorkerScratch(ctx context.Context) (reporting, low int, err error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var cursor uint64
	for {
		keys, next, err := q.rdb.Scan(ctx, cursor, "chiton:w:*", 100).Result()
		if err != nil {
			return 0, 0, q.note(err)
		}
		for _, k := range keys {
			v, err := q.rdb.HGet(ctx, k, "scratch").Result()
			switch {
			case errors.Is(err, redis.Nil):
				continue // gone since the scan, or from a worker that does not report it
			case err != nil:
				return 0, 0, q.note(err)
			}
			reporting++
			if v == "low" {
				low++
			}
		}
		if cursor = next; cursor == 0 {
			return reporting, low, nil
		}
	}
}

// WaitReplica waits until n replicas have acknowledged the writes so far, or
// the timeout passes, and returns how many have.
func (q *Valkey) WaitReplica(ctx context.Context, n int, timeout time.Duration) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout+2*time.Second)
	defer cancel()
	acked, err := q.rdb.Wait(ctx, n, timeout).Result()
	return acked, q.note(err)
}

// ConsumerUnfinished is the number of a consumer's unfinished jobs: the
// entries of its set whose score, the end of the record's lifetime, is after now.
func (q *Valkey) ConsumerUnfinished(ctx context.Context, consumer string) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	t, err := q.rdb.Time(ctx).Result()
	if err != nil {
		return 0, q.note(err)
	}
	n, err := q.rdb.ZCount(ctx, "chiton:cj:"+consumer, fmt.Sprintf("(%d", t.UnixMilli()), "+inf").Result()
	return n, q.note(err)
}

// MemoryUse reads the used memory and maxmemory of the queue's Valkey. A
// maxmemory of 0 means there is no ceiling.
func (q *Valkey) MemoryUse(ctx context.Context) (used, maxmemory int64, err error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	info, err := q.rdb.Info(ctx, "memory").Result()
	if err != nil {
		return 0, 0, q.note(err)
	}
	f := infoFields(info)
	used, _ = strconv.ParseInt(strings.TrimSpace(f["used_memory"]), 10, 64)
	maxmemory, _ = strconv.ParseInt(strings.TrimSpace(f["maxmemory"]), 10, 64)
	return used, maxmemory, nil
}

// bundleAggregate parses the flat reply of HGETALL on an aggregate.
func bundleAggregate(flat []any) Aggregate {
	f := map[string]string{}
	for i := 0; i+1 < len(flat); i += 2 {
		k, _ := flat[i].(string)
		v, _ := flat[i+1].(string)
		f[k] = v
	}
	num := func(k string) int64 { n, _ := strconv.ParseInt(f[k], 10, 64); return n }
	a := Aggregate{Epoch: num("epoch"), Queued: num("queued"), Done: num("done"), Walked: num("walked") == 1, Stop: num("stop") == 1}
	if p := f["notopened"]; p != "" {
		a.NotOpened = strings.Split(p, ",")
	}
	if parts := strings.SplitN(f["first"], " ", 3); len(parts) == 3 {
		a.First.Entry, _ = strconv.Atoi(parts[1])
		a.First.Name = parts[2]
		rank, _ := strconv.Atoi(parts[0])
		a.First.Outcome = []Outcome{"", OutcomeClean, OutcomeLimit, OutcomeFailed, OutcomeRejected, OutcomeInfected}[max(0, min(rank, 5))]
	}
	return a
}

// AdmitBundle implements Queue.
func (q *Valkey) AdmitBundle(ctx context.Context, h Hold, parent JobKey, n int, sum, form string, sigVer int64, cleanReuse time.Duration) (Aggregate, bool, bool, error) {
	res, err := q.call(ctx, "admitbundle", string(parent), h.Worker, h.Epoch, n, sum, form, sigVer, ms(cleanReuse))
	if err != nil {
		return Aggregate{}, false, false, err
	}
	arr, ok := res.([]any)
	if !ok || len(arr) != 2 {
		return Aggregate{}, false, false, nil
	}
	status, _ := arr[0].(string)
	flat, _ := arr[1].([]any)
	return bundleAggregate(flat), status == "known", true, nil
}

func (q *Valkey) unpackWait() time.Duration {
	if q.opt.UnpackWait > 0 {
		return q.opt.UnpackWait
	}
	return 60 * time.Second
}

func (q *Valkey) maxLost() int {
	if q.opt.MaxLost > 0 {
		return q.opt.MaxLost
	}
	return 10
}

// SetPod implements Queue.
func (q *Valkey) SetPod(ctx context.Context, worker string) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return q.note(q.rdb.Set(ctx, podKey(PodOf(worker)), worker, PodTTL).Err())
}

// holderLost decides whether the worker that held a job was lost with its pod. The pod's record names the
// newest worker that started there: a different one means a newer container started in the pod, so the pod is
// still there and the job may be what killed its worker; the same one, or none, means the pod itself has gone
// (or can no longer reach Valkey).
func (q *Valkey) holderLost(ctx context.Context, jk string) (bool, error) {
	holder, err := q.rdb.HGet(ctx, "chiton:job:"+jk, "worker").Result()
	if err != nil && !errors.Is(err, redis.Nil) {
		return false, q.note(err)
	}
	if holder == "" {
		return false, nil
	}
	cur, err := q.rdb.Get(ctx, podKey(PodOf(holder))).Result()
	if err != nil && !errors.Is(err, redis.Nil) {
		return false, q.note(err)
	}
	if err == nil && cur != holder {
		return false, nil // a newer container has started in the pod
	}
	// The pod's record is the holder's, or absent. If the holder's own status is still there, the worker is alive and
	// dropped the job itself (a panic it recovered from, say), which counts. If that is gone too, the pod is gone or
	// cut off from Valkey, and the job is not to blame.
	n, err := q.rdb.Exists(ctx, "chiton:w:"+holder).Result()
	if err != nil {
		return false, q.note(err)
	}
	return n == 0, nil
}

func flag(b bool) string {
	if b {
		return "1"
	}
	return ""
}

// ReadUnpack reads up to max entries from the unpack stream, for an unpacker, blocking up to block when there are none.
func (q *Valkey) ReadUnpack(ctx context.Context, unpacker string, max int, block time.Duration) ([]Entry, error) {
	return q.readStream(ctx, UnpackGroup, unpacker, UnpackMark, max, block)
}

// Handover hands the archive a worker holds to the unpackers: it is queued in the unpack stream, with no attempt counted.
// The answer is false, with no change, when no unpacker has a heartbeat within the last 30 seconds, and the worker then scans
// the archive itself; held is false when the worker no longer holds the job.
func (q *Valkey) Handover(ctx context.Context, h Hold, key JobKey) (handed, held bool, err error) {
	res, err := q.call(ctx, "handover", string(key), h.Worker, h.Epoch)
	if err != nil {
		return false, false, err
	}
	switch v := res.(type) {
	case string:
		return false, true, nil // "none"
	case int64:
		return v == 1, v == 1, nil
	}
	return false, false, fmt.Errorf("handover: unexpected reply %v", res)
}

// UnpackBeat records that an unpacker can do work, and trims the ones that have not for a while. An unpacker calls it every
// 10 seconds while its last call to the spool succeeded and it is not stopping.
func (q *Valkey) UnpackBeat(ctx context.Context, unpacker string) error {
	_, err := q.call(ctx, "unpbeat", unpacker)
	return err
}

// UnpackLeave removes an unpacker from the set of those that can do work: it is stopping, or the spool is out of reach.
func (q *Valkey) UnpackLeave(ctx context.Context, unpacker string) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return q.note(q.rdb.ZRem(ctx, "chiton:unp", unpacker).Err())
}

// UnpackDemand is the archives waiting in the unpack streams and being unpacked: the entries the streams hold, which are
// deleted when a job leaves the queued and running states. Ingress reports it for the autoscaler of the unpackers.
func (q *Valkey) UnpackDemand(ctx context.Context) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	n, err := q.rdb.XLen(ctx, stream(UnpackMark)).Result()
	if err != nil {
		return 0, q.note(err)
	}
	return int(n), nil
}

// UnpackState implements Queue.
func (q *Valkey) UnpackState(ctx context.Context, h Hold, parent JobKey, walked, stop bool, own *BundleResult) (Aggregate, bool, error) {
	outcome, entry, name, reasons := "", 0, "", ""
	if own != nil {
		outcome, entry, name, reasons = string(own.Outcome), own.Entry, own.Name, strings.Join(own.NotOpened, ",")
	}
	res, err := q.call(ctx, "unpackstate", string(parent), h.Worker, h.Epoch, flag(walked), flag(stop), outcome, entry, name, reasons)
	if err != nil {
		return Aggregate{}, false, err
	}
	flat, ok := res.([]any)
	if !ok {
		return Aggregate{}, false, nil
	}
	return bundleAggregate(flat), true, nil
}

// BundleDone implements Queue.
func (q *Valkey) BundleDone(ctx context.Context, h Hold, key JobKey, r BundleResult) (Aggregate, bool, error) {
	res, err := q.call(ctx, "bundledone", string(key), h.Worker, h.Epoch, string(r.Outcome), r.Entry, r.Name, strings.Join(r.NotOpened, ","), r.SigVersion)
	if err != nil {
		return Aggregate{}, false, err
	}
	arr, ok := res.([]any)
	if !ok || len(arr) == 0 {
		return Aggregate{}, false, nil
	}
	if len(arr) < 2 {
		return Aggregate{}, true, nil
	}
	flat, _ := arr[1].([]any)
	return bundleAggregate(flat), true, nil
}

// Present implements Queue.
func (q *Valkey) Present(ctx context.Context, keys []JobKey) ([]bool, error) {
	if len(keys) == 0 {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	pipe := q.rdb.Pipeline()
	cmds := make([]*redis.IntCmd, len(keys))
	for i, k := range keys {
		cmds[i] = pipe.Exists(ctx, "chiton:job:"+string(k))
	}
	if _, err := pipe.Exec(ctx); err != nil {
		return nil, q.note(err)
	}
	out := make([]bool, len(keys))
	for i, c := range cmds {
		out[i] = c.Val() > 0
	}
	return out, nil
}

// BundleDepths reports the bundle jobs waiting and the age of the oldest.
func (q *Valkey) BundleDepths(ctx context.Context) (StreamDepth, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	nowT, err := q.rdb.Time(ctx).Result()
	if err != nil {
		return StreamDepth{}, q.note(err)
	}
	return q.streamDepth(ctx, nowT, BundleMark)
}

// Running implements Queue: the pending entries of the group, in the queue and the bundle stream. Archives in the unpack stream
// are the unpackers' demand, which UnpackDemand counts.
func (q *Valkey) Running(ctx context.Context) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	n := 0
	for _, m := range []string{QueueMark, BundleMark} {
		groups, err := q.rdb.XInfoGroups(ctx, stream(m)).Result()
		if err != nil {
			return 0, q.note(err)
		}
		for _, g := range groups {
			if g.Name == Group {
				n += int(g.Pending)
			}
		}
	}
	return n, nil
}

// ResultKey is where a direct scan's asynchronous result is kept.
func ResultKey(id string) string { return "chiton:r:" + id }

// SetResult stores the state of an asynchronous direct scan, and its result when it is done, for ttl. owner is the name
// of the token that made the scan, which is the only one that may read it.
func (q *Valkey) SetResult(ctx context.Context, id, owner, state, result string, ttl time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	key := ResultKey(id)
	if err := q.rdb.HSet(ctx, key, "state", state, "result", result, "owner", owner).Err(); err != nil {
		return q.note(err)
	}
	return q.note(q.rdb.PExpire(ctx, key, ttl).Err())
}

// GetResult reads an asynchronous direct scan's state and result. ok is false when there is none or it has expired.
func (q *Valkey) GetResult(ctx context.Context, id string) (owner, state, result string, ok bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	f, err := q.rdb.HGetAll(ctx, ResultKey(id)).Result()
	if err != nil {
		return "", "", "", false, q.note(err)
	}
	if len(f) == 0 {
		return "", "", "", false, nil
	}
	return f["owner"], f["state"], f["result"], true, nil
}

// The spool ledger ([data model]): the most the service may hold in the spool, and what each archive has reserved. Every call
// names the job's epoch and is refused (false) unless the calling unpacker holds the job at it, so a stale unpacker cannot
// change a reservation that a newer epoch holds.

// SpoolSetLimit records the most the service may hold in the spool, from CHITOND_SPOOL_LIMIT, at an unpacker's start.
func (q *Valkey) SpoolSetLimit(ctx context.Context, limit int64) error {
	_, err := q.call(ctx, "spoollimit", limit)
	return err
}

// SpoolReserve sets the archive's reservation to bytes, if the use less its own, plus that, is within the limit.
func (q *Valkey) SpoolReserve(ctx context.Context, h Hold, key JobKey, bytes int64) (bool, error) {
	res, err := q.call(ctx, "spoolreserve", string(key), h.Worker, h.Epoch, bytes)
	return asInt(res) == 1, err
}

// SpoolGrow adds bytes to the archive's reservation, if the limit has room for them.
func (q *Valkey) SpoolGrow(ctx context.Context, h Hold, key JobKey, bytes int64) (bool, error) {
	res, err := q.call(ctx, "spoolgrow", string(key), h.Worker, h.Epoch, bytes)
	return asInt(res) == 1, err
}

// SpoolShrink gives bytes back, never taking the reservation below minimum. False means the archive is no longer held.
func (q *Valkey) SpoolShrink(ctx context.Context, h Hold, key JobKey, bytes, minimum int64) (bool, error) {
	res, err := q.call(ctx, "spoolshrink", string(key), h.Worker, h.Epoch, bytes, minimum)
	return asInt(res) == 1, err
}

// SpoolFree removes the archive's reservation. The janitor passes a nil Hold, which is allowed only when the job's record is gone.
func (q *Valkey) SpoolFree(ctx context.Context, h *Hold, key JobKey) (bool, error) {
	var res any
	var err error
	if h == nil {
		res, err = q.call(ctx, "spoolfree", string(key), "", "")
	} else {
		res, err = q.call(ctx, "spoolfree", string(key), h.Worker, h.Epoch)
	}
	return asInt(res) == 1, err
}

// SpoolState is the ledger: its limit and each archive's reservation by job key.
func (q *Valkey) SpoolState(ctx context.Context) (limit int64, reserved map[JobKey]int64, err error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	all, err := q.rdb.HGetAll(ctx, "chiton:spool").Result()
	if err != nil {
		return 0, nil, q.note(err)
	}
	reserved = map[JobKey]int64{}
	for k, v := range all {
		n, _ := strconv.ParseInt(v, 10, 64)
		switch {
		case k == "limit":
			limit = n
		case strings.HasPrefix(k, "r:"):
			reserved[JobKey(strings.TrimPrefix(k, "r:"))] = n
		}
	}
	return limit, reserved, nil
}

// UnpackWaiting is the archives in the unpack streams that no unpacker has read yet: the entries less the group's pending ones.
func (q *Valkey) UnpackWaiting(ctx context.Context) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	nowT, err := q.rdb.Time(ctx).Result()
	if err != nil {
		return 0, q.note(err)
	}
	d, err := q.streamDepth(ctx, nowT, UnpackMark)
	return d.Waiting, err
}
