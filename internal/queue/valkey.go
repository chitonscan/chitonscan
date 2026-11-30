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
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/redis/go-redis/v9"
)

// Group is the consumer group of every lane's job stream and bundle stream, and UnpackGroup that of every unpack stream.
const (
	Group       = "workers"
	UnpackGroup = "unpackers"
)

// groupOf is the consumer group that reads the stream of this lane (with its mark).
func groupOf(lane string) string {
	if strings.HasPrefix(lane, UnpackMark) {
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
	Lanes        []string       // every configured lane
	Weights      map[string]int // a lane's weight for polling; a lane not named has weight 1
	Lease        time.Duration  // CHITOND_LEASE
	ReapInterval time.Duration  // CHITOND_REAP_INTERVAL, also the reaper lock's lifetime
	MaxAttempts  int            // CHITOND_MAX_ATTEMPTS
	MaxYields    int            // CHITOND_MAX_YIELDS
	MaxLost      int            // CHITOND_MAX_LOST; zero means 10
	// UnpackWait is how long an archive waits in an unpack stream, with no unpacker alive, before the reaper moves it back to its
	// lane; zero means 60 seconds.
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

	// Weighted polling of several lanes.
	rotMu sync.Mutex
	rot   []string // each lane as many times as its weight
	pos   int      // the rotation's next turn
	busy  atomic.Bool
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
// lane and loads the scripts. The warning flag is true when the server has no
// maxmemory, so there is no memory ceiling (event valkey.unbounded).
func New(ctx context.Context, rdb *redis.Client, opt Options) (q *Valkey, unbounded bool, err error) {
	if opt.Clock == nil {
		opt.Clock = time.Now
	}
	q = &Valkey{rdb: rdb, opt: opt, shas: map[string]string{}, started: opt.Clock(), rot: rotation(opt.Lanes, opt.Weights)}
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

func stream(lane string) string {
	switch {
	case strings.HasPrefix(lane, BundleMark):
		return "chiton:b:" + lane[len(BundleMark):]
	case strings.HasPrefix(lane, UnpackMark):
		return "chiton:u:" + lane[len(UnpackMark):]
	}
	return "chiton:q:" + lane
}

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
	res, err := q.call(ctx, "admit", string(j.Key), j.Consumer, j.JobID, j.Lane, cut(j.Repo), cut(j.Format), cut(j.Name), cut(j.Version),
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

// ensureGroups creates each lane's stream and consumer group if it is missing.
func (q *Valkey) ensureGroups(ctx context.Context) error {
	for _, lane := range q.opt.Lanes {
		for _, l := range []string{lane, BundleMark + lane, UnpackMark + lane} {
			s := stream(l)
			err := q.rdb.XGroupCreateMkStream(ctx, s, groupOf(l), "0").Err()
			if err != nil && !strings.HasPrefix(err.Error(), "BUSYGROUP") {
				return fmt.Errorf("create group on %s: %w", s, err)
			}
		}
	}
	return nil
}

// Read implements Queue. With one lane it is one blocking read for up to max entries. With
// several it reads in two modes (FR-26). While the last cycle found work (busy), for each free
// slot, in weighted rotation, it takes one entry without blocking from the next lane that has
// one, so a deep backlog in one lane cannot take more than its share of the free slots. When a
// cycle finds every lane empty (idle) it makes one blocking read of one entry from each lane, up
// to block, which costs one command every two seconds and which a new job wakes at once; it keeps
// as many entries as there are free slots, in rotation order, and gives the rest back.
func (q *Valkey) Read(ctx context.Context, worker string, max int, block time.Duration) ([]Entry, error) {
	if max < 1 {
		return nil, nil
	}
	// An archive that has started finishes before new work begins: the bundle streams are read first.
	bs, err := q.ReadBundles(ctx, worker, max, 0)
	if err != nil || len(bs) >= max {
		return bs, err
	}
	if len(bs) > 0 {
		block = 0
	}
	rest, err := q.readLanes(ctx, worker, max-len(bs), block)
	return append(bs, rest...), err
}

// ReadBundles reads up to max entries from the lanes' bundle streams, blocking up to block (not at
// all when it is zero) when there are none.
func (q *Valkey) ReadBundles(ctx context.Context, worker string, max int, block time.Duration) ([]Entry, error) {
	if max < 1 {
		return nil, nil
	}
	b := block
	if b <= 0 {
		b = -1
	}
	streams := make([]string, 0, 2*len(q.opt.Lanes))
	for _, l := range q.opt.Lanes {
		streams = append(streams, stream(BundleMark+l))
	}
	for range q.opt.Lanes {
		streams = append(streams, ">")
	}
	cctx, cancel := context.WithTimeout(ctx, block+2*time.Second)
	defer cancel()
	res, err := q.rdb.XReadGroup(cctx, &redis.XReadGroupArgs{
		Group: Group, Consumer: worker, Streams: streams, Count: int64(max), Block: b,
	}).Result()
	if errors.Is(err, redis.Nil) {
		return nil, nil
	}
	if err != nil {
		return nil, q.readErr(ctx, err)
	}
	var all []Entry
	for _, s := range res {
		lane := BundleMark + strings.TrimPrefix(s.Stream, "chiton:b:")
		for _, m := range s.Messages {
			k, _ := m.Values["j"].(string)
			all = append(all, Entry{Lane: lane, ID: m.ID, Key: JobKey(k)})
		}
	}
	for _, e := range all[min(max, len(all)):] {
		if err := q.GiveBack(ctx, worker, e); err != nil {
			return all[:max], err
		}
	}
	return all[:min(max, len(all))], nil
}

// readLanes is the read of the lanes' job streams (and, when it blocks, the bundle streams too, so
// that a new bundle wakes it).
func (q *Valkey) readLanes(ctx context.Context, worker string, max int, block time.Duration) ([]Entry, error) {
	if len(q.opt.Lanes) == 1 {
		return q.readStreams(ctx, worker, max, max, block)
	}
	if q.busy.Load() {
		es, err := q.readBusy(ctx, worker, max)
		if err != nil || len(es) > 0 {
			return es, err
		}
		q.busy.Store(false) // every lane was empty: go and wait
	}
	es, err := q.readStreams(ctx, worker, 1, max, block)
	if len(es) > 0 {
		q.busy.Store(true)
	}
	return es, err
}

// rotation is the order in which lanes are polled: each lane as many times as its weight,
// spread out, so weights 3 and 1 read a, b, a, a.
func rotation(lanes []string, weights map[string]int) []string {
	most := 1
	for _, l := range lanes {
		most = max(most, weights[l])
	}
	var rot []string
	for round := 1; round <= most; round++ {
		for _, l := range lanes {
			if w := max(1, weights[l]); w >= round {
				rot = append(rot, l)
			}
		}
	}
	return rot
}

// readBusy takes up to max entries, one at a time, each from the next lane in the rotation
// that has one, without blocking.
func (q *Valkey) readBusy(ctx context.Context, worker string, max int) ([]Entry, error) {
	var out []Entry
	for len(out) < max {
		e, ok, err := q.pick(ctx, worker)
		if err != nil {
			return out, err
		}
		if !ok {
			break
		}
		out = append(out, e)
	}
	return out, nil
}

// pick reads one entry from the next lane in the rotation that has one.
func (q *Valkey) pick(ctx context.Context, worker string) (Entry, bool, error) {
	q.rotMu.Lock()
	defer q.rotMu.Unlock()
	empty := map[string]bool{}
	n := len(q.rot)
	for i := 0; i < n && len(empty) < len(q.opt.Lanes); i++ {
		lane := q.rot[(q.pos+i)%n]
		if empty[lane] {
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		res, err := q.rdb.XReadGroup(cctx, &redis.XReadGroupArgs{
			Group: Group, Consumer: worker, Streams: []string{stream(lane), ">"}, Count: 1, Block: -1,
		}).Result()
		cancel()
		if errors.Is(err, redis.Nil) || (err == nil && (len(res) == 0 || len(res[0].Messages) == 0)) {
			empty[lane] = true
			continue
		}
		if err != nil {
			return Entry{}, false, q.readErr(ctx, err)
		}
		m := res[0].Messages[0]
		k, _ := m.Values["j"].(string)
		q.pos = (q.pos + i + 1) % n
		return Entry{Lane: lane, ID: m.ID, Key: JobKey(k)}, true, nil
	}
	return Entry{}, false, nil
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

// readStreams makes one read across every lane for up to count entries from each, blocking up
// to block, and returns at most max of them in rotation order. The rest go back with GiveBack.
func (q *Valkey) readStreams(ctx context.Context, worker string, count, max int, block time.Duration) ([]Entry, error) {
	streams := make([]string, 0, 4*len(q.opt.Lanes))
	for _, l := range q.opt.Lanes {
		streams = append(streams, stream(l))
	}
	if block > 0 {
		for _, l := range q.opt.Lanes {
			streams = append(streams, stream(BundleMark+l))
		}
	}
	for n := len(streams); n > 0; n-- {
		streams = append(streams, ">")
	}
	b := block
	if b <= 0 {
		b = -1
	}
	ctx, cancel := context.WithTimeout(ctx, block+2*time.Second)
	defer cancel()
	res, err := q.rdb.XReadGroup(ctx, &redis.XReadGroupArgs{
		Group: Group, Consumer: worker, Streams: streams, Count: int64(count), Block: b,
	}).Result()
	if errors.Is(err, redis.Nil) {
		return nil, nil
	}
	if err != nil {
		return nil, q.readErr(ctx, err)
	}
	var all []Entry
	for _, s := range res {
		lane := strings.TrimPrefix(s.Stream, "chiton:q:")
		if strings.HasPrefix(s.Stream, "chiton:b:") {
			lane = BundleMark + strings.TrimPrefix(s.Stream, "chiton:b:")
		}
		for _, m := range s.Messages {
			k, _ := m.Values["j"].(string)
			all = append(all, Entry{Lane: lane, ID: m.ID, Key: JobKey(k)})
		}
	}
	if len(q.opt.Lanes) > 1 {
		all = q.inRotation(all)
	}
	for _, e := range all[min(max, len(all)):] {
		if err := q.GiveBack(ctx, worker, e); err != nil {
			return all[:max], err
		}
	}
	return all[:min(max, len(all))], nil
}

// inRotation orders entries by the lane's next turn in the rotation, and moves the rotation past
// the lanes the first entries came from.
func (q *Valkey) inRotation(all []Entry) []Entry {
	q.rotMu.Lock()
	defer q.rotMu.Unlock()
	n := len(q.rot)
	turn := func(lane string) int {
		for i := 0; i < n; i++ {
			if q.rot[(q.pos+i)%n] == lane {
				return i
			}
		}
		return n
	}
	sort.SliceStable(all, func(a, b int) bool { return turn(all[a].Lane) < turn(all[b].Lane) })
	if len(all) > 0 {
		q.pos = (q.pos + turn(all[0].Lane) + 1) % n
	}
	return all
}

// Take implements Queue.
func (q *Valkey) Take(ctx context.Context, worker string, e Entry) (TakeResult, error) {
	res, err := q.call(ctx, "take", string(e.Key), e.Lane, e.ID, worker, ms(q.opt.Lease))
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
		Key: key, State: f["state"], Consumer: f["consumer"], JobID: f["jobId"], Lane: f["lane"],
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

// GiveBack implements Queue.
func (q *Valkey) GiveBack(ctx context.Context, _ string, e Entry) error {
	_, err := q.call(ctx, "giveback", string(e.Key), e.Lane, e.ID)
	return err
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

// Depths reports, for each lane, its waiting jobs and the age of the oldest
// job waiting to be taken: the first entry after the group's last delivered
// one. Running jobs are not counted, so one long scan does not raise it.
func (q *Valkey) Depths(ctx context.Context) ([]LaneDepth, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	nowT, err := q.rdb.Time(ctx).Result()
	if err != nil {
		return nil, q.note(err)
	}
	var out []LaneDepth
	for _, lane := range q.opt.Lanes {
		d, err := q.streamDepth(ctx, nowT, stream(lane), lane)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	// Deferred jobs wait too: a heavy job put back for a while is work that is not yet running.
	delayed, err := q.rdb.ZRangeByScore(ctx, "chiton:delayed", &redis.ZRangeBy{Min: "-inf", Max: "+inf"}).Result()
	if err != nil {
		return nil, q.note(err)
	}
	if len(delayed) > 0 {
		pipe := q.rdb.Pipeline()
		lanes := make([]*redis.StringCmd, len(delayed))
		for i, k := range delayed {
			lanes[i] = pipe.HGet(ctx, "chiton:job:"+k, "lane")
		}
		if _, err := pipe.Exec(ctx); err != nil && !errors.Is(err, redis.Nil) {
			return nil, q.note(err)
		}
		for _, c := range lanes {
			for i := range out {
				if out[i].Lane == c.Val() {
					out[i].Waiting++
				}
			}
		}
	}
	return out, nil
}

// streamDepth is the waiting entries of one stream of a lane and the age of its oldest.
func (q *Valkey) streamDepth(ctx context.Context, nowT time.Time, key, lane string) (LaneDepth, error) {
	groups, err := q.rdb.XInfoGroups(ctx, key).Result()
	if err != nil {
		return LaneDepth{}, q.note(err)
	}
	d := LaneDepth{Lane: lane}
	length, err := q.rdb.XLen(ctx, key).Result()
	if err != nil {
		return LaneDepth{}, q.note(err)
	}
	last := "0"
	group := Group
	if strings.HasPrefix(key, "chiton:u:") {
		group = UnpackGroup
	}
	for _, g := range groups {
		if g.Name == group {
			d.Waiting = max(0, int(length-g.Pending))
			last = g.LastDeliveredID
		}
	}
	if d.Waiting > 0 {
		msgs, err := q.rdb.XRangeN(ctx, key, "("+last, "+", 1).Result()
		if err != nil {
			return LaneDepth{}, q.note(err)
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

// Depth implements Queue: the waiting jobs, delayed ones included, and the
// age of the oldest waiting in any lane.
func (q *Valkey) Depth(ctx context.Context) (int, time.Duration, error) {
	ds, err := q.Depths(ctx)
	if err != nil {
		return 0, 0, err
	}
	waiting, oldest := 0, time.Duration(0) // Depths counts the deferred jobs in their lanes
	for _, d := range ds {
		waiting += d.Waiting
		oldest = max(oldest, d.Oldest)
	}
	return waiting, oldest, nil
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

// ReadUnpack reads up to max entries from the unpack streams, for an unpacker, blocking up to block when there are none.
func (q *Valkey) ReadUnpack(ctx context.Context, unpacker string, max int, block time.Duration) ([]Entry, error) {
	if max < 1 {
		return nil, nil
	}
	b := block
	if b <= 0 {
		b = -1
	}
	streams := make([]string, 0, 2*len(q.opt.Lanes))
	for _, l := range q.opt.Lanes {
		streams = append(streams, stream(UnpackMark+l))
	}
	for range q.opt.Lanes {
		streams = append(streams, ">")
	}
	cctx, cancel := context.WithTimeout(ctx, block+2*time.Second)
	defer cancel()
	res, err := q.rdb.XReadGroup(cctx, &redis.XReadGroupArgs{Group: UnpackGroup, Consumer: unpacker, Streams: streams, Count: int64(max), Block: b}).Result()
	if errors.Is(err, redis.Nil) {
		return nil, nil
	}
	if err != nil {
		return nil, q.readErr(ctx, err)
	}
	var all []Entry
	for _, s := range res {
		lane := UnpackMark + strings.TrimPrefix(s.Stream, "chiton:u:")
		for _, m := range s.Messages {
			k, _ := m.Values["j"].(string)
			all = append(all, Entry{Lane: lane, ID: m.ID, Key: JobKey(k)})
		}
	}
	for _, e := range all[min(max, len(all)):] {
		if err := q.GiveBack(ctx, unpacker, e); err != nil {
			return all[:max], err
		}
	}
	return all[:min(max, len(all))], nil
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
	n := 0
	for _, lane := range q.opt.Lanes {
		l, err := q.rdb.XLen(ctx, stream(UnpackMark+lane)).Result()
		if err != nil {
			return 0, q.note(err)
		}
		n += int(l)
	}
	return n, nil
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

// BundleDepths reports, for each lane, the bundle jobs waiting and the age of the oldest.
func (q *Valkey) BundleDepths(ctx context.Context) ([]LaneDepth, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	nowT, err := q.rdb.Time(ctx).Result()
	if err != nil {
		return nil, q.note(err)
	}
	var out []LaneDepth
	for _, lane := range q.opt.Lanes {
		d, err := q.streamDepth(ctx, nowT, stream(BundleMark+lane), lane)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}

// Running implements Queue: the pending entries of the group, in every lane's job stream and bundle stream. Archives in the unpack
// streams are the unpackers' demand, which UnpackDemand counts.
func (q *Valkey) Running(ctx context.Context) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	n := 0
	for _, lane := range q.opt.Lanes {
		for _, key := range []string{stream(lane), stream(BundleMark + lane)} {
			groups, err := q.rdb.XInfoGroups(ctx, key).Result()
			if err != nil {
				return 0, q.note(err)
			}
			for _, g := range groups {
				if g.Name == Group {
					n += int(g.Pending)
				}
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
	n := 0
	for _, lane := range q.opt.Lanes {
		key := stream(UnpackMark + lane)
		length, err := q.rdb.XLen(ctx, key).Result()
		if err != nil {
			return 0, q.note(err)
		}
		groups, err := q.rdb.XInfoGroups(ctx, key).Result()
		if err != nil {
			return 0, q.note(err)
		}
		pending := int64(0)
		for _, g := range groups {
			if g.Name == UnpackGroup {
				pending = g.Pending
			}
		}
		n += int(max(0, length-pending))
	}
	return n, nil
}
