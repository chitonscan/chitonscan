package queue

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/hibiken/asynq"
	"github.com/redis/go-redis/v9"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/obs"
)

// Client is admission, deciding, part results, completing and queuing; used by ingress, web and workers.
type Client struct {
	rdb *redis.Client
	aq  *asynq.Client
	in  *asynq.Inspector
	now func() time.Time
	log *slog.Logger
}

// WithLogger is where Cancel and Publish log what they do not return. It returns c.
func (c *Client) WithLogger(log *slog.Logger) *Client {
	c.log = log
	return c
}

// NewClient uses rdb, the shared client from NewValkey, for its own calls and for asynq's.
func NewClient(rdb *redis.Client) *Client {
	return &Client{rdb: rdb, aq: asynq.NewClientFromRedisClient(rdb), in: asynq.NewInspectorFromRedisClient(rdb),
		now: time.Now, log: slog.New(slog.DiscardHandler)}
}

// Reservation is what reserve needs to admit a scan.
type Reservation struct {
	ScanID     string
	Owner      string // the group, or the user for an unassigned scan
	JobID      string // a webhook's jobId; empty when there is none
	QueueLimit int    // admission.queue_limit
	OwnerShare int    // admission.owner_share, a percentage of QueueLimit
	Record     Job    // the record's fields; its non-zero fields are written, and phase is reserved
}

// Reserve admits a scan: ErrQueueFull, ErrOwnerShare, or, for a jobId already used by the owner, ErrInProgress while
// that scan is reserved and a *DuplicateError naming it after.
func (c *Client) Reserve(ctx context.Context, r Reservation) error {
	keys := []string{jobKey(r.ScanID), admAllKey, admOwnerKey(r.Owner)}
	if r.JobID != "" {
		keys = append(keys, idemKey(r.Owner, r.JobID))
	}
	rec := r.Record
	rec.Owner, rec.JobID = r.Owner, r.JobID
	ownerLimit := (r.QueueLimit*r.OwnerShare + 99) / 100 // an owner may always have one, when its share is above 0
	args := append([]any{r.ScanID, r.QueueLimit, ownerLimit, c.now().Unix(), int(keep.Seconds())}, fields(&rec)...)
	status, err := run(ctx, c.rdb, reserveScript, keys, args...)
	if err != nil {
		return err
	}
	existing, dup := strings.CutPrefix(status, "duplicate:")
	if !dup {
		return nil
	}
	j, err := c.Job(ctx, existing)
	if err != nil {
		return err
	}
	if j != nil && j.Phase == PhaseReserved {
		return ErrInProgress
	}
	return &DuplicateError{ScanID: existing}
}

// Release removes an undecided reserved scan: its record, its admission entries, its password and its idempotency
// key. ErrNotFound, ErrAlreadyDecided, ErrPhase.
func (c *Client) Release(ctx context.Context, scanID string) error {
	j, err := c.Job(ctx, scanID)
	if err != nil {
		return err
	}
	if j == nil {
		return ErrNotFound
	}
	keys := []string{jobKey(scanID), admAllKey, admOwnerKey(j.Owner), pwKey(scanID)}
	if j.JobID != "" {
		keys = append(keys, idemKey(j.Owner, j.JobID))
	}
	_, err = run(ctx, c.rdb, releaseScript, keys, scanID)
	return err
}

// Decide sets the scan's outcome, once: ErrAlreadyDecided, ErrNotFound. Whoever decides queues finish, except while
// the scan is reserved.
func (c *Client) Decide(ctx context.Context, scanID, outcome, reason string) error {
	_, err := run(ctx, c.rdb, decideScript, []string{jobKey(scanID)}, outcome, reason)
	return err
}

// Cancel decides the scan Failed with the reason, cancelled for a user's cancel, and queues finish unless the job is
// still reserved: an upload that ends later queues it. ErrAlreadyDecided, ErrNotFound. The phase is read after the
// decision, so that an upload ending now is not missed by both. A finish that cannot be queued is logged and not
// returned: the scan is decided, and the lost-scan check queues it again.
func (c *Client) Cancel(ctx context.Context, scanID, reason string) error {
	if err := c.Decide(ctx, scanID, OutcomeFailed, reason); err != nil {
		return err
	}
	job, err := c.Job(ctx, scanID)
	if err != nil {
		return err // the lost-scan check queues finish
	}
	if job != nil && job.Phase != PhaseReserved {
		if err := c.Enqueue(ctx, Task{Kind: KindFinish, ScanID: scanID}); err != nil {
			c.log.Warn("queue: finish not queued after a cancel", "scan", scanID, "error", err)
		}
	}
	return nil
}

// Progress is what a page shows of an unfinished scan, from its job record and its parts.
type Progress struct {
	Phase, Stage string
	// Done and Total count the parts with a result and the parts queued; both are zero until a part is queued.
	Done, Total int
}

// Progress is the progress of each scan, by id, in one round trip. A scan with no job record has no entry.
func (c *Client) Progress(ctx context.Context, ids []string) (map[string]Progress, error) {
	pipe := c.rdb.Pipeline()
	type reads struct {
		job  *redis.SliceCmd
		made *redis.IntCmd
		done *redis.StringCmd
	}
	cmds := make([]reads, len(ids))
	for i, id := range ids {
		cmds[i] = reads{pipe.HMGet(ctx, jobKey(id), "phase", "stage"), pipe.HLen(ctx, partMadeKey(id)),
			pipe.HGet(ctx, partKey(id), "done")}
	}
	if _, err := pipe.Exec(ctx); err != nil && !errors.Is(err, redis.Nil) {
		return nil, fmt.Errorf("queue: progress: %w", err)
	}
	out := make(map[string]Progress, len(ids))
	for i, id := range ids {
		vals, err := cmds[i].job.Result()
		if err != nil || len(vals) != 2 || vals[0] == nil {
			continue // no record
		}
		done, _ := strconv.Atoi(cmds[i].done.Val()) // absent until a part has a result
		p := Progress{Done: done, Total: int(cmds[i].made.Val())}
		p.Phase, _ = vals[0].(string)
		p.Stage, _ = vals[1].(string)
		out[id] = p
	}
	return out, nil
}

// SetNoCache marks the scan's verdict as one that must not be cached: ErrNotFound. It is safe to repeat, and at any
// phase, since a task that sees its profile differ from the scan's, or a password used, may run beside the others.
func (c *Client) SetNoCache(ctx context.Context, scanID string) error {
	_, err := run(ctx, c.rdb, noCacheScript, []string{jobKey(scanID)})
	return err
}

// PhaseChange is a move of the phase: reserved to active, or between active and awaiting_password; or no move, active
// to active, which writes the fields of an active, undecided scan (its stage and task, its deadline, its format).
type PhaseChange struct {
	From, To string
	// The upload's hashes and size, written whenever the record exists, move or no move.
	SHA256, SHA1, MD5 string
	Size              int64
	Entropy           float64 // the highest window entropy (see inspect.Meter)
	// Set's non-zero fields are written with the move: stage and task; waitUntil when entering a wait; the new task
	// when leaving it.
	Set Job
	// Passwords, when leaving a wait, are stored in pw:.
	Passwords []string
}

// SetPhase moves the phase: ErrPhase, ErrAlreadyDecided, ErrNotFound.
func (c *Client) SetPhase(ctx context.Context, scanID string, ch PhaseChange) error {
	switch [2]string{ch.From, ch.To} {
	case [2]string{PhaseReserved, PhaseActive}, [2]string{PhaseActive, PhaseAwaitingPassword},
		[2]string{PhaseAwaitingPassword, PhaseActive}, [2]string{PhaseActive, PhaseActive}:
	default:
		return fmt.Errorf("queue: no move from %q to %q", ch.From, ch.To)
	}
	always := fields(&Job{SHA256: ch.SHA256, SHA1: ch.SHA1, MD5: ch.MD5, Size: ch.Size, Entropy: ch.Entropy})
	args := append([]any{ch.From, ch.To, encodePasswords(ch.Passwords), len(always) / 2}, always...)
	args = append(args, fields(&ch.Set)...)
	_, err := run(ctx, c.rdb, setPhaseScript, []string{jobKey(scanID), pwKey(scanID)}, args...)
	return err
}

// StorePasswords keeps the archive passwords given with a request, in order, until the scan completes. They are
// stored as
// a JSON list.
func (c *Client) StorePasswords(ctx context.Context, scanID string, passwords []string) error {
	if err := c.rdb.Set(ctx, pwKey(scanID), encodePasswords(passwords), 0).Err(); err != nil {
		return fmt.Errorf("queue: store passwords: %w", err)
	}
	return nil
}

// encodePasswords is the value of pw:, "" for no password.
func encodePasswords(passwords []string) string {
	if len(passwords) == 0 {
		return ""
	}
	b, err := json.Marshal(passwords)
	if err != nil { // a list of strings always encodes
		panic(err)
	}
	return string(b)
}

// Passwords are the archive passwords kept for a scan, in order; nil when none was given. They are obs.Secrets, so that
// they are never logged. A value that is not a list is an error, which does not quote it.
func (c *Client) Passwords(ctx context.Context, scanID string) ([]obs.Secret, error) {
	v, err := c.rdb.Get(ctx, pwKey(scanID)).Result()
	if errors.Is(err, redis.Nil) || err == nil && v == "" {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("queue: passwords: %w", err)
	}
	var list []string
	if json.Unmarshal([]byte(v), &list) != nil {
		return nil, fmt.Errorf("queue: passwords of %s are not a list", scanID)
	}
	out := make([]obs.Secret, len(list))
	for i, p := range list {
		out[i] = obs.Secret(p)
	}
	return out, nil
}

// Part is one part of a chunked or walked scan.
type Part struct {
	N       int
	SHA256  string          // a bundle's SHA-256, checked against part:{scanId}:made; empty for a chunk
	Payload json.RawMessage // what the part covers, pipeline's; queue does not read it
}

// PartResult is what partDone counts and keeps.
type PartResult struct {
	Infected, PUA, Rejected, Failed bool            // the counters it adds to
	Reason                          string          // the rejection reason, when Rejected; what decided a Failed part
	Detail                          json.RawMessage // findings, caution and rejection reasons, kept for finish
}

// PartDone runs partDone, and queues finish when it decided the scan. key is a part number, prepare, walk or whole.
// It is the only way into partDone.
func (c *Client) PartDone(ctx context.Context, scanID, key string, r PartResult, endOfWalk bool) error {
	b, err := json.Marshal(r)
	if err != nil {
		return fmt.Errorf("queue: part result: %w", err)
	}
	keys := []string{jobKey(scanID), partKey(scanID), partDoneKey(scanID), partMadeKey(scanID)}
	status, err := run(
		ctx,
		c.rdb,
		partDoneScript,
		keys,
		key,
		r.Infected,
		r.PUA,
		r.Rejected,
		r.Failed,
		r.Reason,
		b,
		endOfWalk,
	)
	if err != nil || status != statusDecided {
		return err
	}
	return c.Enqueue(ctx, Task{Kind: KindFinish, ScanID: scanID})
}

// PartResults are the results partDone kept, by part key, for finish.
func (c *Client) PartResults(ctx context.Context, scanID string) (map[string]PartResult, error) {
	m, err := c.rdb.HGetAll(ctx, partDoneKey(scanID)).Result()
	if err != nil {
		return nil, fmt.Errorf("queue: part results: %w", err)
	}
	out := make(map[string]PartResult, len(m))
	for k, v := range m {
		var r PartResult
		if err := json.Unmarshal([]byte(v), &r); err != nil {
			return nil, fmt.Errorf("queue: part result %s: %w", k, err)
		}
		out[k] = r
	}
	return out, nil
}

// Complete runs complete; the last step of finish.
func (c *Client) Complete(ctx context.Context, scanID string) error {
	j, err := c.Job(ctx, scanID)
	if err != nil {
		return err
	}
	if j == nil {
		return ErrNotFound
	}
	keys := []string{jobKey(scanID), admAllKey, admOwnerKey(j.Owner), pwKey(scanID), partKey(scanID),
		partMadeKey(scanID), partDoneKey(scanID)}
	_, err = run(ctx, c.rdb, completeScript, keys, scanID, int(keep.Seconds()))
	return err
}

// emit queues part p of a scan, as Scan's emit. The part is recorded in part:…:made, with its SHA-256, the first time;
// a later attempt whose hash differs decides the scan part_failed, whether or not the part already has a result: a
// result of other content says nothing about what this attempt would put in the part. A part with a result is not
// queued again. The scan's total is the number of parts recorded there, so parts may be queued in any order.
func (c *Client) emit(ctx context.Context, scanID string, p Part) error {
	n := strconv.Itoa(p.N)
	set, err := c.rdb.HSetNX(ctx, partMadeKey(scanID), n, p.SHA256).Result()
	if err != nil {
		return fmt.Errorf("queue: emit: %w", err)
	}
	if !set {
		made, err := c.rdb.HGet(ctx, partMadeKey(scanID), n).Result()
		if err != nil {
			return fmt.Errorf("queue: emit: %w", err)
		}
		if made != p.SHA256 {
			return c.partChanged(ctx, scanID, p.N)
		}
	}
	done, err := c.rdb.HExists(ctx, partDoneKey(scanID), n).Result()
	if err != nil {
		return fmt.Errorf("queue: emit: %w", err)
	}
	if done {
		return nil
	}
	payload, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("queue: emit: %w", err)
	}
	return c.Enqueue(ctx, Task{Kind: KindPart, ScanID: scanID, N: p.N, Payload: payload})
}

// ErrPartChanged is emit's error when a part's bundle differs from the one first queued under its number; the scan
// has been decided part_failed.
var ErrPartChanged = errors.New("queue: part differs from the one first queued")

func (c *Client) partChanged(ctx context.Context, scanID string, n int) error {
	if err := c.Decide(ctx, scanID, OutcomeFailed, "part_failed"); err != nil && !errors.Is(err, ErrAlreadyDecided) {
		return err
	}
	if err := c.Enqueue(ctx, Task{Kind: KindFinish, ScanID: scanID}); err != nil {
		return err
	}
	return fmt.Errorf("part %d: %w", n, ErrPartChanged)
}

// Waiter waits for a scan to finish.
type Waiter interface {
	Wait(ctx context.Context) error // nil when the scan finished; ctx's error when the wait ran out
	Close() error
}

// Subscribe listens on fin:{scanId}; called before the scan is queued, so its end cannot be missed.
func (c *Client) Subscribe(ctx context.Context, scanID string) (Waiter, error) {
	ps := c.rdb.Subscribe(ctx, finChannel(scanID))
	if _, err := ps.Receive(ctx); err != nil { // the subscription is confirmed
		_ = ps.Close()
		return nil, fmt.Errorf("queue: subscribe: %w", err)
	}
	return waiter{ps}, nil
}

type waiter struct{ ps *redis.PubSub }

func (w waiter) Wait(ctx context.Context) error {
	if _, err := w.ps.ReceiveMessage(ctx); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("queue: wait: %w", err)
	}
	return nil
}

func (w waiter) Close() error { return w.ps.Close() }

// Finished publishes fin:{scanId}.
func (c *Client) Finished(ctx context.Context, scanID string) error {
	if err := c.rdb.Publish(ctx, finChannel(scanID), "").Err(); err != nil {
		return fmt.Errorf("queue: finished: %w", err)
	}
	return nil
}

// fields returns j's non-zero fields as field, value pairs, by their redis tags.
func fields(j *Job) []any {
	var out []any
	v := reflect.ValueOf(j).Elem()
	for i := range v.NumField() {
		tag := v.Type().Field(i).Tag.Get("redis")
		if tag == "" || tag == "-" || v.Field(i).IsZero() {
			continue
		}
		out = append(out, tag, v.Field(i).Interface())
	}
	return out
}

// Task kinds.
const (
	KindPrepare    = "prepare"
	KindScan       = "scan"
	KindScanResume = "scan:resume"
	KindPart       = "part"
	KindFinish     = "finish"
	KindPlace      = "place"
	KindCallback   = "callback"
	KindLost       = "lost"
	KindRetention  = "retention"
	KindStorage    = "storage"
)

// queueOf is each kind's queue (system design: Tasks).
var queueOf = map[string]string{
	KindPrepare: "prepare", KindScan: "scan", KindScanResume: "scan", KindPart: "part", KindFinish: "finish",
	KindPlace: "transfer", KindCallback: "callback",
	KindLost: "maintenance", KindRetention: "maintenance", KindStorage: "maintenance",
}

// queueCopy is the queue of the place tasks that touch a volume, which only the copy worker takes.
const queueCopy = "copy"

// queue is the queue t goes on; false for a kind that is not known.
func (t Task) queue() (string, bool) {
	if t.Kind == KindPlace && t.Volume {
		return queueCopy, true
	}
	q, ok := queueOf[t.Kind]
	return q, ok
}

// Task is a task to queue.
type Task struct {
	Kind    string // prepare, scan, scan:resume, part, finish, place, callback, lost, retention, storage
	ScanID  string
	N       int             // part number, for a part
	Payload json.RawMessage // what a part covers; what to place; the callback's address and body
	Period  string          // the period's start, for a periodic task
	Volume  bool            // a place task that touches a volume
}

// envelope is asynq's payload: the task, and when it was queued, for queue_wait_seconds.
type envelope struct {
	Task   Task  `json:"task"`
	Queued int64 `json:"queued"` // Unix milliseconds
}

// id is the task's fixed id, so queuing it again while it is still there does nothing.
func (t Task) id() string {
	switch t.Kind {
	case KindPart:
		return t.ScanID + ":p" + strconv.Itoa(t.N)
	case KindLost, KindRetention, KindStorage:
		return t.Kind + ":" + t.Period
	}
	return t.ScanID + ":" + t.Kind
}

// Enqueue queues t under its fixed id. A task already queued is not an error.
func (c *Client) Enqueue(ctx context.Context, t Task) error { return c.enqueue(ctx, t) }

func (c *Client) enqueue(ctx context.Context, t Task, opts ...asynq.Option) error {
	q, ok := t.queue()
	if !ok {
		return fmt.Errorf("queue: unknown task kind %q", t.Kind)
	}
	b, err := json.Marshal(envelope{Task: t, Queued: c.now().UnixMilli()})
	if err != nil {
		return fmt.Errorf("queue: enqueue: %w", err)
	}
	opts = append([]asynq.Option{
		asynq.TaskID(t.id()), asynq.Queue(q),
		asynq.MaxRetry(1_000_000), // the library's own limit never applies; config.MaxAttempts is ours
		asynq.Timeout(config.TaskTimeout),
	}, opts...)
	_, err = c.aq.EnqueueContext(ctx, asynq.NewTask(t.Kind, b), opts...)
	if err != nil && !errors.Is(err, asynq.ErrTaskIDConflict) {
		return fmt.Errorf("queue: enqueue %s: %w", t.id(), err)
	}
	return nil
}
