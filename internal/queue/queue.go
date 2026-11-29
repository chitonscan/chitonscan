// Package queue is the durable job queue, stored in Valkey. Every method that
// changes a job is one atomic script on the server. The keys, the job record
// and the scripts are specified in the low-level design pages "Valkey data
// model" and "Job lifecycle".
package queue

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/chitonscan/chitonscan/internal/seal"
)

// JobKey is the 32-character identifier of a job.
type JobKey = seal.JobKey

// KeyOf is the first 32 hexadecimal characters of SHA-256 over the consumer's
// name, a zero byte, and the consumer's job id.
func KeyOf(consumer, jobID string) JobKey {
	h := sha256.New()
	h.Write([]byte(consumer))
	h.Write([]byte{0})
	h.Write([]byte(jobID))
	return JobKey(hex.EncodeToString(h.Sum(nil))[:32])
}

// States of a job record.
const (
	StateQueued   = "queued"
	StateDelayed  = "delayed"
	StateRunning  = "running"
	StateReported = "reported"
	StateDead     = "dead"
)

// Outcome is how a job ended. The first five are reported by the scan;
// Undelivered is given to Complete when the callback never got through.
type Outcome string

// Outcomes.
const (
	OutcomeClean       Outcome = "clean"
	OutcomeInfected    Outcome = "infected"
	OutcomeRejected    Outcome = "rejected"
	OutcomeLimit       Outcome = "limit"
	OutcomeFailed      Outcome = "failed"
	OutcomeUnsupported Outcome = "unsupported"
	OutcomeUndelivered Outcome = "undelivered"
)

// Lifetimes of stored data.
const (
	RecordTTL = 24 * time.Hour
	DoneTTL   = 24 * time.Hour
	DeadTTL   = 7 * 24 * time.Hour
	// MaxResult is the most a stored callback body may be.
	MaxResult = 64 << 10
)

// NewJob is a job ingress wants admitted.
type NewJob struct {
	Key      JobKey
	Consumer string
	JobID    string
	Lane     string
	// Repo, Format, Name and Version are labels from the job, cut to 128 characters.
	Repo, Format, Name, Version string
	Opts                        string    // canonical query string of the per-scanner options
	Sealed                      string    // the sealed credentials
	Expires                     time.Time // the credential's expiry; zero for none

	QueueLimit    int  // waiting jobs at which admission refuses
	ConsumerLimit int  // the consumer's unfinished jobs at which admission refuses it
	MemoryOver    bool // ingress's last memory sample was over the ceiling
	ScratchOver   bool // every worker that reports was scratch-low in ingress's last two samples
}

// AdmitResult is the outcome of Admit.
type AdmitResult string

// Results of Admit.
const (
	Admitted     AdmitResult = "admitted"
	Duplicate    AdmitResult = "duplicate"
	Redelivered  AdmitResult = "redelivered"
	Full         AdmitResult = "full"
	ConsumerFull AdmitResult = "consumer_full"
	Memory       AdmitResult = "memory"
	Scratch      AdmitResult = "scratch"
)

// BundleMark begins the Lane of an entry that was read from a lane's bundle stream, and UnpackMark that of one read from its
// unpack stream.
const (
	BundleMark = "~"
	UnpackMark = "^"
)

// Entry is one stream entry that a worker read. A bundle job's entry has a Lane that begins
// with BundleMark, which tells the queue's scripts which stream it is in.
type Entry struct {
	Lane string
	ID   string
	Key  JobKey
}

// Bundle reports whether the entry is a bundle job's.
func (e Entry) Bundle() bool { return len(e.Lane) > 0 && e.Lane[:1] == BundleMark }

// Hold proves a worker holds a job: its id and the epoch that Take returned.
type Hold struct {
	Worker string
	Epoch  int64
}

// Job is a job record.
type Job struct {
	Key                         JobKey
	State                       string
	Consumer, JobID, Lane       string
	Repo, Format, Name, Version string
	Opts, Sealed                string
	Admitted                    time.Time
	Expires                     time.Time // zero for none
	Attempts, Epoch, Yields     int64
	Lost                        int64 // how many times a worker was lost while holding it, apart from Attempts
	SID                         string
	Worker                      string
	Started                     time.Time
	Outcome                     Outcome // once reported
	Result                      string  // the callback body, once reported
	Error                       string  // why it was set aside, once dead

	// On a bundle job only: its parent's key, the parent's epoch when it was queued, its number, its form (tar or chunk), the
	// SHA-256 of its item and whether the archive is excepted.
	Kind     string
	Parent   JobKey
	PEpoch   int64
	Seq      int64
	Form     string
	SHA      string
	Excepted bool
	// Stage is `unpack` while an archive that a worker handed over waits for an unpacker, or is read by one; empty otherwise.
	Stage string
}

// IsBundle reports whether the job is a bundle job.
func (j Job) IsBundle() bool { return j.Kind == "bundle" }

// BundleKey is the key of an archive's bundle job number n.
func BundleKey(parent JobKey, n int) JobKey { return JobKey(fmt.Sprintf("%s.%d", parent, n)) }

// BundleResult is what a bundle job, or the unpacker itself, found: the worst outcome (clean,
// infected, rejected, limit or failed), the entry number and signature or limit name of a detection, and why
// content was not opened.
type BundleResult struct {
	Outcome   Outcome
	Entry     int
	Name      string
	NotOpened []string
	// SigVersion is the engine's signature version when the bundle was scanned, which decides whether a clean
	// result may be reused by a later attempt.
	SigVersion int64
}

// Best is the best result so far of an archive's scan.
type Best struct {
	Outcome Outcome // empty when there is none yet
	Entry   int
	Name    string
}

// Aggregate is an archive's bundle aggregate: how many bundles are queued and done, whether the
// walk is over or the scan has stopped, the best result so far and why content was not opened.
type Aggregate struct {
	Epoch        int64
	Queued, Done int64
	Walked, Stop bool
	First        Best
	NotOpened    []string
}

// HasResult reports whether a result is stored, so the job must not be scanned again.
func (j Job) HasResult() bool { return j.Result != "" }

// TakeStatus is the outcome of Take.
type TakeStatus string

// Results of Take.
const (
	TakeOK      TakeStatus = "ok"
	TakeGone    TakeStatus = "gone"
	TakeStale   TakeStatus = "stale"
	TakeExpired TakeStatus = "expired"
	TakeHeld    TakeStatus = "held"
)

// TakeResult is what Take returns. Job and Hold are set only when Status is TakeOK.
type TakeResult struct {
	Status TakeStatus
	Job    Job
	Hold   Hold
}

// Result is what a scan produced: its outcome and the exact callback body.
type Result struct {
	Outcome Outcome
	Body    string
}

// YieldResult is the outcome of Yield.
type YieldResult string

// Results of Yield.
const (
	Requeued  YieldResult = "requeued"
	Exhausted YieldResult = "exhausted"
	NotHeld   YieldResult = "not_held"
)

// ReapStats counts what one reaper cycle did.
type ReapStats struct {
	Skipped  bool // not eligible, or another worker holds the lock
	Released int  // delayed jobs queued again
	Requeued int  // abandoned jobs queued again
	Live     int  // pending entries whose lease is alive
	Buried   int  // jobs set aside
	Gone     int  // stale entries removed
	Lost     int  // jobs requeued because their worker's pod had gone, so the take was given back
}

// LaneDepth is the waiting jobs of one lane and the age of its oldest.
type LaneDepth struct {
	Lane    string
	Waiting int
	Oldest  time.Duration
}

// Errors.
var (
	ErrResultTooLarge = errors.New("queue: result is larger than 64 KiB")
	ErrSchema         = errors.New("queue: the data was written by a newer version")
)

// Queue is the durable job queue. Every method that changes a job is one atomic script.
type Queue interface {
	// Admit stores and queues a job unless it is a repeat or the queue is full.
	Admit(ctx context.Context, j NewJob) (AdmitResult, error)
	// Read returns up to max entries for the worker, blocking up to block when the queue is empty.
	Read(ctx context.Context, worker string, max int, block time.Duration) ([]Entry, error)
	// ReadBundles is Read for the bundle streams only.
	ReadBundles(ctx context.Context, worker string, max int, block time.Duration) ([]Entry, error)
	// ReadUnpack reads the unpack streams, for an unpacker.
	ReadUnpack(ctx context.Context, unpacker string, max int, block time.Duration) ([]Entry, error)
	// Handover queues the archive that the worker holds for the unpackers, or says there is none to take it.
	Handover(ctx context.Context, h Hold, key JobKey) (handed, held bool, err error)
	// UnpackBeat records that an unpacker can do work; UnpackLeave that it cannot, or is stopping. UnpackDemand is the archives
	// waiting in the unpack streams and being unpacked.
	UnpackBeat(ctx context.Context, unpacker string) error
	UnpackLeave(ctx context.Context, unpacker string) error
	UnpackDemand(ctx context.Context) (int, error)
	// UnpackWaiting is the archives in the unpack streams that no unpacker has read yet.
	UnpackWaiting(ctx context.Context) (int, error)
	// The spool ledger. Every call that changes a reservation names the job's epoch and is refused (false) unless the caller
	// holds the job at it.
	SpoolSetLimit(ctx context.Context, limit int64) error
	SpoolReserve(ctx context.Context, h Hold, key JobKey, bytes int64) (bool, error)
	SpoolGrow(ctx context.Context, h Hold, key JobKey, bytes int64) (bool, error)
	SpoolShrink(ctx context.Context, h Hold, key JobKey, bytes, minimum int64) (bool, error)
	SpoolFree(ctx context.Context, h *Hold, key JobKey) (bool, error)
	SpoolState(ctx context.Context) (limit int64, reserved map[JobKey]int64, err error)
	// Take starts a job for a worker.
	Take(ctx context.Context, worker string, e Entry) (TakeResult, error)
	// Renew restarts the lease, setting it again if it lapsed in an outage; false means the worker no longer holds the job.
	Renew(ctx context.Context, h Hold, key JobKey) (bool, error)
	// GiveBack puts back an entry that was read but not taken because no slot was free.
	GiveBack(ctx context.Context, worker string, e Entry) error
	// Defer puts a heavy job back for later without counting an attempt.
	Defer(ctx context.Context, h Hold, key JobKey, delay time.Duration) (bool, error)
	// Yield hands a job back when the worker is stopping, without counting an attempt.
	Yield(ctx context.Context, h Hold, key JobKey) (YieldResult, error)
	// Bury sets a job aside. A worker's call needs its Hold; the reaper's call (nil Hold) needs the job still unleased at the attempt limit.
	Bury(ctx context.Context, h *Hold, key JobKey, reason string) (bool, error)
	// Report stores the result; false means the job is no longer held.
	Report(ctx context.Context, h Hold, key JobKey, r Result) (bool, error)
	// Complete ends the job with the final outcome; false means the job is no longer held.
	Complete(ctx context.Context, h Hold, key JobKey, outcome Outcome) (bool, error)
	// Reap runs one reaper cycle: release due deferrals, requeue or bury abandoned jobs.
	// bury is called with the record of each job it set aside, to send the best-effort error callback.
	Reap(ctx context.Context, worker string, bury func(Job) error) (ReapStats, error)
	// AdmitBundle queues bundle n of the archive the worker holds. sum is the bundle's SHA-256 and the
	// sealed credentials hold its address and token. known is true when an earlier attempt at the archive
	// already scanned this very bundle: it is counted as done and nothing is queued. ok is false when the
	// archive is no longer held or its scan has stopped.
	// A detection or a rejection of the same bytes is reused; a clean result only on the same signature set (sigVer),
	// or, when its coverage was whole, if younger than cleanReuse.
	AdmitBundle(ctx context.Context, h Hold, parent JobKey, n int, sum, form string, excepted bool, sigVer int64, cleanReuse time.Duration) (a Aggregate, known, ok bool, err error)
	// SetPod records that this worker is the newest to have started in its pod, so that the reaper can tell a
	// pod whose container restarted from one that is gone.
	SetPod(ctx context.Context, worker string) error
	// UnpackState sets the walk's flags and merges the unpacker's own result (nil for none), and
	// returns the aggregate. ok is false when the archive is no longer held.
	UnpackState(ctx context.Context, h Hold, parent JobKey, walked, stop bool, own *BundleResult) (a Aggregate, ok bool, err error)
	// BundleDone ends a bundle job with its result. held is false when the worker no longer holds the
	// bundle; the aggregate is returned (zero when the archive has gone) so the worker can see it has stopped.
	BundleDone(ctx context.Context, h Hold, key JobKey, r BundleResult) (a Aggregate, held bool, err error)
	// Present reports, for each key, whether its job record still exists.
	Present(ctx context.Context, keys []JobKey) ([]bool, error)
	// Running is the number of entries the workers have read and not finished: the groups' pending
	// entries, in the job streams and the bundle streams.
	Running(ctx context.Context) (int, error)
	// Depth reports waiting jobs and the age of the oldest.
	Depth(ctx context.Context) (waiting int, oldest time.Duration, err error)
}

// PodOf is the pod of a worker id: the id without its trailing hyphen and six characters.
func PodOf(worker string) string {
	if n := len(worker); n > 7 && worker[n-7] == '-' {
		return worker[:n-7]
	}
	return worker
}

// podKey is where a pod's newest worker id is kept.
func podKey(pod string) string { return "chiton:pod:" + pod }

// PodTTL is how long a pod's record lives without being refreshed.
const PodTTL = time.Hour
