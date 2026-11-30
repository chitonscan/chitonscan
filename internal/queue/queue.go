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
	// StateFanned is an archive whose walk is over and whose bundles are not all done: held by no worker and in no stream.
	StateFanned = "fanned"
)

// StageFinish is the stage of an archive whose bundles are all done, queued in the bundle stream only to build and deliver its
// result.
const StageFinish = "finish"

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
	// OutcomeSkipped ends a bundle that was not scanned because its archive had stopped: it counts, and adds nothing.
	OutcomeSkipped Outcome = "skipped"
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

// The marks of the two streams: the queue, and the bundle stream (bundle jobs, and archives to be finished).
const (
	QueueMark  = "q"
	BundleMark = "~"
)

// Entry is one stream entry that a worker read. Stream is the mark of the stream it is in, which tells the queue's scripts where
// to find it.
type Entry struct {
	Stream string
	ID     string
	Key    JobKey
}

// Bundle reports whether the entry is a bundle job's.
func (e Entry) Bundle() bool { return e.Stream == BundleMark }

// Hold proves a worker holds a job: its id and the epoch that Take returned.
type Hold struct {
	Worker string
	Epoch  int64
}

// Job is a job record.
type Job struct {
	Key                         JobKey
	State                       string
	Consumer, JobID             string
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

	// On a bundle job only: its parent's key, the generation of the walk that queued it, its number, its form (tar or chunk),
	// the SHA-256 of its item.
	Kind   string
	Parent JobKey
	Gen    int64
	Seq    int64
	Form   string
	SHA    string
	// Stage is StageFinish for an archive whose bundles are all done, queued only to be finished; empty otherwise.
	Stage string
}

// IsBundle reports whether the job is a bundle job.
func (j Job) IsBundle() bool { return j.Kind == "bundle" }

// BundleKey is the key of an archive's bundle job number n.
func BundleKey(parent JobKey, n int) JobKey { return JobKey(fmt.Sprintf("%s.%d", parent, n)) }

// BundleResult is what a bundle job, or the walk itself, found: the worst outcome (clean, infected, rejected, limit, failed,
// or skipped for a bundle not scanned because the archive had stopped), the entry number and signature or limit name of a
// detection, and why content was not opened. A chunk's entry is -(its bundle number + 1).
type BundleResult struct {
	Outcome   Outcome
	Entry     int
	Name      string
	NotOpened []string
}

// Best is the best result so far of an archive's scan, with the bundle it came from (-1 for the walk's own), whose paths item
// names the entry.
type Best struct {
	Outcome Outcome // empty when there is none yet
	Entry   int
	Seq     int64
	Name    string
}

// Aggregate is an archive's aggregate, kept across attempts: the walk's generation, how many bundles are queued and done,
// where in the archive the last queued bundle ended and the SHA-256 of the archive up to there, whether the walk is over or
// the scan has stopped, the best result so far, why content was not opened, and the archive's SHA-256 and size once walked.
type Aggregate struct {
	Gen          int64
	Queued, Done int64
	ResumeAt     int64
	ResumeSHA    string
	Walked, Stop bool
	First        Best
	NotOpened    []string
	SHA          string
	Size         int64
}

// FanStatus is what Fanout answers.
type FanStatus string

// Answers of Fanout.
const (
	// FanBusy: CHITOND_FANOUT_MAX archives are being fanned out already, or the job is no longer held. The worker defers it.
	FanBusy FanStatus = "busy"
	// FanFresh: a new walk, of a new generation, with nothing queued.
	FanFresh FanStatus = "fresh"
	// FanResume: an earlier attempt's walk was lost part way; its queued bundles stand.
	FanResume FanStatus = "resume"
)

// FanStart is the answer of Fanout and the aggregate it found or made.
type FanStart struct {
	Status FanStatus
	Agg    Aggregate
}

// WalkedStatus is what Walked answers.
type WalkedStatus string

// Answers of Walked.
const (
	WalkedNotHeld WalkedStatus = ""
	// WalkedFanned: bundles are outstanding; the archive waits for them, held by no worker.
	WalkedFanned WalkedStatus = "fanned"
	// WalkedFinish: every bundle was already done; the archive is queued in the bundle stream to be finished.
	WalkedFinish WalkedStatus = "finish"
)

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

// StreamDepth is the waiting entries of a stream and the age of its oldest.
type StreamDepth struct {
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
	// ReadBundles is Read for the bundle stream only.
	ReadBundles(ctx context.Context, worker string, max int, block time.Duration) ([]Entry, error)
	// Take starts a job for a worker.
	Take(ctx context.Context, worker string, e Entry) (TakeResult, error)
	// Renew restarts the lease, setting it again if it lapsed in an outage; false means the worker no longer holds the job.
	Renew(ctx context.Context, h Hold, key JobKey) (bool, error)
	// Defer puts a job back for later without counting an attempt.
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
	// Fanout takes one of the max places for archives fanned out at once, for the archive the worker holds, and starts its
	// aggregate, or finds the one an earlier attempt's walk left. afresh starts a new generation whatever there is.
	Fanout(ctx context.Context, h Hold, key JobKey, max int, afresh bool) (FanStart, error)
	// AdmitBundle queues bundle n of the archive's walk of generation gen, an item of the given form whose SHA-256 is sum.
	// resumeAt and resumeSHA are where the walk had reached in the archive when the bundle closed, and the SHA-256 of the
	// archive up to there. ok is false when the archive is no longer held, is of another generation, or has stopped.
	AdmitBundle(ctx context.Context, h Hold, parent JobKey, gen int64, n int, form, sum string, resumeAt int64, resumeSHA string) (ok bool, err error)
	// Walked ends the walk: it merges the walk's own result (nil for none), records the archive's SHA-256 (empty when the walk
	// stopped early) and size, and lets the archive go until its bundles are done.
	Walked(ctx context.Context, h Hold, parent JobKey, gen int64, sha string, size int64, own *BundleResult) (WalkedStatus, error)
	// Aggregate reads an archive's aggregate; ok is false when there is none.
	Aggregate(ctx context.Context, parent JobKey) (a Aggregate, ok bool, err error)
	// Fanned is the number of archives being fanned out.
	Fanned(ctx context.Context) (int, error)
	// SetPod records that this worker is the newest to have started in its pod, so that the reaper can tell a
	// pod whose container restarted from one that is gone.
	SetPod(ctx context.Context, worker string) error
	// BundleDone ends a bundle job with its result, and queues the archive to be finished when it was the last piece of work.
	// held is false when the worker no longer holds the bundle.
	BundleDone(ctx context.Context, h Hold, key JobKey, r BundleResult) (held bool, err error)
	// Running is the number of entries the workers have read and not finished: the group's pending
	// entries, in the queue and the bundle stream.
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
