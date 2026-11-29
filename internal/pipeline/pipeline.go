// Package pipeline is what a worker does to one artefact: fetch it, stage it,
// scan it whole or in overlapping chunks, classify the engine's reply and
// build the exact callback body. Every failure inside it becomes a Result with
// the outcome Failed; the only error it returns is the cancellation of the job.
//
// Not yet here, by the delivery plan: the verdict cache (WP-10), heavy-slot
// deferral beyond the OnHeaders hook (WP-11) and archive extraction (WP-16). Until
// the last, an artefact over the whole-file limit is scanned in chunks whether
// or not it is an archive.
package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/chitonscan/chitonscan/internal/cache"
	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/engine"
	"github.com/chitonscan/chitonscan/internal/fetch"
	"github.com/chitonscan/chitonscan/internal/netguard"
	"github.com/chitonscan/chitonscan/internal/obs"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/scratch"
	"github.com/chitonscan/chitonscan/internal/spool"
)

// Timings of the pipeline.
const (
	engineRetryEvery = 2 * time.Second
	engineRetryFor   = 60 * time.Second
	scratchWaitFor   = 60 * time.Second
	scratchMargin    = 64 << 20
	copyBuffer       = 64 << 10
)

// fetchWaits are the waits after the first and the second failed fetch.
var fetchWaits = []time.Duration{2 * time.Second, 5 * time.Second}

// Job is what the pipeline needs of a job.
type Job struct {
	Key         string // names the staging file
	ArtefactURL string
	Name        string // the component's name, the package of a finding
	Version     string
	Options     Options
	// Scope is the consumer's name: the verdict cache keeps one consumer's verdicts apart from
	// another's. Empty turns the cache off for this job.
	Scope string
	// OnHeaders is called once with the size from the response headers (-1 when
	// not given), before the body is read. An error from it ends the job and is
	// returned as it is: the worker uses it to defer a heavy job.
	OnHeaders func(size int64) error
	// OnThreshold is called once, when the size was not in the headers and the download has
	// passed CHITOND_HEAVY_THRESHOLD: from then on the job is a heavy one.
	OnThreshold func()
	// Handover is set on a worker that has a spool. The pipeline calls it once, when it has found that the artefact is an archive
	// above the largest file, with archives open: it hands the job to the unpackers and reports true, and the worker lets go of
	// the job at once and downloads nothing more. False means no unpacker is alive and the worker scans the archive itself.
	Handover func(ctx context.Context) (bool, error)
	// Hold is what an unpacker holds the job by: its id and the job's epoch, which every call to the ledger and the queue names.
	Hold queue.Hold
	// OnStaged is called once the artefact is on disk, when the job turns from fetching to scanning. A stopping
	// worker hands back a job that is still fetching at once, and lets one that is scanning carry on.
	OnStaged func()
	// Scratch is the job's reservation of the worker's scratch ledger. The pipeline sets it at the response headers,
	// before anything is downloaded, to the artefact's size (or the total size limit when the size is not stated) plus,
	// for an archive that may be unpacked, the minimum spool; lowers it once it knows what it staged; and the caller
	// closes it when the job ends. Nil means no accounting.
	Scratch *scratch.Reservation
	// Staged is an artefact the caller has already put on disk, as a direct scan does with the body of its request: the
	// pipeline fetches nothing, scans the file from step 3 onward, and deletes it when it is done.
	Staged *Staged
}

// Staged is a file already on disk, with its size and the SHA-256 the caller computed as it was written.
type Staged struct {
	Path   string
	Size   int64
	SHA256 string
}

// Pipeline runs jobs. It is safe for concurrent use.
type Pipeline struct {
	Cfg     config.Worker
	Engine  engine.Engine
	Fetcher fetch.Fetcher
	Metrics *obs.Metrics // optional
	Log     *slog.Logger // optional
	Cache   cache.Cache  // optional: the verdict cache
	// Spool and UQ are an unpacker's: the store its items go to and the queue calls it makes. Both nil on a worker.
	Spool spool.Store
	UQ    UnpackQueue
	// Waivers looks up exceptions for password-protected archives; nil, or Cfg.Waivers off, means none.
	Waivers WaiverStore

	// The following default to the real ones; tests replace them.
	Now       func() time.Time
	Sleep     func(ctx context.Context, d time.Duration) error
	FreeBytes func(dir string) (int64, error)
}

func (p *Pipeline) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

func (p *Pipeline) sleep(ctx context.Context, d time.Duration) error {
	if p.Sleep != nil {
		return p.Sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (p *Pipeline) free(dir string) (int64, error) {
	if p.FreeBytes != nil {
		return p.FreeBytes(dir)
	}
	return config.OSHost{}.FreeBytes(dir)
}

// run holds the state of one job.
type run struct {
	p    *Pipeline
	job  Job
	res  Result
	path string
	zstd bool
	// archive is set when the artefact is extracted and scanned entry by entry (FR-9).
	archive bool
	// hitPath is the in-archive path of a detection; noCache keeps a verdict out of the cache when
	// the staged file alone could not rebuild its findings.
	hitPath string
	noCache bool
	// rar is set when a RAR was not opened, because the operator has set no command for it: the artefact, or an entry of it, is
	// scanned over its compressed bytes, and is reported as not opened. someNested is set when a zip or a 7z inside the archive
	// could not be opened and was scanned as an ordinary entry.
	rar        bool
	someNested bool
	// exception is the exception for these exact bytes and this consumer, when there is a valid one (step 4a); accepted is
	// set when a password-protected archive was passed on under it.
	exception *queue.Waiver
	accepted  bool
	// src is set when the artefact is walked where it is, and not staged (see stream.go); lateDigest is the digest an
	// exception was looked up under, which the stream's own is compared with at its end.
	src        *source
	lateDigest string
	// passed is set once Job.OnThreshold has been called, which a second fetch attempt must not repeat.
	passed bool
	// abort is the error of Job.OnHeaders, which ends the job without a result.
	abort error
}

// Run runs the pipeline. A non-nil error means the job was cancelled for a
// reason other than its deadline (a lost lease or a shutdown) and nothing
// should be reported; the deadline passing is a Failed result with `scan timed out`.
func (p *Pipeline) Run(ctx context.Context, job Job) (Result, error) {
	r := &run{p: p, job: job, path: filepath.Join(p.Cfg.WorkDir, "job-"+job.Key)}
	if job.Staged != nil {
		r.path = job.Staged.Path
	}
	defer os.Remove(r.path)
	res := r.run(ctx)
	if r.abort != nil {
		return Result{}, r.abort
	}
	if ctx.Err() != nil {
		if !errors.Is(context.Cause(ctx), context.DeadlineExceeded) {
			return Result{}, context.Cause(ctx)
		}
		// A result that was complete before the deadline stands.
		if res.Body == "" || res.Outcome == Failed {
			res = r.fail(StageScan, ErrTimedOut)
		}
	}
	if p.Metrics != nil && res.Outcome == Failed {
		p.Metrics.Errors.WithLabelValues(res.Stage).Inc()
	}
	return res, nil
}

func (r *run) fail(stage, text string) Result {
	res := r.res
	res.Outcome, res.Stage, res.Err, res.Body = Failed, stage, text, FailedBody(text)
	return res
}

func (r *run) unsupported() Result {
	res := r.res
	res.Outcome, res.Body = Unsupported, UnsupportedBody()
	return res
}

func (r *run) run(ctx context.Context) Result {
	cfg := r.p.Cfg
	flags := os.O_RDWR | os.O_CREATE | os.O_TRUNC
	if r.job.Staged != nil {
		flags = os.O_RDWR // already written: not to be emptied
	}
	f, err := os.OpenFile(r.path, flags, 0o644)
	if err != nil {
		return r.fail(StageDisk, ErrNoScratch)
	}
	defer f.Close()
	// The engine runs as another user and must be able to read the file.
	if err := f.Chmod(0o644); err != nil {
		return r.fail(StageDisk, ErrNoScratch)
	}

	if st := r.job.Staged; st != nil {
		r.res.Size, r.res.SHA256 = st.Size, st.SHA256
	} else {
		t0 := r.p.now()
		res, ok := r.stage(ctx, f)
		r.res.FetchTime = r.p.now().Sub(t0)
		if !ok {
			return res
		}
		if r.src != nil {
			return r.runStreamed(ctx) // walked where it is: nothing was staged
		}
	}
	if m := r.p.Metrics; m != nil {
		m.ArtefactSize.Observe(float64(r.res.Size))
		m.FetchDuration.Observe(r.res.FetchTime.Seconds())
	}

	if r.job.OnStaged != nil {
		r.job.OnStaged()
	}
	r.lookupException(ctx)
	var head [sniffLen]byte
	n, _ := f.ReadAt(head[:], 0)
	kind := sniff(head[:n])
	// A RAR above the largest file with no command set is not opened, and says so. Bytes that are not a recognised archive are an
	// ordinary large file, and so is an archive when the job's archives option is skip.
	r.rar = kind == kindRar && !r.p.opens(kind) && r.res.Size > cfg.MaxFileBytes && r.archivesOpen()
	// Above the engine's largest file, an archive the extractor opens is walked entry by entry; so is zstd at any size, which the
	// engine cannot open.
	r.archive = r.p.opens(kind) && r.archivesOpen() && (r.res.Size > cfg.MaxFileBytes || kind == kindZstd)
	if res := r.job.Scratch; res != nil {
		_ = res.Set(r.res.Size) // what was staged is what is held
	}

	if res, ok := r.fromCache(ctx); ok {
		return res
	}

	t1 := r.p.now()
	var reply engine.Reply
	switch {
	case r.archive:
		r.res.Mode = ModeArchive
		reply, err = r.scanArchive(ctx, stagedSrc(f, kind, r.res.Size))
	case r.res.Size <= cfg.MaxFileBytes:
		r.res.Mode = ModeWhole
		reply, err = r.scanWhole(ctx, f)
	default:
		r.res.Mode = ModeChunked
		reply, err = r.scanChunks(ctx, f)
	}
	r.res.ScanTime = r.p.now().Sub(t1)
	if m := r.p.Metrics; m != nil {
		m.ScanDuration.Observe(r.res.ScanTime.Seconds())
	}
	if err != nil {
		return r.scanError(ctx, err)
	}
	return r.classify(ctx, reply)
}

// ErrEngineDown ends a job whose scan engine could not be reached for a minute. The worker hands the job back
// (it is not counted as an attempt), stops taking work and reports not ready until the engine answers.
var ErrEngineDown = errors.New("pipeline: the scan engine is unreachable")

// ErrScratchBusy ends a job whose scratch space the worker's ledger cannot cover yet, before anything was
// downloaded: the worker defers it, which is not a failure.
var ErrScratchBusy = errors.New("pipeline: the scratch ledger cannot cover the job yet")

// ErrHandedOver ends a job that a worker has handed to the unpackers: it holds nothing now and sends nothing.
var ErrHandedOver = errors.New("pipeline: the archive was handed to an unpacker")

// ErrQueueDown ends an archive whose queue went out of reach while it was unpacked.
var ErrQueueDown = errors.New("pipeline: the queue is out of reach")

var (
	errTooLarge    = errors.New("artefact is over the size limit")
	errChecksum    = errors.New("checksum mismatch")
	errNoScratch   = errors.New("no scratch space")
	errUnavailable = errors.New("engine unavailable")
)

// stage fetches the artefact into f. It reports false, with the result, when
// the job ends here.
func (r *run) stage(ctx context.Context, f *os.File) (Result, bool) {
	cfg := r.p.Cfg
	lastText := ErrFetchFailed
	for attempt := 1; attempt <= cfg.FetchAttempts; attempt++ {
		if attempt > 1 {
			if err := r.p.sleep(ctx, fetchWaits[min(attempt-2, len(fetchWaits)-1)]); err != nil {
				return Result{}, false
			}
		}
		art, err := r.p.Fetcher.Open(ctx, r.job.ArtefactURL)
		if err != nil {
			if errors.Is(err, netguard.ErrNotAllowed) {
				return r.fail(StageFetch, ErrAddress), false
			}
			lastText = ErrFetchFailed
			continue
		}
		switch {
		case art.Status != http.StatusOK:
			_ = art.Body.Close()
			lastText = fmt.Sprintf("artefact fetch: HTTP %d", art.Status)
			if art.Status >= 400 && art.Status < 500 {
				return r.fail(StageFetch, lastText), false // the token is the likely cause
			}
			continue
		case art.Size > cfg.MaxTotalBytes:
			_ = art.Body.Close()
			return r.unsupported(), false
		}
		if res, ok := r.reserve(art.Size); !ok {
			_ = art.Body.Close()
			return res, false
		}
		if h := r.job.OnHeaders; h != nil {
			if err := h(art.Size); err != nil {
				_ = art.Body.Close()
				r.abort = err // the caller decides what this means; it is not a scan failure
				return Result{}, false
			}
		}
		if art.Size >= 0 && r.mayStream(art.Size) {
			if src, ok := r.openSource(ctx, art); ok {
				r.src = src
				return Result{}, true
			}
			if r.abort != nil { // handed to an unpacker
				_ = art.Body.Close()
				return Result{}, false
			}
		}
		sum, n, err := r.copy(ctx, f, art)
		if errors.Is(err, errSwitchToStream) {
			return Result{}, true // the body now belongs to the walk
		}
		if errors.Is(err, errHandedOver) {
			_ = art.Body.Close()
			r.abort = ErrHandedOver
			return Result{}, false
		}
		_ = art.Body.Close()
		switch {
		case errors.Is(err, errTooLarge):
			r.res.Size = n
			return r.unsupported(), false
		case errors.Is(err, errNoScratch):
			return r.fail(StageDisk, ErrNoScratch), false
		case errors.Is(err, errChecksum):
			return r.fail(StageFetch, ErrChecksum), false
		case err != nil:
			lastText = ErrFetchFailed
			continue
		}
		if p := r.p.Metrics; p != nil {
			p.BytesFetched.Add(float64(n))
		}
		r.res.Size, r.res.SHA256 = n, sum
		return Result{}, true
	}
	return r.fail(StageFetch, lastText), false
}

// reserve sets the job's reservation of scratch space at the response headers: the artefact's size, or the total
// size limit when none was stated. It reports false, with the result when there is one, when the job ends here: busy is
// r.abort, never fits is a failure.
func (r *run) reserve(size int64) (Result, bool) {
	res := r.job.Scratch
	if res == nil {
		return Result{}, true
	}
	cfg := r.p.Cfg
	need := size
	if size < 0 {
		need = cfg.MaxTotalBytes
	}
	switch err := res.Set(need); {
	case errors.Is(err, scratch.ErrNever):
		return r.fail(StageDisk, ErrNoScratch), false
	case err != nil:
		r.abort = ErrScratchBusy
		return Result{}, false
	}
	return Result{}, true
}

// copy streams the body into f, computing SHA-256 and counting bytes. It
// starts the file afresh, so a retry after a dropped connection is clean.
func (r *run) copy(ctx context.Context, f *os.File, art *fetch.Artefact) (sum string, n int64, err error) {
	if err = f.Truncate(0); err != nil {
		return "", 0, err
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		return "", 0, err
	}
	h := sha256.New()
	buf := make([]byte, copyBuffer)
	limit := r.p.Cfg.MaxTotalBytes
	passed := r.passed || art.Size >= 0 || r.job.OnThreshold == nil // the size was stated, or already reported
	// An artefact whose size was not stated is staged as it arrives, up to the largest file. If the body ends within
	// it, it is an ordinary staged artefact, scanned whole. If it runs past, its format is recognised from what is staged:
	// a tar or a gzip is walked as a stream from here on, and anything else is staged on.
	undecided := art.Size < 0 && r.job.Staged == nil && r.archivesOpen()
	var head []byte
	for {
		m, rerr := art.Body.Read(buf)
		if m > 0 {
			if len(head) < sniffLen {
				head = append(head, buf[:min(m, sniffLen-len(head))]...)
			}
			n += int64(m)
			if n > limit {
				return "", n, errTooLarge
			}
			if !passed && n > r.p.Cfg.HeavyThreshold {
				passed, r.passed = true, true
				r.job.OnThreshold()
			}
			h.Write(buf[:m])
			if _, werr := f.Write(buf[:m]); werr != nil {
				if errors.Is(werr, syscall.ENOSPC) {
					return "", n, errNoScratch
				}
				return "", n, werr
			}
			if undecided && n > r.p.Cfg.MaxFileBytes {
				undecided = false
				k := sniff(head)
				if r.p.opens(k) && r.handOver(ctx) {
					return "", n, errHandedOver // what was staged is discarded: the unpacker reads the archive again from the start
				}
				if k == kindTar || k.compressed() || (k == kindRar && r.p.opens(k)) {
					r.src = r.streamFromStaged(f, n, h, art)
					return "", n, errSwitchToStream
				}
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return "", n, rerr
		}
		if ctx.Err() != nil {
			return "", n, ctx.Err()
		}
	}
	sum = hex.EncodeToString(h.Sum(nil))
	if art.Checksum != "" && art.Checksum != sum {
		return "", n, errChecksum
	}
	return sum, n, nil
}

// errHandedOver ends the staging of an artefact of unknown size that is an archive past the largest file, and was handed to an
// unpacker.
var errHandedOver = errors.New("pipeline: handed to an unpacker")

// errSwitchToStream ends the staging of an artefact of unknown size that turned out to be a tar or a gzip past the largest
// file: it is walked as a stream from here on, and the body is the walk's.
var errSwitchToStream = errors.New("pipeline: walk the rest as a stream")

// scanWhole scans a file within the whole-file limit: by path, or, in stream
// mode, as one chunk over the socket.
func (r *run) scanWhole(ctx context.Context, f *os.File) (engine.Reply, error) {
	if r.p.Cfg.ScanMode == config.ModeStream {
		return r.scanChunk(ctx, f, Chunk{0, r.res.Size})
	}
	return r.engineRetry(ctx, func() (engine.Reply, error) { return r.p.Engine.ScanPath(ctx, r.path) })
}

// scanChunks scans a file over the whole-file limit as overlapping chunks,
// one after another, stopping at the first that is infected or fails.
func (r *run) scanChunks(ctx context.Context, f *os.File) (engine.Reply, error) {
	cfg := r.p.Cfg
	ws := Chunks(r.res.Size, cfg.ChunkSize, cfg.ChunkOverlap)
	for _, w := range ws {
		reply, err := r.scanChunk(ctx, f, w)
		r.res.Chunks++
		if err != nil || reply.Kind != engine.Clean {
			return reply, err
		}
	}
	return engine.Reply{Kind: engine.Clean}, nil
}

// scanChunk sends one chunk as a view onto the staged file.
func (r *run) scanChunk(ctx context.Context, f *os.File, w Chunk) (engine.Reply, error) {
	if err := r.waitForRoom(ctx, w.End-w.Start); err != nil {
		return engine.Reply{}, err
	}
	reply, err := r.engineRetry(ctx, func() (engine.Reply, error) {
		return r.p.Engine.ScanStream(ctx, io.NewSectionReader(f, w.Start, w.End-w.Start))
	})
	if m := r.p.Metrics; m != nil && err == nil {
		m.ChunksScanned.Inc()
	}
	return reply, err
}

// waitForRoom waits, for up to 60 seconds, until the engine's temporary
// volume has room for a chunk and 64 MiB over, which another scan may release.
// With no volume configured it does not check.
func (r *run) waitForRoom(ctx context.Context, size int64) error {
	dir := r.p.Cfg.EngineTmpDir
	if dir == "" {
		return nil
	}
	deadline := r.p.now().Add(scratchWaitFor)
	for {
		free, err := r.p.free(dir)
		if err == nil && free >= size+scratchMargin {
			return nil
		}
		if !r.p.now().Before(deadline) {
			return errNoScratch
		}
		if err := r.p.sleep(ctx, time.Second); err != nil {
			return err
		}
	}
}

// engineRetry retries a call that failed to reach the engine every 2 seconds
// for up to 60 seconds in all. A reply from the engine, whatever it says, is
// not retried: the same file would give the same answer.
func (r *run) engineRetry(ctx context.Context, call func() (engine.Reply, error)) (engine.Reply, error) {
	start := r.p.now()
	for {
		reply, err := call()
		if err == nil || ctx.Err() != nil {
			return reply, err
		}
		if r.p.now().Sub(start) >= engineRetryFor {
			return engine.Reply{}, errUnavailable
		}
		if err := r.p.sleep(ctx, engineRetryEvery); err != nil {
			return engine.Reply{}, err
		}
	}
}

func (r *run) scanError(ctx context.Context, err error) Result {
	switch {
	case ctx.Err() != nil:
		return r.fail(StageScan, ErrTimedOut) // Run replaces this when the cause is not the deadline
	case errors.Is(err, errNoScratch):
		return r.fail(StageDisk, ErrNoScratch)
	case errors.Is(err, errBundleFail):
		return r.fail(StageScan, ErrScanFailed)
	case errors.Is(err, errQueue), errors.Is(err, errNotHeld):
		r.abort = ErrQueueDown // the job is left as it is: its lease, and the reaper, decide
		return Result{}
	default:
		// The engine could not be reached for a minute. That is not the job's fault, so it is not a result:
		// the worker hands the job back and stops taking work until the engine answers.
		r.abort = ErrEngineDown
		return Result{}
	}
}

// classify turns the engine's reply into the outcome and the exact body.
func (r *run) classify(ctx context.Context, reply engine.Reply) Result {
	cfg := r.p.Cfg
	res := r.res
	if reply.Kind == engine.Error {
		return r.fail(StageScan, ErrScanFailed)
	}
	var ver engine.Version
	if r.p.Engine != nil { // an unpacker has no engine, and leaves the field out
		var err error
		ver, err = r.p.Engine.Version(ctx)
		if err != nil && ctx.Err() == nil {
			// The scan finished; a version that cannot be read leaves the field out.
			ver = engine.Version{}
		}
	}
	if ver.Engine != "" {
		res.Scanner = ver.Scanner()
	}
	pkg := r.job.Name
	if reply.Kind == engine.Found && r.exception != nil {
		if _, enc := engine.Encrypted(reply.Signature); enc {
			// The engine reported the whole archive, and an approver has accepted these bytes: nothing else of it is claimed.
			r.accepted = true
			reply = engine.Reply{Kind: engine.Clean}
		}
	}
	switch {
	case reply.Kind == engine.Found:
		if _, enc := engine.Encrypted(reply.Signature); enc {
			// A password-protected archive cannot be inspected: it is refused, never reported as malware,
			// and never cached. The finding is critical whatever the limit policy says.
			res.Outcome = Rejected
			res.RejectedEntry = r.hitPath
			if r.hitPath != "" {
				pkg = r.hitPath
			}
			res.Body = rejectedBody(pkg, r.job.Version, res.Scanner)
			return res
		}
		if lim, ok := engine.Limit(reply.Signature); ok {
			res.Outcome, res.Signature = Limit, lim
			policy := r.job.Options.OnLimit
			if policy == "" {
				policy = cfg.OnLimit
			}
			var fs []finding
			if sev := limitSeverity(policy); sev != "" {
				fs = append(fs, finding{"ChitonScan.ScanLimitExceeded", sev, pkg, r.job.Version, "Scan incomplete: " + lim + " exceeded"})
			}
			res.Body = findingsJSON(fs, res.Scanner)
			return res
		}
		res.Outcome, res.Signature = Infected, reply.Signature
		if r.hitPath != "" {
			pkg = r.hitPath // the entry inside the archive
		}
		res.Body = findingsJSON([]finding{{reply.Signature, "critical", pkg, r.job.Version, "Malware detected: " + reply.Signature}}, res.Scanner)
	default:
		res.Outcome = Clean
		res.Body = findingsJSON(r.notOpened(), res.Scanner)
		if r.accepted && r.exception != nil {
			// Accepted without inspection: clean, with one finding that says so and names the exception. It replaces
			// the not-opened finding, and is never cached.
			sev := acceptedSeverity(cfg.OnNotOpened)
			pk := r.job.Name
			if r.hitPath != "" {
				pk = r.hitPath
			}
			res.Body = findingsJSON([]finding{{AcceptedID, sev, pk, r.job.Version, "Accepted without inspection: password-protected archive (exception " + r.exception.Ref + ")"}}, res.Scanner)
			res.Accepted = &Acceptance{Ref: r.exception.Ref, By: r.exception.By}
			return res
		}
	}
	// A clean or infected scan that ran to the end can be reused by a later job. A digest that was never learnt, as
	// when a streamed walk stopped early, has nothing to be kept under.
	if r.noCache || res.SHA256 == "" {
		return res
	}
	res.Verdict = &Verdict{SHA256: res.SHA256, Outcome: res.Outcome, Signature: res.Signature, SigVersion: ver.Signature, At: r.p.now(), Scope: r.job.Scope, Profile: r.profile()}
	return res
}
