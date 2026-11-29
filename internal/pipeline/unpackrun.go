package pipeline

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/chitonscan/chitonscan/internal/engine"
	"github.com/chitonscan/chitonscan/internal/fetch"
	"github.com/chitonscan/chitonscan/internal/netguard"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/spool"
)

// RunUnpack is what an unpacker does to an archive that a worker handed over: it fetches the archive afresh, reads it, writes its
// entries to the spool and queues a bundle job for each, waits for every bundle to have a result, and builds the verdict. It never
// scans: it has no engine. As Run, a non-nil error means the job is not to be reported (a lost lease, a shutdown, a spool or a queue
// out of reach); the deadline passing is a failed result.
func (p *Pipeline) RunUnpack(ctx context.Context, job Job) (Result, error) {
	r := &run{p: p, job: job}
	res := r.unpack(ctx)
	if r.abort != nil {
		return Result{}, r.abort
	}
	if ctx.Err() != nil {
		if !errors.Is(context.Cause(ctx), context.DeadlineExceeded) {
			return Result{}, context.Cause(ctx)
		}
		if res.Body == "" || res.Outcome == Failed {
			res = r.fail(StageScan, ErrTimedOut)
		}
	}
	if p.Metrics != nil && res.Outcome == Failed {
		p.Metrics.Errors.WithLabelValues(res.Stage).Inc()
	}
	return res, nil
}

// open fetches the archive, as a staged artefact is fetched: with the fetch attempts, and the same refusals. It reports false,
// with the result when there is one, when the job ends here.
func (r *run) open(ctx context.Context) (*fetch.Artefact, Result, bool) {
	cfg := r.p.Cfg
	lastText := ErrFetchFailed
	for attempt := 1; attempt <= cfg.FetchAttempts; attempt++ {
		if attempt > 1 {
			if err := r.p.sleep(ctx, fetchWaits[min(attempt-2, len(fetchWaits)-1)]); err != nil {
				return nil, Result{}, false
			}
		}
		art, err := r.p.Fetcher.Open(ctx, r.job.ArtefactURL)
		if err != nil {
			if errors.Is(err, netguard.ErrNotAllowed) {
				return nil, r.fail(StageFetch, ErrAddress), false
			}
			lastText = ErrFetchFailed
			continue
		}
		switch {
		case art.Status != http.StatusOK:
			_ = art.Body.Close()
			lastText = fmt.Sprintf("artefact fetch: HTTP %d", art.Status)
			if art.Status >= 400 && art.Status < 500 {
				return nil, r.fail(StageFetch, lastText), false
			}
			continue
		case art.Size > cfg.MaxTotalBytes:
			_ = art.Body.Close()
			return nil, r.unsupported(), false
		}
		return art, Result{}, true
	}
	return nil, r.fail(StageFetch, lastText), false
}

func (r *run) unpack(ctx context.Context) Result {
	p, cfg := r.p, r.p.Cfg
	if p.Spool == nil || p.UQ == nil {
		return r.fail(StageScan, ErrScanFailed)
	}
	art, res, ok := r.open(ctx)
	if !ok {
		return res
	}
	defer art.Body.Close()
	br := bufio.NewReaderSize(art.Body, sniffLen)
	head, _ := br.Peek(sniffLen)
	kind := sniff(head)
	if !p.opens(kind) || !r.archivesOpen() {
		// It was an archive when a worker looked, and is not now: it cannot be scanned from here.
		return r.fail(StageFetch, ErrFetchFailed)
	}
	// An archive is staged in the spool, as one item, when it needs random access (a zip) or when its digest must be known before the
	// walk, for an exception to be looked up (exceptions on). Otherwise it is read as it streams in, and its digest is known at the end.
	stage := kind.randomAccess() || (cfg.Waivers && p.Waivers != nil && r.job.Scope != "")
	staged := int64(0)
	if stage {
		staged = art.Size
		if staged < 0 {
			staged = cfg.MaxFileBytes
		}
	}

	key := queue.JobKey(r.job.Key)
	hold := r.job.Hold
	min := cfg.SpoolMin()
	got, err := p.UQ.SpoolReserve(ctx, hold, key, min+staged)
	switch {
	case err != nil:
		r.abort = ErrQueueDown
		return Result{}
	case !got:
		r.abort = ErrSpoolBusy // the archive waits: nothing was downloaded
		return Result{}
	}
	w := &walker{r: r, cfg: cfg}
	u := &unpacker{w: w, p: p, q: p.UQ, store: p.Spool, hold: hold, key: key, prefix: spool.Prefix(r.job.Key, hold.Epoch),
		min: min, staged: staged, open: map[int]*item{}, winEntry: map[int]entryRef{}}
	w.u = u
	defer w.release()
	defer func() {
		// Whatever the end, the archive's items are deleted, and its reservation given back.
		u.cleanup()
		dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		u.deleteAll(dctx)
		_, _ = p.UQ.SpoolFree(dctx, &hold, key)
	}()
	// Items of earlier epochs of this archive are removed before the walk starts.
	u.removeEarlierEpochs(ctx)

	var src walkSrc
	var stream *srcReader
	if stage {
		size, sum, serr := r.stageArchive(ctx, u, br, art)
		if serr != nil {
			return r.unpackErr(ctx, serr)
		}
		r.res.Size, r.res.SHA256 = size, sum
		if art.Checksum != "" && art.Checksum != sum {
			return r.fail(StageFetch, ErrChecksum)
		}
		r.lookupException(ctx)
		w.excepted = r.exception != nil
		u.excepted = w.excepted
		r.archive = true
		if res, ok := r.fromCache(ctx); ok {
			return res
		}
		ra := newSpoolReaderAt(ctx, p.Spool, u.prefix+"a", size)
		src = walkSrc{kind: kind, ra: ra, size: size, rd: io.NewSectionReader(ra, 0, size), packed: func() int64 { return size }}
	} else {
		stream = newSrcReader(br, cfg.MaxTotalBytes)
		src = walkSrc{kind: kind, rd: stream, packed: stream.bytes}
	}
	r.archive = true
	r.res.Mode = ModeArchive
	t1 := p.now()
	reply, err := r.walkUnpacked(ctx, u, src)
	r.res.ScanTime = p.now().Sub(t1)
	if m := p.Metrics; m != nil {
		m.ScanDuration.Observe(r.res.ScanTime.Seconds())
	}
	if stream != nil {
		_, isLimit := engine.Limit(reply.Signature)
		decisive := err == nil && reply.Kind == engine.Found && !isLimit
		if err == nil && reply.Kind != engine.Found && stream.failure() == nil {
			stream.drain() // the digest is of the whole artefact
		}
		r.res.Size = stream.bytes()
		if m := p.Metrics; m != nil {
			m.BytesFetched.Add(float64(r.res.Size))
			m.ArtefactSize.Observe(float64(r.res.Size))
		}
		switch f := stream.failure(); {
		case errors.Is(f, errTooLarge):
			return r.unsupported()
		case f != nil && ctx.Err() == nil && !decisive:
			r.abort = ErrStreamBroke
			return Result{}
		}
		if stream.eof {
			sum := stream.sum()
			if art.Checksum != "" && art.Checksum != sum {
				return r.fail(StageFetch, ErrChecksum) // nothing is stored
			}
			r.res.SHA256 = sum
		}
		if r.res.SHA256 == "" {
			r.noCache = true
		}
	}
	if err != nil {
		return r.unpackErr(ctx, err)
	}
	return r.classify(ctx, reply)
}

// unpackErr is what a walk's failure means: the spool or the queue out of reach, which the worker acts on, the job ending, or a result.
func (r *run) unpackErr(ctx context.Context, err error) Result {
	switch {
	case ctx.Err() != nil:
		return r.fail(StageScan, ErrTimedOut) // RunUnpack replaces this when the cause is not the deadline
	case errors.Is(err, errSpool):
		r.abort = ErrSpoolDown
	case errors.Is(err, errQueue), errors.Is(err, errNotHeld):
		r.abort = ErrQueueDown // the job is left as it is: its lease, and the reaper, decide
	case errors.Is(err, errBundleFail):
		return r.fail(StageScan, ErrScanFailed)
	case errors.Is(err, errNoScratch):
		return r.fail(StageDisk, ErrNoScratch)
	default:
		r.abort = ErrQueueDown
	}
	return Result{}
}

// stageArchive writes the archive to the spool as the item `a`, hashing it, so that its digest is known and it can be read by ranges.
// The room for it was reserved before the first byte was sent; an archive that turns out larger than what was reserved takes more
// of the ledger once, and fails if there is none, since nothing could free it.
func (r *run) stageArchive(ctx context.Context, u *unpacker, rd io.Reader, art *fetch.Artefact) (int64, string, error) {
	cfg := r.p.Cfg
	sw, err := u.store.Put(ctx, u.prefix+"a")
	if err != nil {
		return 0, "", fmt.Errorf("%w: %v", errSpool, err)
	}
	h := sha256.New()
	var n int64
	buf := make([]byte, copyBuffer)
	for {
		m, rerr := rd.Read(buf)
		if m > 0 {
			n += int64(m)
			if n > cfg.MaxTotalBytes {
				sw.Abort()
				return n, "", errTooLarge
			}
			if n > u.staged {
				// More than was reserved (the size was not stated): ask for the difference, in steps, once.
				step := (n - u.staged + growStep - 1) / growStep * growStep
				ok, gerr := u.q.SpoolGrow(ctx, u.hold, u.key, step)
				if gerr != nil {
					sw.Abort()
					return n, "", errQueue
				}
				if !ok {
					sw.Abort()
					return n, "", errNoScratch
				}
				u.staged += step
			}
			h.Write(buf[:m])
			if _, werr := sw.Write(buf[:m]); werr != nil {
				sw.Abort()
				return n, "", fmt.Errorf("%w: %v", errSpool, werr)
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			sw.Abort()
			return n, "", ErrStreamBroke
		}
		if ctx.Err() != nil {
			sw.Abort()
			return n, "", ctx.Err()
		}
	}
	if _, err := sw.Commit(ctx); err != nil {
		return n, "", fmt.Errorf("%w: %v", errSpool, err)
	}
	if m := r.p.Metrics; m != nil {
		m.BytesFetched.Add(float64(n))
		m.ArtefactSize.Observe(float64(n))
	}
	_ = art
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

// deleteAll removes every item under the archive's prefix, whatever the unpacker knows of them.
func (u *unpacker) deleteAll(ctx context.Context) {
	items, err := u.store.List(ctx, u.prefix)
	if err != nil || len(items) == 0 {
		return
	}
	names := make([]string, len(items))
	for i, it := range items {
		names[i] = it.Name
	}
	_ = u.store.Delete(ctx, names...)
}

// removeEarlierEpochs removes the items an earlier epoch of this archive left, and aborts its writes.
func (u *unpacker) removeEarlierEpochs(ctx context.Context) {
	base := string(u.key) + "/"
	items, _ := u.store.List(ctx, base)
	var names []string
	for _, it := range items {
		if !strings.HasPrefix(it.Name, u.prefix) {
			names = append(names, it.Name)
		}
	}
	if len(names) > 0 {
		_ = u.store.Delete(ctx, names...)
	}
	if incs, err := u.store.ListIncomplete(ctx, base); err == nil {
		for _, in := range incs {
			if !strings.HasPrefix(in.Name, u.prefix) {
				_ = u.store.Abort(ctx, in)
			}
		}
	}
}

// walkUnpacked walks the archive, writes its entries to the spool, and waits for the bundles' results. The reply is Clean, a
// detection with the entry's path in r.hitPath, or a limit.
func (r *run) walkUnpacked(ctx context.Context, u *unpacker, src walkSrc) (engine.Reply, error) {
	w := u.w
	h, err := src.walk(ctx, w, r.job.Name)
	r.res.Chunks = w.chunks
	if w.rar {
		r.rar = true
	}

	var (
		own  = &queue.BundleResult{Outcome: queue.OutcomeClean, NotOpened: u.reasons()}
		stop bool
		le   limitErr
		re   rejectErr
	)
	switch {
	case errors.As(err, &re):
		// A password-protected archive: nothing in it was expanded, and nothing more is queued.
		u.foundEntry, u.foundPath = u.entry, re.path
		own = &queue.BundleResult{Outcome: queue.OutcomeRejected, Entry: u.entry, Name: engine.EncryptedPrefix + ".Zip", NotOpened: u.reasons()}
		stop = true
	case errors.As(err, &le):
		own = &queue.BundleResult{Outcome: queue.OutcomeLimit, Entry: u.entry, Name: le.name, NotOpened: u.reasons()}
		stop = true
	case errors.Is(err, errStopped):
		stop = true
	case err != nil:
		return engine.Reply{}, err
	case h != nil:
		// The unpacker does not scan, so a walk never ends in a detection of its own.
		return engine.Reply{}, errBundleFail
	}
	if err == nil {
		if cerr := u.closeCur(ctx); cerr != nil && !errors.Is(cerr, errStopped) {
			return engine.Reply{}, cerr
		}
	}
	agg, ok, serr := u.q.UnpackState(ctx, u.hold, u.key, true, stop, own)
	if serr != nil {
		return engine.Reply{}, errQueue
	}
	if !ok {
		return engine.Reply{}, errNotHeld
	}
	u.learn(agg)
	for !agg.Stop && agg.Done < agg.Queued {
		if err := u.sleep(ctx); err != nil {
			return engine.Reply{}, err
		}
		if err := u.poll(ctx); err != nil && !errors.Is(err, errStopped) {
			return engine.Reply{}, err
		}
		agg = u.agg
	}
	// The aggregate is final: the walk is over and no bundle is outstanding, or the scan has stopped.
	for _, reason := range agg.NotOpened {
		switch reason {
		case "rar":
			r.rar = true
		case "archives":
			r.someNested = true
		case "encrypted": // an archive among the entries that the engine reported, accepted on record
			r.accepted = true
		}
	}
	if w.encrypted {
		r.accepted, r.hitPath = true, w.encPath
	}
	if r.accepted {
		r.noCache = true
	}
	// What a later job would see from the artefact alone cannot rebuild these findings.
	r.noCache = r.noCache || r.someNested || r.rar || agg.First.Outcome == queue.OutcomeInfected || agg.First.Outcome == queue.OutcomeLimit

	switch agg.First.Outcome {
	case queue.OutcomeInfected, queue.OutcomeRejected:
		r.hitPath = u.pathOf(agg.First.Entry)
		return engine.Reply{Kind: engine.Found, Signature: agg.First.Name}, nil
	case queue.OutcomeLimit:
		return limitReply(agg.First.Name), nil
	case queue.OutcomeFailed:
		return engine.Reply{}, errBundleFail
	}
	if w.unread {
		return limitReply(limFormat), nil
	}
	return engine.Reply{Kind: engine.Clean}, nil
}
