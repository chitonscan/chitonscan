package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"time"

	"github.com/chitonscan/chitonscan/internal/engine"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/spool"
)

// The walk of an archive that is fanned out, and the finish of one whose bundles are all done. The worker that takes an archive
// above the largest file takes one of the places for archives fanned out at once (fanout), walks it into the spool, queuing a
// bundle job for each bundle, and lets it go (walked). It never waits for a bundle. Whichever piece of work ends last queues the
// archive to be finished, and the worker that takes it builds the result from the aggregate (Finish).

// fanEligible is whether this archive may be fanned out: the worker has a spool that answers, the job is a webhook job, and
// archives are open.
func (r *run) fanEligible() bool {
	return r.job.Fan && r.p.Spool != nil && r.p.FQ != nil && r.job.Staged == nil && r.archivesOpen()
}

// startFan takes a place for the archive among those fanned out, or keeps the one an earlier attempt took. False means the job
// ends here: none is free (the worker defers it), or the queue failed; r.abort says which.
func (r *run) startFan(ctx context.Context, afresh bool) bool {
	st, err := r.p.FQ.Fanout(ctx, r.job.Hold, queue.JobKey(r.job.Key), r.p.Cfg.FanoutMax, afresh)
	switch {
	case err != nil:
		r.abort = ErrQueueDown
		return false
	case st.Status == queue.FanBusy:
		r.abort = ErrSpoolBusy
		return false
	}
	r.fan = &st
	return true
}

// fanRun walks an archive into the spool and lets it go. The result is only ever a failure that ends the archive at once (a
// checksum that does not match, a size over the limit, the deadline): otherwise r.abort is ErrFanned, or says why the job is
// handed back or left to its lease.
func (r *run) fanRun(ctx context.Context, src walkSrc, pos position) Result {
	r.archive = true
	r.res.Mode = ModeArchive
	for again := false; ; again = true {
		res, afresh := r.fanOnce(ctx, src, pos)
		if !afresh {
			return res
		}
		// The archive is not what the lost walk read: its bundles may not belong to it. Start a new generation, whose old bundles
		// are dropped at their next take, and delete their items.
		if m := r.p.Metrics; m != nil {
			m.WalksResumed.WithLabelValues("afresh").Inc()
		}
		if !r.startFan(ctx, true) {
			return Result{}
		}
		r.dropItems(ctx)
		if !src.kind.randomAccess() || again {
			// What was read of a stream has gone by: the archive is handed back, and the next walk reads it from the start.
			r.abort = ErrStreamBroke
			return Result{}
		}
	}
}

// fanOnce is one walk of the archive. afresh is true when a resumed walk found the archive different from what the lost one read.
func (r *run) fanOnce(ctx context.Context, src walkSrc, pos position) (res Result, afresh bool) {
	p := r.p
	st := r.fan
	key := queue.JobKey(r.job.Key)
	gen := st.Agg.Gen
	u := &fanner{p: p, q: p.FQ, store: p.Spool, hold: r.job.Hold, key: key, gen: gen, prefix: spool.Prefix(r.job.Key, gen), pos: pos}
	if st.Status == queue.FanFresh {
		r.dropItems(ctx) // what an earlier generation left
	} else if st.Agg.Queued > 0 {
		u.queued, u.resumeAt, u.resumeSHA = int(st.Agg.Queued), st.Agg.ResumeAt, st.Agg.ResumeSHA
		if m := p.Metrics; m != nil {
			m.WalksResumed.WithLabelValues("resumed").Inc()
		}
		if src.kind.randomAccess() {
			// Staged whole: the check is of the whole archive, before anything is walked.
			if u.check() != nil {
				return Result{}, true
			}
		}
	}
	w := &walker{r: r, cfg: p.Cfg, u: u}
	u.w = w
	defer w.release()
	defer u.cleanup()

	t1 := p.now()
	// A detection or a rejection that stops the archive decides its outcome, whatever else the archive holds: there is nothing more to
	// queue, and nothing to check.
	stopped := st.Agg.Stop
	detected := stopped
	var err error
	if !stopped {
		_, err = src.walk(ctx, w, r.job.Name) // the fanner sends nothing to the engine, so a walk never ends in a hit
	}
	r.res.Chunks = w.chunks
	if ctx.Err() != nil {
		return r.fanEnded(ctx), false
	}
	own := &queue.BundleResult{Outcome: queue.OutcomeClean}
	var (
		le limitErr
		re rejectErr
	)
	switch {
	case errors.Is(err, errAfresh):
		return Result{}, true
	case errors.As(err, &re):
		// A password-protected archive: nothing in it was expanded, and nothing more is queued. Its path is written beside the
		// bundles, never into the queue.
		own = &queue.BundleResult{Outcome: queue.OutcomeRejected, Entry: u.entry, Name: engine.EncryptedPrefix + ".Zip"}
		if perr := u.writePaths(ctx, u.prefix+ownPaths, map[string]string{"e" + strconv.Itoa(u.entry): re.path}); perr != nil {
			return r.fanErr(ctx, perr), false
		}
		stopped = true
	case errors.As(err, &le):
		own = &queue.BundleResult{Outcome: queue.OutcomeLimit, Entry: u.entry, Name: le.name}
		stopped = true
	case errors.Is(err, errStopped):
		stopped, detected = true, true
	case err != nil:
		return r.fanErr(ctx, err), false
	}
	if err == nil && !stopped {
		switch cerr := u.closeCur(ctx); {
		case errors.Is(cerr, errAfresh):
			return Result{}, true
		case errors.Is(cerr, errStopped):
			stopped, detected = true, true
		case cerr != nil:
			return r.fanErr(ctx, cerr), false
		}
		if w.unread {
			own = &queue.BundleResult{Outcome: queue.OutcomeLimit, Entry: u.entry, Name: limFormat}
		}
	}
	own.NotOpened = u.reasons()
	r.res.ScanTime = p.now().Sub(t1)
	if m := p.Metrics; m != nil {
		m.ScanDuration.Observe(r.res.ScanTime.Seconds())
	}

	// What was read. A read that failed is the network's, not the archive's, and the next walk resumes this one.
	sha, size := r.res.SHA256, r.res.Size
	if rd, ok := pos.(*srcReader); ok {
		if !stopped && rd.failure() == nil {
			rd.drain() // the digest is of the whole artefact
		}
		size = rd.bytes()
		r.res.Size = size
		if m := p.Metrics; m != nil {
			m.BytesFetched.Add(float64(size))
			m.ArtefactSize.Observe(float64(size))
		}
		switch f := rd.failure(); {
		case errors.Is(f, errTooLarge):
			r.dropItems(ctx)
			return r.unsupported(), false
		case f != nil && own.Outcome != queue.OutcomeRejected:
			r.abort = ErrStreamBroke
			return Result{}, false
		}
		sha = ""
		if rd.eof {
			sum := rd.sum()
			if r.src != nil && r.src.checksum != "" && r.src.checksum != sum {
				r.dropItems(ctx)
				return r.fail(StageFetch, ErrChecksum), false
			}
			sha = sum
		}
	}
	// A resumed walk must have read the same archive as far as the lost one queued, and formed as many bundles from it.
	if u.queued > 0 && !u.verified && !detected {
		if !pos.verify(u.resumeAt, u.resumeSHA) {
			return Result{}, true
		}
		u.verified = true
	}
	if !stopped && u.next < u.queued {
		return Result{}, true
	}
	if stopped {
		sha = "" // the walk did not read the whole archive: its digest is not the archive's
	}

	status, werr := p.FQ.Walked(ctx, r.job.Hold, key, gen, sha, size, own)
	switch {
	case werr != nil, status == queue.WalkedNotHeld:
		r.abort = ErrQueueDown // the lease, and the reaper, decide
	default:
		r.abort = ErrFanned
	}
	return Result{}, false
}

// fanEnded is a walk whose context ended. At the deadline the archive fails, and its items are deleted; otherwise (a lost lease,
// a stop) nothing is reported, and its bundles stand for the next walk to resume from.
func (r *run) fanEnded(ctx context.Context) Result {
	if errors.Is(context.Cause(ctx), context.DeadlineExceeded) {
		r.dropItems(ctx)
		return r.fail(StageScan, ErrTimedOut)
	}
	return Result{}
}

// fanErr is what a walk's failure means: the spool or the queue out of reach, which the worker acts on, or a failed result.
func (r *run) fanErr(ctx context.Context, err error) Result {
	switch {
	case ctx.Err() != nil:
		return r.fanEnded(ctx)
	case errors.Is(err, errSpool):
		r.abort = ErrSpoolDown
	case errors.Is(err, errQueue), errors.Is(err, errNotHeld):
		r.abort = ErrQueueDown // the job is left as it is: its lease, and the reaper, decide
	case errors.Is(err, errNoScratch):
		r.dropItems(ctx)
		return r.fail(StageDisk, ErrNoScratch)
	default:
		r.dropItems(ctx)
		return r.fail(StageScan, ErrScanFailed)
	}
	return Result{}
}

// dropItems deletes every item of the archive, of every generation.
func (r *run) dropItems(ctx context.Context) {
	r.p.DeleteItems(ctx, r.job.Key)
}

// DeleteItems deletes every item the archive's walks wrote to the spool, of every generation. The worker that finishes the
// archive calls it once the callback has been delivered; a failure leaves them to the spool's own expiry.
func (p *Pipeline) DeleteItems(ctx context.Context, key string) {
	if p.Spool == nil {
		return
	}
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	items, err := p.Spool.List(dctx, key+"/")
	if err != nil || len(items) == 0 {
		return
	}
	names := make([]string, len(items))
	for i, it := range items {
		names[i] = it.Name
	}
	_ = p.Spool.Delete(dctx, names...)
}

// Finish builds the result of an archive that was fanned out, from its aggregate, once the walk is over and every bundle is done.
// The worker that takes the archive from the bundle stream calls it in place of Run, and then reports and delivers the result as
// any other. The path of a finding's entry is read from the paths item the walk wrote beside its bundle.
func (p *Pipeline) Finish(ctx context.Context, job Job, agg queue.Aggregate) Result {
	r := &run{p: p, job: job, archive: true}
	r.res.Mode = ModeArchive
	r.res.Size, r.res.SHA256 = agg.Size, agg.SHA
	for _, reason := range agg.NotOpened {
		switch reason {
		case "rar":
			r.rar = true
		case "archives":
			r.someNested = true
		}
	}
	// What a later job would see from the artefact alone cannot rebuild these findings.
	r.noCache = r.someNested || r.rar || agg.First.Outcome == queue.OutcomeInfected || agg.First.Outcome == queue.OutcomeLimit
	var reply engine.Reply
	switch agg.First.Outcome {
	case queue.OutcomeInfected, queue.OutcomeRejected:
		r.hitPath = r.pathOf(ctx, agg)
		reply = engine.Reply{Kind: engine.Found, Signature: agg.First.Name}
	case queue.OutcomeLimit:
		reply = limitReply(agg.First.Name)
	case queue.OutcomeFailed:
		return r.fail(StageScan, ErrScanFailed)
	default:
		reply = engine.Reply{Kind: engine.Clean}
	}
	return r.classify(ctx, reply)
}

// pathOf is the in-archive path of the entry the aggregate's best result names, from the paths item beside its bundle, or the
// walk's own. It is empty when the item cannot be read: the finding then names the package.
func (r *run) pathOf(ctx context.Context, agg queue.Aggregate) string {
	if r.p.Spool == nil {
		return ""
	}
	name := spool.Prefix(r.job.Key, agg.Gen) + ownPaths
	if agg.First.Seq >= 0 {
		name = spool.Prefix(r.job.Key, agg.Gen) + strconv.FormatInt(agg.First.Seq, 10) + pathsSuffix
	}
	rc, err := r.p.Spool.Get(ctx, name)
	if err != nil {
		return ""
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, 64<<20))
	if err != nil {
		return ""
	}
	var paths map[string]string
	if json.Unmarshal(b, &paths) != nil {
		return ""
	}
	if agg.First.Entry < 0 { // a chunk: its item holds the one entry it is part of
		for _, path := range paths {
			return path
		}
		return ""
	}
	return paths["e"+strconv.Itoa(agg.First.Entry)]
}
