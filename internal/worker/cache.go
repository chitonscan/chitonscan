package worker

import (
	"context"
	"errors"
	"maps"

	"github.com/chitonscan/chitonscan/internal/cache"
	"github.com/chitonscan/chitonscan/internal/obs"
	"github.com/chitonscan/chitonscan/internal/pipeline"
	"github.com/chitonscan/chitonscan/internal/queue"
)

// Cache is cache.
type Cache interface {
	Get(ctx context.Context, sha256, profile string) (*cache.Verdict, error)
	Put(ctx context.Context, sha256, profile string, v cache.Verdict) error
}

// Inspector is the inspector: whether it answers, and its tools' versions, for the scan profile.
type Inspector interface {
	Pinger
	Versions() map[string]string
}

// Loaded is the version of the administrators' lists that clamd has loaded, as it last named it.
type Loaded interface{ Loaded() int64 }

// profile is the scan profile of this worker now: from its settings, the signatures and engine it has loaded, the
// versions of its tools and the RAR command's. A command that cannot say its version is "unavailable", so that the
// worker still scans, under a profile that no other has.
func (w *Worker) profile(ctx context.Context) string {
	tools := maps.Clone(w.Inspector.Versions())
	if tools == nil {
		tools = map[string]string{}
	}
	tools["rar"] = w.Pipeline.RARVersion(ctx)
	v := w.Signatures.Version()
	var blocklistVersion int64
	if w.Blocklists != nil {
		blocklistVersion = w.Blocklists.Loaded()
	}
	return pipeline.Profile(w.Config().Settings, obs.Version(), v.Engine, v.Signature, blocklistVersion, tools)
}

// meetProfile is a task's check of the scan's profile against its own, which it makes at its start and at its end: a
// scan whose tasks ran under different profiles is not cached, so a verdict is never returned for another profile.
// A job with no profile yet is a scan that Prepare has not reached, which does not happen to a scan that is scanned.
func (w *Worker) meetProfile(ctx context.Context, job *queue.Job) error {
	if p := w.profile(ctx); p != job.Profile {
		return w.noCache(ctx, job)
	}
	return nil
}

// noCache marks the scan's verdict as one that is not cached.
func (w *Worker) noCache(ctx context.Context, job *queue.Job) error {
	if job.NoCache {
		return nil
	}
	if err := w.Queue.SetNoCache(ctx, job.ID); err != nil {
		return w.fromQueue(ctx, err)
	}
	job.NoCache = true
	return nil
}

// fromCache completes a scan with the verdict the cache had: what it found is kept as the checks' own, the detected
// type goes to the job record, and the scan is decided. done is false when the cache did not have one for this
// artefact, or the scan is blocked, or the cache is not in use.
func (w *Worker) fromCache(ctx context.Context, job *queue.Job) (done bool, err error) {
	// Content with anything corrected is scanned every time, and its verdict is not kept.
	if w.Cache == nil || job.SHA256 == "" || job.Corrected != "" {
		return false, nil
	}
	// A list loaded since the verdict was made may name it.
	if w.Pipeline.Blocked(job.Size, pipeline.Hashes{SHA256: job.SHA256, SHA1: job.SHA1, MD5: job.MD5}) {
		return false, nil
	}
	v, err := w.Cache.Get(ctx, job.SHA256, w.profile(ctx))
	if err != nil || v == nil || v.Size != job.Size {
		return false, nil // the cache never stops a scan; one that differs in size is not this artefact's
	}
	found := pipeline.PartResult{
		Infected: v.Outcome == cache.OutcomeInfected, PUA: v.Outcome == cache.OutcomePUA,
		Detail: pipeline.Detail{SignatureVersion: v.SignatureVersion, Cached: true, Coverage: v.Coverage},
	}
	for _, f := range v.Findings {
		found.Detail.Findings = append(found.Detail.Findings,
			pipeline.Finding{Signature: f.Signature, Kind: f.Kind, Severity: f.Severity, Location: f.Location})
	}
	kept, err := found.Queue()
	if err != nil {
		return false, err
	}
	if gone, err := w.set(ctx, job.ID, queue.Job{Format: v.DetectedType}); gone || err != nil {
		return true, err
	}
	// With no part queued and the walk ended, partDone decides the scan as the verdict was, and queues finish.
	if err := w.Queue.PartDone(ctx, job.ID, keyPrepare, kept, true); err != nil {
		return false, w.fromQueue(ctx, err)
	}
	return true, nil
}

// toCache writes the decided scan's verdict to the cache, if it is one that is cached: clean, infected or PUA, not
// caution, not made by the cache, not marked nocache, and made under the profile this worker has now.
func (w *Worker) toCache(ctx context.Context, job *queue.Job, res pipeline.Result) {
	if w.Cache == nil || job.NoCache || res.Caution || res.Mode == pipeline.ModeCached || job.SHA256 == "" ||
		job.Corrected != "" {
		return
	}
	switch res.Outcome {
	case cache.OutcomeClean, cache.OutcomeInfected, cache.OutcomePUA:
	default:
		return
	}
	if p := w.profile(ctx); p != job.Profile {
		return
	}
	v := cache.Verdict{Outcome: res.Outcome, Size: job.Size, Mode: res.Mode, Coverage: res.Coverage,
		DetectedType: res.DetectedType, SignatureVersion: res.SignatureVersion, CreatedAt: w.now().UTC()}
	for _, f := range res.Findings {
		v.Findings = append(v.Findings, cache.Finding{Signature: f.Signature, Kind: f.Kind, Severity: f.Severity,
			Location: f.Location})
	}
	if err := w.Cache.Put(ctx, job.SHA256, job.Profile, v); err != nil && !errors.Is(err, cache.ErrNotCacheable) {
		w.Log.Warn("verdict cache put", "scan", job.ID, "error", err)
	}
}
