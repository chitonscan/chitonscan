package pipeline

import (
	"context"

	"github.com/chitonscan/chitonscan/internal/cache"
	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/engine"
)

// notOpened is the not-opened finding of a clean result, if there is one: a RAR above the engine's largest file or inside an
// archive, when the operator has set no command for it, or a zip or a 7z inside an archive that did not fit. A file scanned in
// chunks that is none of these is plainly clean. Nothing about it is stored in the
// cache; a hit builds the same finding again from the staged file.
func (r *run) notOpened() []finding {
	if !r.rar && !r.someNested {
		return nil
	}
	if m := r.p.Metrics; m != nil {
		if r.rar {
			m.ContentNotOpened.WithLabelValues("rar").Inc()
		}
		if r.someNested {
			m.ContentNotOpened.WithLabelValues("archives").Inc()
		}
	}
	return []finding{{"ChitonScan.ContentNotOpened", notOpenedSeverity(r.p.Cfg.OnNotOpened), r.job.Name, r.job.Version, notOpenedTitle(r.rar, r.someNested)}}
}

// Profile is the part of a job's options that changes what is looked for, as the cache keeps it.
func (r *run) profile() string {
	a := r.job.Options.Archives
	if a == "" {
		a = r.p.Cfg.Archives
	}
	if a == config.ArchivesSkip {
		return cache.ProfileSkip
	}
	return cache.ProfileOpen
}

// fromCache ends the job at the classification step with a stored verdict, when there is a
// reusable one. The lookup uses the digest of the bytes just downloaded, never a digest the
// server states. A hit skips the scan only: the caller still reports and completes the job.
func (r *run) fromCache(ctx context.Context) (Result, bool) {
	c := r.p.Cache
	if c == nil || r.job.Scope == "" || r.res.SHA256 == "" {
		return Result{}, false
	}
	count := func(result string) {
		if m := r.p.Metrics; m != nil {
			m.CacheLookups.WithLabelValues(result).Inc()
		}
	}
	e, ok := c.Get(ctx, r.job.Scope, r.res.SHA256, r.profile())
	if !ok {
		count("miss")
		return Result{}, false
	}
	ver, verr := r.p.Engine.Version(ctx)
	if e.Outcome == cache.Clean && !r.reusable(e, ver, verr == nil) {
		count("stale")
		return Result{}, false
	}
	count("hit")

	cfg := r.p.Cfg
	res := r.res
	res.Mode, res.CacheHit = ModeCached, true
	if res.Size > cfg.MaxFileBytes && !r.archive {
		res.Chunks = len(Chunks(res.Size, cfg.ChunkSize, cfg.ChunkOverlap))
	}
	if verr == nil && ver.Engine != "" {
		res.Scanner = ver.Scanner()
	}
	if e.Outcome == cache.Infected {
		res.Outcome, res.Signature = Infected, e.Sig
		res.Body = findingsJSON([]finding{{e.Sig, "critical", r.job.Name, r.job.Version, "Malware detected: " + e.Sig}}, res.Scanner)
		return res, true
	}
	res.Outcome = Clean
	res.Body = findingsJSON(r.notOpened(), res.Scanner)
	return res, true
}

// reusable reports whether a clean verdict may stand in for a scan now: it was made with
// the engine's current signature set, or it is younger than the reuse age. A signature
// published within that age is not applied to it. An age of 0 reuses only the same set.
func (r *run) reusable(e cache.Entry, ver engine.Version, known bool) bool {
	// A signature version of 0 is "not known" (an engine with no signed database, or a version
	// that could not be read): two of them are not the same set, and only the age decides.
	if known && e.SigVer != 0 && e.SigVer == ver.Signature {
		return true
	}
	age := r.p.now().Sub(e.Scanned())
	return age >= 0 && age < r.p.Cfg.Cache.CleanReuse
}

// archivesOpen is whether this job's archives are opened: its option, else the operator's setting.
func (r *run) archivesOpen() bool {
	a := r.job.Options.Archives
	if a == "" {
		a = r.p.Cfg.Archives
	}
	return a != config.ArchivesSkip
}
