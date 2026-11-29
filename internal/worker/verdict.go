package worker

import (
	"context"

	"github.com/chitonscan/chitonscan/internal/cache"
	"github.com/chitonscan/chitonscan/internal/pipeline"
)

// remember writes a verdict to the cache. It is never needed to finish the job: the
// cache bounds the call and treats any problem as a skipped write.
func (w *Worker) remember(v *pipeline.Verdict) {
	if w.Cache == nil || v == nil || v.Scope == "" {
		return
	}
	w.wg.Add(1)
	go func() { // off the job's path: a slow cache must not delay the callback
		defer w.wg.Done()
		w.store(v)
	}()
}

func (w *Worker) store(v *pipeline.Verdict) {
	ttl := w.Cfg.Cache.CleanTTL
	outcome := cache.Clean
	if v.Outcome == pipeline.Infected {
		ttl, outcome = w.Cfg.Cache.InfectedTTL, cache.Infected
	}
	w.Cache.Put(context.Background(), v.Scope, v.SHA256, v.Profile, cache.Entry{
		Outcome: outcome, Sig: v.Signature, SigVer: v.SigVersion, At: v.At.Unix(),
	}, ttl)
}
