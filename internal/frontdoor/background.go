package frontdoor

import (
	"context"
	"log/slog"
	"time"

	"github.com/chitonscan/chitonscan/internal/obs"
)

// Timings of ingress's background work.
const (
	PingEvery   = 2 * time.Second
	SampleEvery = 15 * time.Second
	// RateEvery is how often a replica records its request rate, over the last three steps (15 seconds), and reads the total.
	RateEvery = 5 * time.Second
	// MemoryCeiling is the share of maxmemory above which admission refuses with
	// 503: the last fifth is kept for running jobs to store their results and finish.
	MemoryCeiling = 0.8
)

// Run does ingress's background work until ctx ends: it pings Valkey for
// readiness every 2 seconds, and every 15 seconds records the queue's depth
// and the age of its oldest waiting job, each consumer's unfinished jobs, and
// the queue's memory use against its maxmemory. Every ingress pod records the
// same global figures, so a query takes the maximum, not the sum.
func (f *Front) Run(ctx context.Context) {
	f.Ping(ctx)
	f.Sample(ctx)
	ping, sample, rate := time.NewTicker(PingEvery), time.NewTicker(SampleEvery), time.NewTicker(RateEvery)
	defer ping.Stop()
	defer sample.Stop()
	defer rate.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ping.C:
			f.Ping(ctx)
		case <-sample.C:
			f.Sample(ctx)
		case <-rate.C:
			f.Rate(ctx)
		}
	}
}

// Rate takes one 5-second step: it records this replica's webhook requests per second over the last 15 seconds under its
// pod's name, and reads every replica's together for /status, where the autoscaler finds them. A replica that stops
// drops out of the sum when its key expires. A failed write or read leaves the last total.
func (f *Front) Rate(ctx context.Context) {
	rs, ok := f.Queue.(RateStore)
	if !ok || f.Pod == "" {
		return
	}
	n := f.requests.Load()
	copy(f.window[1:], f.window[:2])
	f.window[0], f.lastReqs = n-f.lastReqs, n
	perSecond := float64(f.window[0]+f.window[1]+f.window[2]) / (3 * RateEvery).Seconds()
	if err := rs.SetIngressRate(ctx, f.Pod, perSecond); err != nil {
		return
	}
	if total, replicas, err := rs.IngressRates(ctx); err == nil {
		f.ingStat.Store(&ingStat{perSecond: total, replicas: replicas})
	}
}

// Ping checks Valkey once. The first failure, and the first success after one,
// are logged.
func (f *Front) Ping(ctx context.Context) {
	err := f.Queue.Ping(ctx)
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		was := f.pingUp.Swap(false)
		first := !f.pingSeen.Swap(true)
		if was || first {
			f.event(slog.LevelError, obs.EventValkeyDown, "err", err.Error())
		}
		f.Metrics.ValkeyUp.Set(0)
		f.Metrics.ValkeyErrors.WithLabelValues("ping").Inc()
		return
	}
	was := f.pingUp.Swap(true)
	seen := f.pingSeen.Swap(true)
	if !was && seen {
		f.event(slog.LevelInfo, obs.EventValkeyUp)
	}
	f.lastPing.Store(time.Now().UnixNano())
	f.Metrics.ValkeyUp.Set(1)
}

// Sample records the queue's figures once. A failed read leaves the last
// values, and the admission path reports the outage itself.
func (f *Front) Sample(ctx context.Context) {
	st := queueStat{}
	if last := f.qstat.Load(); last != nil {
		st = *last
	}
	if depths, err := f.Queue.Depths(ctx); err == nil {
		st.waiting, st.oldest = 0, 0
		for _, d := range depths {
			f.Metrics.QueueWaiting.WithLabelValues(d.Lane).Set(float64(d.Waiting))
			f.Metrics.QueueOldestWait.WithLabelValues(d.Lane).Set(d.Oldest.Seconds())
			st.waiting += d.Waiting
			st.oldest = max(st.oldest, d.Oldest.Seconds())
		}
	}
	if depths, err := f.Queue.BundleDepths(ctx); err == nil {
		st.bundlesWaiting = 0
		for _, d := range depths {
			f.Metrics.BundlesWaiting.WithLabelValues(d.Lane).Set(float64(d.Waiting))
			st.bundlesWaiting += d.Waiting
		}
	}
	if n, err := f.Queue.Running(ctx); err == nil {
		st.running = n
	}
	if n, err := f.Queue.UnpackDemand(ctx); err == nil {
		st.unpack = n
	}
	if n, err := f.Queue.UnpackWaiting(ctx); err == nil {
		st.unpackWaiting = n
	}
	f.qstat.Store(&st)
	for _, c := range f.in.Consumers {
		if n, err := f.Queue.ConsumerUnfinished(ctx, c.Name); err == nil {
			f.Metrics.ConsumerUnfinish.WithLabelValues(c.Name).Set(float64(n))
		}
	}
	f.sampleScratch(ctx)
	used, max, err := f.Queue.MemoryUse(ctx)
	if err != nil {
		return
	}
	if max == 0 { // no ceiling: the ratio is not recorded, and nothing is refused
		f.memOver.Store(false)
		return
	}
	ratio := float64(used) / float64(max)
	f.Metrics.SetValkeyMemoryRatio(ratio)
	f.memOver.Store(ratio > MemoryCeiling)
}

// MemoryOver reports whether the last sample was over the ceiling.
func (f *Front) MemoryOver() bool { return f.memOver.Load() }

// sampleScratch reads the workers' status. When at least one worker reports and every one that does is scratch-low, in
// this sample and in the one before, new jobs are refused with 503 until a worker recovers. A cluster with no workers
// is not a scratch problem, and a read that fails leaves the last answer.
func (f *Front) sampleScratch(ctx context.Context) {
	reporting, low, err := f.Queue.WorkerScratch(ctx)
	if err != nil {
		return
	}
	now := reporting > 0 && low == reporting
	f.scratchOver.Store(now && f.scratchLast.Load())
	f.scratchLast.Store(now)
}

// ScratchOver reports whether new jobs are refused for want of scratch space on every worker.
func (f *Front) ScratchOver() bool { return f.scratchOver.Load() }
