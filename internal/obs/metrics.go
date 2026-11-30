package obs

import (
	"strings"
	"sync"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
)

// DurationBuckets are the buckets, in seconds, of the duration metrics.
var DurationBuckets = []float64{.01, .05, .1, .25, .5, 1, 2.5, 5, 10, 30, 60, 120, 300, 600, 900, 1800, 3600}

// AdmitBuckets are the buckets of the admission histogram.
var AdmitBuckets = []float64{.001, .0025, .005, .01, .025, .05, .1, .25, .5, 1}

// SizeBuckets are 1 KiB x 8^n for n from 0 to 7.
var SizeBuckets = prometheus.ExponentialBuckets(1024, 8, 8)

// Fixed label values, so the counters can be created at zero.
var (
	AdmissionResults = []string{"admitted", "duplicate", "redelivered", "full", "consumer_full", "memory", "scratch", "unavailable"}
	RejectReasons    = []string{"bad_signature", "too_large", "bad_json", "incomplete", "bad_address", "host_not_allowed", "expired", "bad_expiry", "bad_option"}
	Outcomes         = []string{"clean", "infected", "limit", "failed", "unsupported", "expired", "undelivered"}
	Modes            = []string{"whole", "chunked", "archive", "cached"}
	YieldResults     = []string{"requeued", "exhausted"}
	BundleResults    = []string{"clean", "infected", "rejected", "limit", "failed", "gone"}
	APIResults       = []string{"ok", "bad_request", "unauthorised", "busy", "over_concurrency", "too_large"}
	ErrorStages      = []string{"fetch", "scan", "callback", "disk", "engine"}
	CallbackOutcomes = []string{"ok", "rejected", "failed"}
	CacheResults     = []string{"hit", "miss", "stale"}
	CacheOps         = []string{"get", "put"}
	SpoolOps         = []string{"put", "commit", "get", "delete", "list"}
	NotOpenedCauses  = []string{"rar", "archives"}
)

// Options say which optional metrics a process has.
type Options struct {
	Role      string // "ingress" or "worker"
	Version   string
	Consumers []string // ingress: the names in the consumers file
	Lanes     []string
	Cache     bool // worker: a verdict cache is configured, so chitond_cache_up exists
}

// Limiter bounds the distinct values of a label. A value is lower-cased and
// cut to 32 characters; after max distinct values, new ones are "other".
type Limiter struct {
	mu   sync.Mutex
	max  int
	seen map[string]bool
}

// NewLimiter returns a Limiter that allows max distinct values.
func NewLimiter(max int) *Limiter { return &Limiter{max: max, seen: map[string]bool{}} }

// Value normalises v.
func (l *Limiter) Value(v string) string {
	v = strings.ToLower(v)
	if len(v) > 32 {
		v = v[:32]
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seen[v] {
		return v
	}
	if len(l.seen) >= l.max {
		return "other"
	}
	l.seen[v] = true
	return v
}

// Metrics is every metric of one process. Fields of the other role are nil.
type Metrics struct {
	Registry *prometheus.Registry

	// Both roles.
	ValkeyUp     prometheus.Gauge
	ValkeyErrors *prometheus.CounterVec // op
	BuildInfo    *prometheus.GaugeVec

	// Ingress.
	Admissions       *prometheus.CounterVec // result
	JobsRejected     *prometheus.CounterVec // reason
	AdmitDuration    prometheus.Histogram
	ReplicaWaitMiss  prometheus.Counter
	QueueWaiting     *prometheus.GaugeVec // lane
	BundlesWaiting   *prometheus.GaugeVec // lane
	QueueOldestWait  *prometheus.GaugeVec // lane
	QueueLimit       prometheus.Gauge
	ConsumerRefused  *prometheus.CounterVec // consumer
	ConsumerUnfinish *prometheus.GaugeVec   // consumer

	// Worker.
	JobsFinished     *prometheus.CounterVec // outcome, mode, repository, format
	JobsRunning      prometheus.Gauge
	Slots            prometheus.Gauge
	HeavyJobsRunning prometheus.Gauge
	HeavySlots       prometheus.Gauge
	JobsYielded      *prometheus.CounterVec // result
	HeavyOvercommit  prometheus.Counter
	APIRequests      *prometheus.CounterVec // token, result
	BytesFetched     prometheus.Counter
	ChunksScanned    prometheus.Counter
	ContentNotOpened *prometheus.CounterVec // cause
	ArchiveEntries   prometheus.Counter
	UnpackersRunning prometheus.Gauge
	SpoolReserved    prometheus.Gauge
	SpoolLimit       prometheus.Gauge
	SpoolWaits       prometheus.Counter
	SpoolErrors      *prometheus.CounterVec // op
	ScratchReserved  prometheus.Gauge
	ScratchTotal     prometheus.Gauge
	ScratchDeferrals prometheus.Counter
	ScratchLow       prometheus.Gauge
	ScratchFree      prometheus.Gauge
	BundlesTotal     *prometheus.CounterVec // result
	BundlesReused    prometheus.Counter
	WaiversUsed      *prometheus.CounterVec // consumer
	JobsLost         prometheus.Counter
	Errors           *prometheus.CounterVec // stage
	Callbacks        *prometheus.CounterVec // outcome
	CallbackRetries  prometheus.Counter
	QueueWait        prometheus.Histogram
	FetchDuration    prometheus.Histogram
	ScanDuration     prometheus.Histogram
	JobDuration      prometheus.Histogram
	ArtefactSize     prometheus.Histogram
	CacheLookups     *prometheus.CounterVec // result
	CacheErrors      *prometheus.CounterVec // op
	CacheUp          prometheus.Gauge       // nil without a cache
	Requeued         prometheus.Counter
	Dead             prometheus.Counter
	LeaseLost        prometheus.Counter
	UnknownKey       prometheus.Counter
	ClamdUp          prometheus.Gauge
	ClamdSigVersion  prometheus.Gauge
	ClamdDBBuilt     prometheus.Gauge
	WorkDirFree      prometheus.Gauge
	WorkDirSize      prometheus.Gauge
	EngineTmpFree    prometheus.Gauge

	// Repositories, Formats and Tokens bound the labels that come from a job
	// or a request: 64 distinct values, then "other".
	Repositories, Formats, Tokens *Limiter

	memRatio     prometheus.Gauge
	memRatioOnce sync.Once
}

func counter(name, help string) prometheus.Counter {
	return prometheus.NewCounter(prometheus.CounterOpts{Name: "chitond_" + name, Help: help})
}

func gauge(name, help string) prometheus.Gauge {
	return prometheus.NewGauge(prometheus.GaugeOpts{Name: "chitond_" + name, Help: help})
}

func counterVec(name, help string, labels ...string) *prometheus.CounterVec {
	return prometheus.NewCounterVec(prometheus.CounterOpts{Name: "chitond_" + name, Help: help}, labels)
}

func gaugeVec(name, help string, labels ...string) *prometheus.GaugeVec {
	return prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "chitond_" + name, Help: help}, labels)
}

func histogram(name, help string, buckets []float64) prometheus.Histogram {
	return prometheus.NewHistogram(prometheus.HistogramOpts{Name: "chitond_" + name, Help: help, Buckets: buckets})
}

// zero creates each value of a fixed-label counter at 0, so increase() sees
// the first event and the dashboard shows 0, not "No data".
func zero(c *prometheus.CounterVec, values ...string) {
	for _, v := range values {
		c.WithLabelValues(v)
	}
}

// New builds the registry for one process, with the Go and process collectors.
// Fixed-label counters exist at zero from the start.
func New(o Options) *Metrics {
	reg := prometheus.NewRegistry()
	reg.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	m := &Metrics{
		Registry:     reg,
		ValkeyUp:     gauge("valkey_up", "1 if the last Valkey call succeeded."),
		ValkeyErrors: counterVec("valkey_errors_total", "Valkey calls that failed.", "op"),
		BuildInfo:    gaugeVec("build_info", "Always 1.", "version", "role"),
		Repositories: NewLimiter(64), Formats: NewLimiter(64), Tokens: NewLimiter(64),
	}
	reg.MustRegister(m.ValkeyUp, m.ValkeyErrors, m.BuildInfo)
	m.BuildInfo.WithLabelValues(o.Version, o.Role).Set(1)
	switch o.Role {
	case "ingress":
		m.ingress(o)
	case "worker", "unpacker":
		m.worker(o)
	}
	return m
}

func (m *Metrics) ingress(o Options) {
	m.Admissions = counterVec("admissions_total", "The outcome of every admit call.", "result")
	m.JobsRejected = counterVec("jobs_rejected_total", "Jobs refused before admission.", "reason")
	m.AdmitDuration = histogram("admit_duration_seconds", "The request, from the first byte to the reply.", AdmitBuckets)
	m.ReplicaWaitMiss = counter("replica_wait_misses_total", "Replica waits that timed out.")
	m.QueueWaiting = gaugeVec("queue_waiting", "Waiting jobs: queued plus delayed.", "lane")
	m.BundlesWaiting = gaugeVec("bundles_waiting", "Bundle jobs waiting: the length of the lane's bundle stream less the group's pending count. Not counted by admit or against the queue limit.", "lane")
	m.QueueOldestWait = gaugeVec("queue_oldest_wait_seconds", "The age of the oldest job waiting to be taken.", "lane")
	m.QueueLimit = gauge("queue_limit", "The configured queue limit.")
	m.ConsumerRefused = counterVec("consumer_refused_total", "Admissions refused because the consumer's share of the queue was used.", "consumer")
	m.ConsumerUnfinish = gaugeVec("consumer_unfinished", "A consumer's unfinished jobs.", "consumer")
	m.Registry.MustRegister(m.Admissions, m.JobsRejected, m.AdmitDuration, m.ReplicaWaitMiss, m.QueueWaiting, m.BundlesWaiting,
		m.QueueOldestWait, m.QueueLimit, m.ConsumerRefused, m.ConsumerUnfinish)
	zero(m.Admissions, AdmissionResults...)
	zero(m.JobsRejected, RejectReasons...)
	zero(m.ConsumerRefused, o.Consumers...)
	for _, l := range o.Lanes {
		m.QueueWaiting.WithLabelValues(l)
		m.BundlesWaiting.WithLabelValues(l)
		m.QueueOldestWait.WithLabelValues(l)
	}
	for _, c := range o.Consumers {
		m.ConsumerUnfinish.WithLabelValues(c)
	}
}

func (m *Metrics) worker(o Options) {
	m.JobsFinished = counterVec("jobs_finished_total", "Every finished job.", "outcome", "mode", "repository", "format")
	m.JobsRunning = gauge("jobs_running", "Jobs running in this pod.")
	m.Slots = gauge("slots", "The slot count.")
	m.HeavyJobsRunning = gauge("heavy_jobs_running", "Heavy jobs running in this pod.")
	m.HeavySlots = gauge("heavy_slots", "The heavy slot count.")
	m.JobsYielded = counterVec("jobs_yielded_total", "Jobs handed back because the worker was stopping.", "result")
	m.HeavyOvercommit = counter("heavy_overcommit_total", "Heavy jobs that went over their cap because their size was not known until the download passed the threshold.")
	m.APIRequests = counterVec("api_requests_total", "Direct scan API requests.", "token", "result")
	m.BytesFetched = counter("bytes_fetched_total", "Artefact bytes downloaded.")
	m.ChunksScanned = counter("chunks_scanned_total", "Chunks sent to the engine.")
	m.ContentNotOpened = counterVec("content_not_opened_total", "Clean results that carried a not-opened finding, by why.", "cause")
	m.ArchiveEntries = counter("archive_entries_scanned_total", "Archive entries sent to the engine.")
	m.UnpackersRunning = gauge("unpackers_running", "Archives this unpacker is reading. For dashboards and alerts only: no scaling or shutdown decision reads it.")
	m.SpoolReserved = gauge("spool_reserved_bytes", "What the live archives have reserved of the spool, as the ledger says.")
	m.SpoolLimit = gauge("spool_limit_bytes", "The most the service may hold in the spool (CHITOND_SPOOL_LIMIT).")
	m.SpoolWaits = counter("spool_waits_total", "Times an unpacker waited for room in the spool, while it deleted the items of finished bundles.")
	m.SpoolErrors = counterVec("spool_errors_total", "Failed calls to the spool, by operation.", "op")
	m.ScratchReserved = gauge("scratch_reserved_bytes", "Scratch space reserved by jobs.")
	m.ScratchTotal = gauge("scratch_total_bytes", "The scratch ledger's total: the smaller of the limit and the volume, less 64 MiB.")
	m.ScratchDeferrals = counter("scratch_deferrals_total", "Jobs put back because the scratch ledger could not cover them yet.")
	m.ScratchLow = gauge("scratch_low", "1 while the volume's real free space is below the floor.")
	m.ScratchFree = gauge("scratch_free_bytes", "The scratch volume's real free space, as last read every 10 seconds.")
	m.BundlesTotal = counterVec("bundles_total", "Bundle jobs this pod ended.", "result")
	m.WaiversUsed = counterVec("waivers_used_total", "Password-protected archives accepted without inspection under an exception.", "consumer")
	m.BundlesReused = counter("bundles_reused_total", "Bundles an unpacker found already scanned by an earlier attempt, and so neither queued nor scanned.")
	m.JobsLost = counter("jobs_lost_total", "Jobs the reaper requeued because their worker's pod had gone, so the take was given back.")
	m.Errors = counterVec("errors_total", "Failures by stage.", "stage")
	m.Callbacks = counterVec("callbacks_total", "Callbacks by result. failed means the consumer never got the verdict.", "outcome")
	m.CallbackRetries = counter("callback_retries_total", "Callback attempts that were retried.")
	m.QueueWait = histogram("queue_wait_seconds", "From admission to a worker taking the job.", DurationBuckets)
	m.FetchDuration = histogram("fetch_duration_seconds", "Time to fetch one artefact.", DurationBuckets)
	m.ScanDuration = histogram("scan_duration_seconds", "Time the engine spent on one artefact, all chunks.", DurationBuckets)
	m.JobDuration = histogram("job_duration_seconds", "From taking the job to completing it.", DurationBuckets)
	m.ArtefactSize = histogram("artefact_size_bytes", "Artefact sizes.", SizeBuckets)
	m.CacheLookups = counterVec("cache_lookups_total", "Verdict cache lookups. stale is a clean entry too old for the current signature set.", "result")
	m.CacheErrors = counterVec("cache_errors_total", "Cache calls that failed or timed out.", "op")
	m.Requeued = counter("requeued_total", "Jobs requeued by the reaper.")
	m.Dead = counter("dead_total", "Jobs buried.")
	m.LeaseLost = counter("lease_lost_total", "Jobs abandoned because the lease was lost.")
	m.UnknownKey = counter("unknown_seal_key_total", "Jobs put aside because they were sealed under a key this worker does not have.")
	m.ClamdUp = gauge("clamd_up", "1 if the engine answered its last check.")
	m.ClamdSigVersion = gauge("clamd_signature_version", "The signature set's version.")
	m.ClamdDBBuilt = gauge("clamd_database_build_timestamp_seconds", "When the loaded signature set was built.")
	m.WorkDirFree = gauge("work_dir_free_bytes", "Free space of the scratch volume.")
	m.WorkDirSize = gauge("work_dir_size_bytes", "Size of the scratch volume.")
	m.EngineTmpFree = gauge("engine_tmp_free_bytes", "Free space in the engine's temporary volume, when it can be read.")
	m.Registry.MustRegister(m.JobsFinished, m.JobsRunning, m.Slots, m.HeavyJobsRunning, m.HeavySlots, m.JobsYielded,
		m.HeavyOvercommit, m.APIRequests, m.BytesFetched, m.ChunksScanned, m.ContentNotOpened, m.ArchiveEntries,
		m.UnpackersRunning, m.SpoolReserved, m.SpoolLimit, m.SpoolWaits, m.SpoolErrors, m.ScratchReserved, m.ScratchTotal, m.ScratchDeferrals, m.ScratchLow, m.ScratchFree, m.BundlesTotal, m.BundlesReused, m.WaiversUsed, m.JobsLost,
		m.Errors, m.Callbacks, m.CallbackRetries, m.QueueWait, m.FetchDuration, m.ScanDuration, m.JobDuration,
		m.ArtefactSize, m.CacheLookups, m.CacheErrors, m.Requeued, m.Dead, m.LeaseLost, m.UnknownKey, m.ClamdUp, m.ClamdSigVersion,
		m.ClamdDBBuilt, m.WorkDirFree, m.WorkDirSize, m.EngineTmpFree)
	if o.Cache {
		m.CacheUp = gauge("cache_up", "0 while the worker's breaker is open, otherwise 1.")
		m.Registry.MustRegister(m.CacheUp)
		m.CacheUp.Set(1)
	}
	zero(m.JobsYielded, YieldResults...)
	zero(m.BundlesTotal, BundleResults...)
	zero(m.ContentNotOpened, NotOpenedCauses...)
	zero(m.SpoolErrors, SpoolOps...)
	zero(m.Errors, ErrorStages...)
	zero(m.Callbacks, CallbackOutcomes...)
	zero(m.CacheLookups, CacheResults...)
	zero(m.CacheErrors, CacheOps...)
}

// SetValkeyMemoryRatio records the queue's used memory over its maxmemory. The
// metric exists only once this is first called, so it is absent when
// maxmemory is not set (the caller does not call it then).
func (m *Metrics) SetValkeyMemoryRatio(r float64) {
	m.memRatioOnce.Do(func() {
		m.memRatio = gauge("valkey_memory_ratio", "The queue's Valkey used memory over its maxmemory.")
		m.Registry.MustRegister(m.memRatio)
	})
	m.memRatio.Set(r)
}
