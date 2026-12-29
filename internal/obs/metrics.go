package obs

import (
	"context"
	"errors"
	"net"
	"sync"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// Registry holds every metric. Every role exposes all of them, with the Go runtime and process metrics; a gauge a role
// never sets reads 0. api/metrics.txt lists them, and a test fails if the two differ.
var Registry = newRegistry()

func newRegistry() *prometheus.Registry {
	r := prometheus.NewRegistry()
	r.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	return r
}

// durationBuckets runs from 0.1 s to 24 h, the default scan.max_wait, the longest a scan can wait; it also covers the
// 2 h scan.timeout.
var durationBuckets = prometheus.ExponentialBucketsRange(0.1, 86400, 20)

var auto = promauto.With(Registry)

func counter(name, help string, labels ...string) *prometheus.CounterVec {
	return auto.NewCounterVec(prometheus.CounterOpts{Name: "chitond_" + name, Help: help}, labels)
}

func gauge(name, help string, labels ...string) *prometheus.GaugeVec {
	return auto.NewGaugeVec(prometheus.GaugeOpts{Name: "chitond_" + name, Help: help}, labels)
}

func histogram(name, help string, labels ...string) *prometheus.HistogramVec {
	return auto.NewHistogramVec(
		prometheus.HistogramOpts{Name: "chitond_" + name, Help: help, Buckets: durationBuckets},
		labels,
	)
}

// Throughput, outcomes and latency.
var (
	ScansRequested = counter("scans_requested_total", "Scans requested, by how they were requested.", "via")
	ScansCompleted = counter(
		"scans_completed_total",
		"Scans completed, by how they were requested and their outcome.",
		"via",
		"outcome",
	)
	RequestsRefused = counter(
		"requests_refused_total",
		"Scan requests refused, by how they were requested and the error code.",
		"via",
		"code",
	)
	MetadataDropped = counter(
		"metadata_dropped_total",
		"Metadata of a MetaDefender-dialect upload dropped because it broke a rule, by reason.",
		"reason",
	)
	ScanOutcomes = counter("scan_outcomes_total", "Scan outcomes, by outcome and reason.", "outcome", "reason")
	ScanDuration = histogram(
		"scan_duration_seconds",
		"Duration of completed scans, by how they were requested and their mode.",
		"via",
		"mode",
	)
	QueueWait = histogram(
		"queue_wait_seconds",
		"Time a task waited in its queue before a worker started it.",
		"queue",
	)
)

// Backlog and capacity.
var (
	QueueDepth     = gauge("queue_depth", "Tasks waiting in each queue.", "queue")
	QueueOldestAge = gauge("queue_oldest_age_seconds", "Age of the oldest task waiting in each queue.", "queue")
	TasksSetAside  = counter("tasks_set_aside_total", "Tasks set aside after their last retry, by queue.", "queue")
	WorkerSlots    = auto.NewGauge(
		prometheus.GaugeOpts{Name: "chitond_worker_slots", Help: "Tasks this worker runs at once (worker.slots)."},
	)
	WorkerSlotsBusy = auto.NewGauge(
		prometheus.GaugeOpts{Name: "chitond_worker_slots_busy", Help: "Tasks this worker is running."},
	)
	AdmissionDeferred = counter(
		"admission_deferred_total",
		"Synchronous requests deferred (answered 202) instead of waiting for the result, by reason.",
		"reason",
	)
	PodDeletionCostWrites = counter(
		"pod_deletion_cost_writes_total",
		"Writes of this worker's pod-deletion cost to its Pod, by result.",
		"result",
	)
	DependencyUp = gauge(
		"dependency_up",
		"1 when this pod's latest call to the dependency reached it, 0 when it did not.",
		"dependency",
	)
	SignatureAge = auto.NewGauge(
		prometheus.GaugeOpts{
			Name: "chitond_signature_age_seconds",
			Help: "Age of the signatures clamd has loaded, from their build time.",
		},
	)
	CacheRequests = counter("cache_requests_total", "Verdict cache requests, by result.", "result")
	Callbacks     = counter("callbacks_total", "Callback attempts, by result.", "result")
	ScansLost     = counter(
		"scans_lost_total",
		"Scans ended by the lost-scan check, by how they were requested.",
		"via",
	)
	Placements = counter(
		"placements_total",
		"Placements of uploads at storage locations, by kind, result and reason.",
		"kind",
		"result",
		"reason",
	)
	HeldUploads = auto.NewGauge(
		prometheus.GaugeOpts{Name: "chitond_held_uploads", Help: "Scans whose upload is held."},
	)
	BucketLifecycleOK = auto.NewGauge(
		prometheus.GaugeOpts{
			Name: "chitond_bucket_lifecycle_ok",
			Help: "1 when the working bucket has its three lifecycle rules and the one for working objects outlasts a scan.",
		},
	)
	StorageLocationUp = gauge(
		"storage_location_up",
		"1 when the storage location answered its latest probe, 0 when it did not.",
		"location",
	)
	CautionFlags        = counter("caution_flags_total", "Caution flags set on results, by reason.", "reason")
	HashMatches         = counter("hash_matches_total", "Hash matches, by source.", "source")
	BlocklistApplyFails = auto.NewCounter(
		prometheus.CounterOpts{
			Name: "chitond_blocklist_apply_failures_total",
			Help: "Failures to apply the blocklist to clamd.",
		},
	)
	BlocklistVersion = gauge("blocklist_version", "Blocklist version, as set and as loaded in clamd.", "where")
)

// Observe sets dependency_up for dependency (s3, valkey, postgres or clamd) from the outcome of a call to it: 1 on
// success, 0 on a network-level failure. It is unchanged when the dependency answered with an error (a not-found, a
// constraint violation, a 4xx) and on context.Canceled, which is the caller's own cancellation.
func Observe(dependency string, err error) {
	up := err == nil
	if !up && !unreachable(err) {
		return
	}
	v := 0.0
	if up {
		v = 1
	}
	DependencyUp.WithLabelValues(dependency).Set(v)
	dependencies.Store(dependency, up)
}

// dependencies is what Observe last said of each dependency, for /status.
var dependencies sync.Map

// dependencyStates reports, for each dependency this pod has called, whether the latest call reached it.
func dependencyStates() map[string]bool {
	m := map[string]bool{}
	dependencies.Range(func(k, v any) bool {
		m[k.(string)] = v.(bool) //nolint:forcetypeassert // Observe stores nothing else
		return true
	})
	return m
}

// unreachable reports a network-level failure: a *net.OpError (refused, reset, unreachable, broken pipe), a
// *net.DNSError, or a timeout.
func unreachable(err error) bool {
	if errors.Is(err, context.Canceled) {
		return false
	}
	var op *net.OpError
	var dns *net.DNSError
	var ne net.Error
	return errors.As(err, &op) || errors.As(err, &dns) || errors.As(err, &ne) && ne.Timeout()
}
