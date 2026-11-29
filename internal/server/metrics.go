package server

import (
	"fmt"
	"net/http"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Job results, used as the `result` label and in logs.
const (
	ResultClean       = "clean"
	ResultInfected    = "infected"
	ResultError       = "error"
	ResultUnsupported = "unsupported"
	// ResultLimit: clamd hit one of its own limits, so the artifact was not
	// fully scanned. Distinct from infected so it never counts as a detection.
	ResultLimit = "limit_exceeded"
)

// Stages at which a job can fail, used as the `stage` label.
const (
	StageDownload = "download"
	StageScan     = "scan"
	StageCallback = "callback"
	StageDisk     = "disk"
)

// Version is set at build time with -ldflags "-X .../server.Version=...".
var Version = "dev"

type metrics struct {
	reg *prometheus.Registry

	scans           *prometheus.CounterVec // result, mode, repository, format
	bytes           prometheus.Counter
	chunks          prometheus.Counter
	rejected        *prometheus.CounterVec // reason
	errors          *prometheus.CounterVec // stage
	callbacks       *prometheus.CounterVec // outcome
	callbackRetries prometheus.Counter

	scanDur prometheus.Histogram // clamd scan stage only
	jobDur  prometheus.Histogram // accepted -> callback sent
	dlDur   prometheus.Histogram
	size    prometheus.Histogram

	inFlight   prometheus.Gauge
	clamdUp    prometheus.Gauge
	sigVersion prometheus.Gauge
	dbBuilt    prometheus.Gauge
}

func newMetrics(workDir string, maxConcurrent int, maxFile, maxTotal int64) *metrics {
	r := prometheus.NewRegistry()
	m := &metrics{reg: r}

	counter := func(name, help string) prometheus.Counter {
		return prometheus.NewCounter(prometheus.CounterOpts{Namespace: "chitond", Name: name, Help: help})
	}
	gauge := func(name, help string) prometheus.Gauge {
		return prometheus.NewGauge(prometheus.GaugeOpts{Namespace: "chitond", Name: name, Help: help})
	}
	hist := func(name, help string, buckets []float64) prometheus.Histogram {
		return prometheus.NewHistogram(prometheus.HistogramOpts{Namespace: "chitond", Name: name, Help: help, Buckets: buckets})
	}
	secs := []float64{.01, .05, .1, .25, .5, 1, 2.5, 5, 10, 30, 60, 120, 300, 600, 900}

	m.scans = prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: "chitond", Name: "scans_total",
		Help: "Finished scan jobs by result (clean, infected, limit_exceeded, error, unsupported), scan mode (whole, chunked), repository and format."},
		[]string{"result", "mode", "repository", "format"})
	m.bytes = counter("bytes_scanned_total", "Artifact bytes downloaded for scanning.")
	m.chunks = counter("chunks_scanned_total", "Overlapping chunks sent to clamd for oversize files.")
	m.rejected = prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: "chitond", Name: "jobs_rejected_total",
		Help: "Jobs refused before running, by reason (busy, bad_signature, bad_request)."}, []string{"reason"})
	m.errors = prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: "chitond", Name: "errors_total",
		Help: "Failures by stage (download, scan, callback, disk)."}, []string{"stage"})
	m.callbacks = prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: "chitond", Name: "callbacks_total",
		Help: "Verdict callbacks by outcome (ok, rejected, failed). A failed callback means the consumer never got the verdict."}, []string{"outcome"})
	m.callbackRetries = counter("callback_retries_total", "Callback attempts retried after a transient failure.")
	m.scanDur = hist("scan_duration_seconds", "Time clamd spent scanning one artifact (all chunks).", secs)
	m.jobDur = hist("job_duration_seconds", "Time from accepting a job to sending its verdict (download + scan + callback).", secs)
	m.dlDur = hist("download_duration_seconds", "Time to download one artifact.", secs)
	m.size = hist("artifact_size_bytes", "Size of downloaded artifacts.", prometheus.ExponentialBuckets(1<<10, 8, 8)) // 1 KiB .. 2 GiB
	// Pre-create the fixed-label series so they read 0 from the start. A
	// counter that does not exist yet makes increase() miss its first event
	// and leaves dashboards showing "No data" instead of 0.
	for _, v := range []string{"busy", "bad_signature", "bad_request"} {
		m.rejected.WithLabelValues(v)
	}
	for _, v := range []string{StageDownload, StageScan, StageCallback, StageDisk} {
		m.errors.WithLabelValues(v)
	}
	for _, v := range []string{"ok", "rejected", "failed"} {
		m.callbacks.WithLabelValues(v)
	}
	m.inFlight = gauge("scans_in_flight", "Jobs currently running in this pod.")
	m.clamdUp = gauge("clamd_up", "1 if clamd answered the last PING, else 0.")
	m.sigVersion = gauge("clamd_signature_version", "Main signature database version clamd reports (the daily.cvd version).")
	m.dbBuilt = gauge("clamd_database_build_timestamp_seconds", "Build time of the loaded signature database; age = time() - this.")

	limit := func(name, help string, v float64) prometheus.Collector {
		return prometheus.NewGaugeFunc(prometheus.GaugeOpts{Namespace: "chitond", Name: name, Help: help}, func() float64 { return v })
	}
	free := prometheus.NewGaugeFunc(prometheus.GaugeOpts{Namespace: "chitond", Name: "work_dir_free_bytes",
		Help: "Free bytes on the work volume."}, func() float64 { f, _ := diskBytes(workDir); return f })
	total := prometheus.NewGaugeFunc(prometheus.GaugeOpts{Namespace: "chitond", Name: "work_dir_size_bytes",
		Help: "Size of the work volume."}, func() float64 { _, t := diskBytes(workDir); return t })
	info := prometheus.NewGauge(prometheus.GaugeOpts{Namespace: "chitond", Name: "build_info",
		Help: "Build information.", ConstLabels: prometheus.Labels{"version": Version}})
	info.Set(1)

	r.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		m.scans, m.bytes, m.chunks, m.rejected, m.errors, m.callbacks, m.callbackRetries,
		m.scanDur, m.jobDur, m.dlDur, m.size, m.inFlight, m.clamdUp, m.sigVersion, m.dbBuilt, free, total, info,
		limit("max_concurrent_scans", "Concurrent jobs this pod accepts; scans_in_flight / this is saturation.", float64(maxConcurrent)),
		limit("max_file_bytes", "Largest file scanned whole; larger files are scanned in chunks.", float64(maxFile)),
		limit("max_total_bytes", "Largest artifact accepted at all.", float64(maxTotal)),
	)
	return m
}

func (m *metrics) handler() http.Handler {
	return promhttp.HandlerFor(m.reg, promhttp.HandlerOpts{})
}

func diskBytes(dir string) (free, total float64) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, 0
	}
	return float64(st.Bavail) * float64(st.Bsize), float64(st.Blocks) * float64(st.Bsize)
}

func modeLabel(chunks int) string {
	if chunks > 0 {
		return "chunked"
	}
	return "whole"
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

// ParseClamdVersion parses "ClamAV 1.5.5/28192/Mon Nov 23 06:24:27 2026".
func ParseClamdVersion(s string) (engine string, sig int64, built time.Time, err error) {
	var parts [3]string
	n, i := 0, 0
	for j := 0; j < len(s) && n < 2; j++ {
		if s[j] == '/' {
			parts[n] = s[i:j]
			n++
			i = j + 1
		}
	}
	if n < 2 {
		return "", 0, time.Time{}, fmt.Errorf("unrecognised clamd version %q", s)
	}
	parts[2] = s[i:]
	if _, err = fmt.Sscanf(parts[1], "%d", &sig); err != nil {
		return "", 0, time.Time{}, fmt.Errorf("signature version in %q: %w", s, err)
	}
	built, err = time.Parse("Mon Jan _2 15:04:05 2006", parts[2])
	if err != nil {
		return "", 0, time.Time{}, fmt.Errorf("build time in %q: %w", s, err)
	}
	return parts[0], sig, built, nil
}
