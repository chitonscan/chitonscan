package config

import "time"

// The constants of the service, each added by the change that first uses it. A constant is never read from the
// environment.
const (
	// TaskTimeout is the task library's limit on one task, the longest scan.timeout allowed.
	TaskTimeout = 24 * time.Hour
	// RARTimeout is how long the operator's RAR command may run on one archive. It is a failure of the attempt.
	RARTimeout = 30 * time.Minute
	// RARScratch is the most the RAR command may write for one archive, in bytes; past it the archive is a bomb.
	RARScratch = 8 << 30
	// StopCheck is how often a running task checks its scan.
	StopCheck = 5 * time.Second
	// RetryDelay is the longest wait in a slot when a task cannot go on yet.
	RetryDelay = 30 * time.Second
	// CallbackConcurrency is the callback tasks a worker runs at once.
	CallbackConcurrency = 16
	// CopyWait is the longest a copy to a volume waits to be taken before its upload is held.
	CopyWait = 15 * time.Minute
	// TaskCheck is how often an idle task server looks for work.
	TaskCheck = 100 * time.Millisecond
	// CostCheck is how often a worker looks at its running tasks for its pod-deletion cost, and CostInterval the
	// shortest time between two writes of it.
	CostCheck    = time.Second
	CostInterval = 10 * time.Second
	// MaxAttempts is the retries after which a task other than callback is given up.
	MaxAttempts = 5
	// UploadTimeout is the longest an upload may take.
	UploadTimeout = 30 * time.Minute
	// RetryAfter is the retry hint on a refusal.
	RetryAfter = 30 * time.Second
	// Heartbeat is how often a worker writes its w:{pod} entry.
	Heartbeat = 5 * time.Second
	// StopDelay is how long a stopping ingress stays listening, not ready.
	StopDelay = 5 * time.Second
	// DrainTimeout is how long a stopping ingress then gives the requests that are not uploads.
	DrainTimeout = 10 * time.Second
	// FetchAttempts is how many times one task asks an artefact's host, and FetchTimeout how long each attempt waits
	// for the response headers.
	FetchAttempts = 3
	FetchTimeout  = 30 * time.Second
	// FetchIdleTimeout is how long a download may wait for more of the body before the attempt has failed.
	FetchIdleTimeout = 5 * time.Minute
	// CallbackTimeout is how long one callback attempt may take.
	CallbackTimeout = 30 * time.Second
	// Listen is the API or UI listener.
	Listen = ":8080"
	// InspectTimeout is how long an inspector call making no progress may take.
	InspectTimeout = 5 * time.Minute
	// ClamdMaxScanSize is clamd's MaxScanSize: the most it scans for one file or chunk, counting what it unpacks and
	// what it scans again from the start of an archive found inside. It is not the file limit: a program with an archive
	// appended needs several times its own size.
	ClamdMaxScanSize = 4095 << 20
	// OIDCRefresh is how often the provider is asked about each OIDC user's grant, and how often web rechecks the
	// running interactive scans.
	OIDCRefresh = 5 * time.Minute
	// ClamdReplyMargin is how much longer than scan.engine_timeout, clamd's MaxScanTime, the worker waits for a reply.
	ClamdReplyMargin = 30 * time.Second
)

// The sockets and directories of a worker pod.
const (
	// ClamdSocket is the engine.
	ClamdSocket = "/run/clamd/clamd.sock"
	// InspectorSocket is the inspector.
	InspectorSocket = "/run/inspector/inspector.sock"
	// ClamdConfigDir holds clamd.conf and the values it was written from, a volume the pod's containers share.
	ClamdConfigDir = "/etc/clamd"
	// ClamdDBDir holds the signature databases.
	ClamdDBDir = "/var/lib/clamav"
	// WorkDir is the inspector's scratch directory.
	WorkDir = "/work"
)
