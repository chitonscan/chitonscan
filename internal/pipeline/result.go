package pipeline

import (
	"encoding/json"
	"fmt"
	"net/url"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
)

// Outcome of a job. The values are those of the callback's outcomes.
type Outcome string

// Outcomes.
const (
	Clean       Outcome = "clean"
	Infected    Outcome = "infected"
	Rejected    Outcome = "rejected"
	Limit       Outcome = "limit"
	Failed      Outcome = "failed"
	Unsupported Outcome = "unsupported"
)

// Modes of scanning, for the metric and the log.
const (
	ModeWhole   = "whole"
	ModeChunked = "chunked"
	ModeArchive = "archive"
	ModeCached  = "cached"
)

// Stages at which a job can fail, for the errors metric.
const (
	StageFetch    = "fetch"
	StageScan     = "scan"
	StageDisk     = "disk"
	StageEngine   = "engine"
	StageCallback = "callback"
)

// Fixed error texts of a failed result. They never include an address, a
// credential or file contents.
const (
	ErrFetchFailed = "artefact fetch failed"
	ErrChecksum    = "checksum mismatch"
	ErrNoScratch   = "no scratch space"
	ErrScanFailed  = "scan failed"
	ErrAddress     = "address not allowed"
	ErrTimedOut    = "scan timed out"
)

// Options are the per-scanner options that the pipeline reads. Ingress
// validates the whole string; unknown parameters are ignored here.
type Options struct {
	Archives string // "open" or "skip"; empty means the operator's setting
	OnLimit  string // "warn", "fail" or "ignore"; empty means the operator's setting
	Heavy    string // "auto", "always" or "never"; empty means auto
}

// ParseOptions reads the canonical query string stored in the job record.
func ParseOptions(s string) Options {
	q, _ := url.ParseQuery(s)
	return Options{Archives: q.Get("archives"), OnLimit: q.Get("onlimit"), Heavy: q.Get("heavy")}
}

// Verdict is what the cache keeps: the digest, the outcome and the signature set.
type Verdict struct {
	SHA256     string
	Outcome    Outcome // Clean or Infected
	Signature  string
	SigVersion int64
	At         time.Time
	Scope      string // the consumer
	Profile    string // cache.ProfileOpen or cache.ProfileSkip
}

// Result is what the pipeline returns for the caller to report.
type Result struct {
	Outcome   Outcome
	Body      string // the exact callback body
	Mode      string
	Chunks    int
	Size      int64
	SHA256    string
	Signature string // when infected, or the limit's name when a limit was hit
	Stage     string // for a failure: where it happened
	Err       string // for a failure: the text in the body
	Scanner   string // "ClamAV 1.5.5 / 28192", empty when the engine was not reached

	FetchTime time.Duration
	ScanTime  time.Duration
	// Verdict is set when the outcome is clean or infected and a later job could
	// reuse it: the caller writes it to the cache.
	Verdict *Verdict
	// CacheHit is set when a stored verdict stood in for the scan.
	CacheHit bool
	// Accepted is set when a password-protected archive was passed on under an exception (the result is clean, with one
	// finding that says so). RejectedEntry is the path of the first encrypted entry of a rejected archive, when known.
	Accepted      *Acceptance
	RejectedEntry string
}

type finding struct {
	VulnID           string `json:"vulnId"`
	Severity         string `json:"severity"`
	Package          string `json:"package"`
	InstalledVersion string `json:"installedVersion,omitempty"`
	Title            string `json:"title"`
}

type findingsBody struct {
	Format         string    `json:"format"`
	Findings       []finding `json:"findings"`
	ScannerVersion string    `json:"scannerVersion,omitempty"`
}

func marshal(v any) string {
	b, err := json.Marshal(v)
	if err != nil { // the types above cannot fail
		panic(err)
	}
	return string(b)
}

// FailedBody is shape B: an error of at most 500 characters.
func FailedBody(text string) string {
	if r := []rune(text); len(r) > 500 {
		text = string(r[:500])
	}
	return marshal(struct {
		Error string `json:"error"`
	}{text})
}

// EncryptedArchiveID is the vulnId of the finding of a password-protected archive.
const EncryptedArchiveID = "ChitonScan.EncryptedArchive"

// rejectedBody is a password-protected archive: one critical finding, whatever the policies say. The
// package is the archive's name, then ! and the path of the first encrypted entry, or just the name
// when the engine reported the whole archive.
func rejectedBody(pkg, version, scanner string) string {
	return findingsJSON([]finding{{EncryptedArchiveID, "critical", pkg, version, "Rejected: password-protected archive"}}, scanner)
}

// UnsupportedBody is shape C.
func UnsupportedBody() string { return `{"unsupported":true}` }

// GaveUpBody is the best-effort error callback of a job set aside.
func GaveUpBody(attempts int) string {
	return FailedBody(fmt.Sprintf("gave up after %d attempts", attempts))
}

func findingsJSON(fs []finding, scanner string) string {
	if fs == nil {
		fs = []finding{}
	}
	return marshal(findingsBody{Format: "entrepot", Findings: fs, ScannerVersion: scanner})
}

// notOpenedSeverity is the severity of a not-opened finding by the operator's policy.
func notOpenedSeverity(policy string) string {
	switch policy {
	case config.OnNotOpenedWarn:
		return "medium"
	case config.OnNotOpenedFail:
		return "critical"
	}
	return "info"
}

// limitSeverity is "" when the limit is ignored.
func limitSeverity(policy string) string {
	switch policy {
	case config.OnLimitFail:
		return "critical"
	case config.OnLimitIgnore:
		return ""
	}
	return "medium"
}

func notOpenedTitle(rar, nested bool) string {
	if nested {
		return "A zip or a 7z inside the archive was scanned as an ordinary entry and not opened; some of its contents may not have been inspected"
	}
	return "The rar contents were not opened"
}
