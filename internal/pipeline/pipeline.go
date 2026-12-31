// Package pipeline holds every decision about content: the pre-scan checks, the scan, what clamd's replies mean and
// the result. The worker only calls it.
//
// ZIP, TAR, GZIP and BZIP2 are walked. What would need another format walked is rejected, never reported clean.
package pipeline

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sync/atomic"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/engine"
	"github.com/chitonscan/chitonscan/internal/inspect"
	"github.com/chitonscan/chitonscan/internal/obs"
	"github.com/chitonscan/chitonscan/internal/queue"
)

// Reader reads one artefact, in working storage or in place.
type Reader interface {
	Open(ctx context.Context) (io.ReadCloser, error)
	OpenRange(ctx context.Context, off, n int64) (io.ReadCloser, error)
	Size() int64
}

// Inspector is the type detection, confined in its own container.
type Inspector interface {
	Detect(ctx context.Context, in inspect.DetectInput) (inspect.Detection, error)
	Versions() map[string]string
	// RARVersion is the version of the RAR command, which the inspector runs to ask.
	RARVersion(ctx context.Context, command string, memory int64) (string, error)
	// ListContainer and OpenContainer read the containers the worker does not parse.
	ListContainer(ctx context.Context, src io.Reader, job inspect.Container) (inspect.Listing, error)
	OpenContainer(ctx context.Context, src io.Reader, job inspect.Container) (inspect.Entries, error)
}

// Engine is clamd.
type Engine interface {
	Scan(ctx context.Context, r io.Reader) (engine.Reply, error)
}

// HashSets are the worker's in-memory sets of whole-file hashes.
type HashSets interface {
	// Engine looks an artefact up in the engine's hash signatures.
	Engine(size int64, h Hashes) (signature string, pua bool, ok bool)
	// Blocklist looks an artefact up in the administrators' lists.
	Blocklist(size int64, sha256 string) (list string, ok bool)
}

// Hashes are an artefact's digests, in lower-case hex.
type Hashes struct{ SHA256, SHA1, MD5 string }

// Artefact is what is scanned: the worker builds it from the job record.
type Artefact struct {
	ScanID string // names the parts a walk writes
	Reader Reader
	Hashes Hashes
	// Entropy is the highest window entropy of the artefact, as the job record keeps it (see inspect.Meter).
	Entropy float64
	// Type is the one Prepare agreed, as the job record keeps it; Prepare does not read it.
	Type string
	// Split is the job record's, for an artefact scanned in chunks or walked; nil for one scanned whole.
	Split     *Split
	Passwords []obs.Secret // the archive passwords given with the request, in the order they are tried; none when none was
	// Interactive is a scan the user started from the web interface (the job's via is ui): one with no password may
	// wait for one, where the content is first met encrypted, and is not rejected for it. Others are rejected.
	Interactive bool
	// SignatureVersion is the worker's clamd's, recorded with what is found.
	SignatureVersion string
	// Corrected is what was accepted for this content.
	Corrected Corrected
}

// mayWait is whether encrypted content met with no password waits for one and is not rejected.
func (a Artefact) mayWait() bool { return a.Interactive && len(a.Passwords) == 0 }

// The rejection reasons the pipeline gives.
const (
	ReasonExecutableTooLarge  = queue.ReasonExecutableTooLarge
	ReasonUnsupportedFormat   = queue.ReasonUnsupportedFormat
	ReasonEngineLimit         = queue.ReasonEngineLimit
	ReasonEncryptedNoPassword = queue.ReasonEncryptedNoPassword
	ReasonUnopenable          = queue.ReasonUnopenable

	ReasonEncryptedWrongPassword = queue.ReasonEncryptedWrongPassword
)

// The kinds of finding, and their severities.
const (
	KindMalware = "malware"
	KindPUA     = "pua"
	KindPolicy  = "policy"

	SeverityCritical = "critical"
	SeverityMedium   = "medium"
)

// Finding is one thing found in an artefact.
type Finding struct {
	Signature string `json:"signature"`
	Kind      string `json:"kind"`
	Severity  string `json:"severity"`
	// Location is the path inside the artefact through nested archives, outermost first; empty for the artefact itself.
	Location []string `json:"location,omitempty"`
	// Corrected is a finding whose signature was corrected for this content: it is listed, and decides nothing.
	Corrected bool `json:"corrected,omitempty"`
}

// Detail is what one step found, kept for the result.
type Detail struct {
	Findings         []Finding `json:"findings,omitempty"`
	Caution          []string  `json:"caution,omitempty"`
	Cautions         []Caution `json:"cautions,omitempty"`
	MoreCautions     int       `json:"moreCautions,omitempty"` // those not kept
	Text             string    `json:"detail,omitempty"`       // the free text beside a rejection's reason
	EmbeddedSkipped  bool      `json:"embeddedSkipped,omitempty"`
	SignatureVersion string    `json:"signatureVersion,omitempty"`
	// Walked marks what a walk found or scanned, and Chunk a part that was a piece of something: they give the
	// result's mode and coverage.
	Walked bool `json:"walked,omitempty"`
	Chunk  bool `json:"chunk,omitempty"`
	// Cached marks a verdict that came from the cache, with the coverage it was made with: the result's mode is
	// cached, and its coverage is that one.
	Cached   bool   `json:"cached,omitempty"`
	Coverage string `json:"coverage,omitempty"`
	// Discarded are clamd's replies that were set aside, for the timeline.
	Discarded []string `json:"discarded,omitempty"`
}

// PartResult is what one step decides: the checks before the scan, or one part of it.
type PartResult struct {
	Infected, PUA, Rejected, Failed bool
	Reason                          string // the rejection reason, when Rejected
	Detail                          Detail
}

// Queue is r as the queue keeps it.
func (r PartResult) Queue() (queue.PartResult, error) {
	b, err := json.Marshal(r.Detail)
	if err != nil {
		return queue.PartResult{}, fmt.Errorf("pipeline: part result: %w", err)
	}
	return queue.PartResult{Infected: r.Infected, PUA: r.PUA, Rejected: r.Rejected, Failed: r.Failed, Reason: r.Reason,
		Detail: b}, nil
}

// add records a finding.
func (r *PartResult) add(signature, kind string) {
	severity := SeverityMedium
	switch kind {
	case KindMalware:
		severity, r.Infected = SeverityCritical, true
	case KindPUA:
		r.PUA = true
	}
	r.Detail.Findings = append(r.Detail.Findings, Finding{Signature: signature, Kind: kind, Severity: severity})
}

func (r *PartResult) reject(reason, text string) {
	r.Rejected, r.Reason, r.Detail.Text = true, reason, text
}

// Pipeline decides about artefacts.
type Pipeline struct {
	inspector  Inspector
	engine     Engine
	hashes     HashSets
	parts      Parts
	walkChecks int // worker.walk_checks
	settings   func() config.Settings

	// rar is archive.rar_command, the operator's command that extracts RARs; "" when none is set, and then no RAR is
	// opened.
	rar string
	// rarVersion is the version of that command, as the inspector last reported it: it opens a RAR with it.
	rarVersion atomic.Pointer[string]
	rarFailed  atomic.Int64 // when it last could not be asked, in nanoseconds since the epoch

	// The walk's bounds, which tests lower.
	bundleBytes, walkCheckMax, walkBuffer int64
	bundleEntries                         int
}

// WithRAR sets archive.rar_command: the absolute path, in the inspector's image, of the command that extracts RARs.
func (p *Pipeline) WithRAR(command string) *Pipeline {
	p.rar = command
	return p
}

// RARUnavailable is the RAR command's version in the scan profile while the inspector cannot give it: the command
// is missing or broken. No other worker shares it, so a scan taken under it is not shared either.
const RARUnavailable = "unavailable"

// rarRetry is how long a worker leaves a command that gave no version before asking again.
const rarRetry = 30 * time.Second

// RARVersion is the version of the RAR command, for the scan profile: "none" with no command set, and RARUnavailable
// while the command gives none. A version is asked of the inspector once and kept; a failure is kept for rarRetry, so
// that a broken command is not run for every task.
func (p *Pipeline) RARVersion(ctx context.Context) string {
	if p.rar == "" {
		return "none"
	}
	if v := p.rarVersion.Load(); v != nil {
		return *v
	}
	if failed := p.rarFailed.Load(); failed != 0 && time.Since(time.Unix(0, failed)) < rarRetry {
		return RARUnavailable
	}
	version, err := p.inspector.RARVersion(ctx, p.rar, int64(p.settings().ArchiveDecoderMemory))
	if err != nil {
		p.rarFailed.Store(time.Now().UnixNano())
		return RARUnavailable
	}
	p.rarVersion.Store(&version)
	return version
}

// Blocked reports whether the artefact is on an administrators' list, which a cached verdict made before the list
// was loaded does not know of.
func (p *Pipeline) Blocked(size int64, h Hashes) bool {
	_, ok := p.hashes.Blocklist(size, h.SHA256)
	return ok
}

// New returns a Pipeline. A walk writes its parts to parts and checks up to walkChecks entries at once. settings
// returns the settings in force, which for those that clamd is configured with are the ones its configuration was
// written from.
func New(inspector Inspector, eng Engine, hashes HashSets, parts Parts, walkChecks int,
	settings func() config.Settings) *Pipeline {
	return &Pipeline{inspector: inspector, engine: eng, hashes: hashes, parts: parts, walkChecks: walkChecks,
		settings: settings, bundleBytes: bundleBytes, walkCheckMax: walkCheckMax, walkBuffer: walkBuffer,
		bundleEntries: bundleEntries}
}
