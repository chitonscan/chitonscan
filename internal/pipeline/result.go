package pipeline

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"

	"github.com/chitonscan/chitonscan/internal/queue"
)

// What a result covers.
const (
	CoverageFull                   = "full"
	CoverageChunked                = "chunked"
	CoverageEmbeddedSkipped        = "embedded_skipped"
	CoverageChunkedEmbeddedSkipped = "chunked_embedded_skipped"
)

// How an artefact was scanned: in one piece, in chunks, or walked.
const (
	ModeWhole   = "whole"
	ModeChunked = "chunked"
	ModeArchive = "archive" // walked, with nothing cut into chunks
	ModeCached  = "cached"  // a verdict the cache had
)

// wholeKey is the key a whole scan's result is kept under.
const wholeKey = "whole"

// Result is the result of a decided scan.
type Result struct {
	Outcome, Reason, Detail string
	Findings                []Finding
	Coverage                string
	Caution                 bool
	CautionReasons          []string
	Cautions                *Cautions // nil when there are none
	Corrected               bool      // a finding or caution reason was one corrected for the content
	Mode                    string    // empty for a scan decided before anything was scanned
	DetectedType            string
	SignatureVersion        string
	Size                    int64
	SHA256                  string
}

// Result builds a decided scan's result from its job record and the results kept for it, by part key.
func (p *Pipeline) Result(_ context.Context, job *queue.Job, parts map[string]queue.PartResult) (Result, error) {
	if job.Outcome == "" {
		return Result{}, errors.New("pipeline: the scan is not decided")
	}
	out := Result{
		Outcome: job.Outcome, Reason: job.Reason, DetectedType: job.Format,
		Size: job.Size, SHA256: job.SHA256,
	}
	var numbered, chunked, walked, inOne, embeddedSkipped, cached bool
	var coverage string
	var cautions Detail
	// The keys in order, the numbered parts by their number, so that the same parts give the same result.
	for _, key := range slices.SortedFunc(maps.Keys(parts), byPart) {
		part := parts[key]
		var d Detail
		if len(part.Detail) > 0 {
			if err := json.Unmarshal(part.Detail, &d); err != nil {
				return Result{}, fmt.Errorf("pipeline: the result kept for %s: %w", key, err)
			}
		}
		out.Findings = append(out.Findings, d.Findings...)
		out.CautionReasons = append(out.CautionReasons, d.Caution...)
		cautions.keep(d.Cautions...)
		cautions.MoreCautions += d.MoreCautions
		embeddedSkipped = embeddedSkipped || d.EmbeddedSkipped
		if d.SignatureVersion != "" {
			out.SignatureVersion = d.SignatureVersion
		}
		if (part.Rejected || part.Failed) && part.Reason == job.Reason && out.Detail == "" {
			out.Detail = d.Text
		}
		walked, chunked = walked || d.Walked, chunked || d.Chunk
		if d.Cached {
			cached, coverage = true, d.Coverage
		}
		_, err := strconv.Atoi(key)
		numbered, inOne = numbered || err == nil, inOne || key == wholeKey
	}
	// A numbered part of a scan that is not walked is a chunk, whatever its result holds.
	chunked = chunked || (numbered && !walked)
	switch {
	case chunked:
		out.Mode = ModeChunked
	case walked:
		out.Mode = ModeArchive
	case inOne:
		out.Mode = ModeWhole
	}
	switch {
	case chunked && embeddedSkipped:
		out.Coverage = CoverageChunkedEmbeddedSkipped
	case chunked:
		out.Coverage = CoverageChunked
	case embeddedSkipped:
		out.Coverage = CoverageEmbeddedSkipped
	default:
		out.Coverage = CoverageFull
	}
	if cached { // as it was found when it was made
		out.Mode, out.Coverage = ModeCached, coverage
	}
	slices.Sort(out.CautionReasons)
	out.CautionReasons = slices.Compact(out.CautionReasons)
	var corrected Corrected
	if job.Corrected != "" {
		if err := json.Unmarshal([]byte(job.Corrected), &corrected); err != nil {
			return Result{}, fmt.Errorf("pipeline: the job's corrections: %w", err)
		}
	}
	out.CautionReasons = slices.DeleteFunc(out.CautionReasons, func(r string) bool {
		accepted := slices.Contains(corrected.Reasons, r)
		out.Corrected = out.Corrected || accepted
		return accepted
	})
	out.Corrected = out.Corrected || slices.ContainsFunc(out.Findings, func(f Finding) bool { return f.Corrected })
	for i, c := range cautions.Cautions {
		cautions.Cautions[i].Corrected = slices.Contains(corrected.Reasons, c.Reason)
	}
	out.Caution = len(out.CautionReasons) > 0
	if n := len(cautions.Cautions); n > 0 {
		out.Cautions = &Cautions{Total: n + cautions.MoreCautions, Items: cautions.Cautions}
	}
	return out, nil
}

// byPart orders part keys: numbers by their value, and anything else as text.
func byPart(a, b string) int {
	m, errA := strconv.Atoi(a)
	n, errB := strconv.Atoi(b)
	if errA == nil && errB == nil {
		return cmp.Compare(m, n)
	}
	return cmp.Compare(a, b)
}
