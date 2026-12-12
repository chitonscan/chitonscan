package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/chitonscan/chitonscan/internal/queue"
)

// What a result covers, when no part was chunked.
const (
	CoverageFull            = "full"
	CoverageEmbeddedSkipped = "embedded_skipped"
)

// ModeWhole is a result from a scan of the artefact in one piece.
const ModeWhole = "whole"

// wholeKey is the key a whole scan's result is kept under.
const wholeKey = "whole"

// Result is the result of a decided scan.
type Result struct {
	Outcome, Reason, Detail string
	Findings                []Finding
	Coverage                string
	Caution                 bool
	CautionReasons          []string
	Mode                    string // empty for a scan decided before anything was scanned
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
		Outcome: job.Outcome, Reason: job.Reason, Coverage: CoverageFull, DetectedType: job.Format,
		Size: job.Size, SHA256: job.SHA256,
	}
	// The keys in order, so that the same parts give the same result.
	for _, key := range slices.Sorted(maps.Keys(parts)) {
		part := parts[key]
		var d Detail
		if len(part.Detail) > 0 {
			if err := json.Unmarshal(part.Detail, &d); err != nil {
				return Result{}, fmt.Errorf("pipeline: the result kept for %s: %w", key, err)
			}
		}
		out.Findings = append(out.Findings, d.Findings...)
		out.CautionReasons = append(out.CautionReasons, d.Caution...)
		if d.EmbeddedSkipped {
			out.Coverage = CoverageEmbeddedSkipped
		}
		if d.SignatureVersion != "" {
			out.SignatureVersion = d.SignatureVersion
		}
		if part.Rejected && part.Reason == job.Reason && out.Detail == "" {
			out.Detail = d.Text
		}
		if key == wholeKey {
			out.Mode = ModeWhole
		}
	}
	slices.Sort(out.CautionReasons)
	out.CautionReasons = slices.Compact(out.CautionReasons)
	out.Caution = len(out.CautionReasons) > 0
	return out, nil
}
