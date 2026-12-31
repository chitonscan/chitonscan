package mdcompat

import (
	"encoding/json"
	"slices"

	"github.com/chitonscan/chitonscan/internal/pipeline"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/records"
)

// resultUnsure is the corrected result that is Clean flagged caution.
const resultUnsure = "unsure"

// effective is a completed scan as it is to be reported. A corrected scan is reported by its corrected result, with
// its findings named only when that is infected or PUA. A later scan of corrected content was decided without what was
// corrected, so its corrected findings are left out.
func effective(scan *records.Scan) *records.Scan {
	out := *scan
	if to := scan.CorrectedTo; to != nil {
		outcome := *to
		out.Caution = outcome == resultUnsure
		if out.Caution {
			outcome = queue.OutcomeClean
		} else {
			out.CautionReasons = nil
		}
		out.Outcome, out.Reason, out.Detail = &outcome, nil, nil
		if outcome != queue.OutcomeInfected && outcome != queue.OutcomePUA {
			out.Findings = nil
		}
		return &out
	}
	out.Findings = slices.DeleteFunc(slices.Clone(scan.Findings), func(f records.Finding) bool { return f.Corrected })
	return &out
}

// recorded is a scan as what is recorded for its content now has it: the hash lookup asks about the content, so a scan
// made before a correction is reported by the findings and caution reasons that are not recorded. A scan that was
// itself corrected, or that was rejected or failed, is reported as it is.
func recorded(scan *records.Scan, c records.Corrected) (*records.Scan, error) {
	if scan.CorrectedTo != nil || scan.Outcome == nil {
		return scan, nil
	}
	switch *scan.Outcome {
	case queue.OutcomeClean, queue.OutcomeInfected, queue.OutcomePUA:
	default:
		return scan, nil
	}
	// The reasons the scan found: those that flag it, and those that were corrected when it was made.
	reasons := slices.Clone(scan.CautionReasons)
	if len(scan.Cautions) > 0 {
		var cautions pipeline.Cautions
		if err := json.Unmarshal(scan.Cautions, &cautions); err != nil {
			return nil, err
		}
		for _, item := range cautions.Items {
			if item.Corrected && !slices.Contains(reasons, item.Reason) {
				reasons = append(reasons, item.Reason)
			}
		}
	}
	reasons = slices.DeleteFunc(reasons, func(r string) bool { return slices.Contains(c.Reasons, r) })
	findings := slices.Clone(scan.Findings)
	changed := len(reasons) != len(scan.CautionReasons)
	for i := range findings {
		now := slices.Contains(c.Signatures, findings[i].Signature)
		changed = changed || now != findings[i].Corrected
		findings[i].Corrected = now
	}
	if !changed {
		return scan, nil
	}
	outcome := queue.OutcomeClean
	for _, f := range findings {
		switch {
		case f.Corrected:
		case f.Kind == pipeline.KindMalware:
			outcome = queue.OutcomeInfected
		case f.Kind == pipeline.KindPUA && outcome == queue.OutcomeClean:
			outcome = queue.OutcomePUA
		}
	}
	out := *scan
	out.Outcome, out.Findings, out.CautionReasons, out.Caution = &outcome, findings, reasons, len(reasons) > 0
	return &out, nil
}
