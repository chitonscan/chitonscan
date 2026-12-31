package mdcompat

import (
	"testing"

	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/records"
)

// What was corrected is named in neither threat_found nor extracted_files, and what was not still blocks.
func TestRenderCorrections(t *testing.T) {
	found := []records.Finding{
		{Signature: "Win.Accepted", Kind: "malware", Severity: "critical", Location: []string{"a.zip", "a.exe"}},
		{Signature: "Win.Other", Kind: "malware", Severity: "critical", Location: []string{"b.zip", "b.exe"}},
	}
	released := completed("infected")
	released.Findings, released.CorrectedTo = found, ptr("clean")
	later := completed("clean")
	later.Findings = []records.Finding{found[0]}
	later.Findings[0].Corrected = true
	for name, scan := range map[string]*records.Scan{"corrected": released, "a later scan": later} {
		m := rendered(t, scan, queue.Progress{}, Options{})
		if at(m, "process_info", "result") != "Allowed" || at(m, "scan_results", "scan_details", "ClamAV", "threat_found") != "" ||
			at(m, "extracted_files") != nil {
			t.Errorf("%s: %v", name, m)
		}
	}

	// The hash lookup of an earlier scan, with one of its two signatures recorded, is still Blocked by the other.
	earlier := completed("infected")
	earlier.Findings = found
	got, err := recorded(earlier, records.Corrected{Signatures: []string{"Win.Accepted"}})
	if err != nil {
		t.Fatal(err)
	}
	if m := rendered(t, got, queue.Progress{}, Options{}); at(m, "process_info", "result") != "Blocked" ||
		at(m, "scan_results", "scan_details", "ClamAV", "threat_found") != "Win.Other" {
		t.Errorf("one signature recorded: %v", m)
	}
	if found[0].Corrected {
		t.Error("the row that was found is not changed")
	}
}
