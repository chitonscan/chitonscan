package mdcompat

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/records"
)

func completed(outcome string) *records.Scan {
	received := time.Date(2026, 12, 2, 10, 40, 59, 0, time.UTC)
	done := received.Add(8120 * time.Millisecond)
	return &records.Scan{
		ID: scanUUID, State: "completed", Outcome: ptr(outcome), ReceivedAt: received, CompletedAt: &done,
		FileName: ptr("app.tar.gz"), Size: ptr(int64(48213377)), SHA256: ptr(strings.Repeat("ab", 32)),
		GroupID: ptr("payments"),
	}
}

func rendered(t *testing.T, s *records.Scan, p queue.Progress, o Options) map[string]any {
	t.Helper()
	b, err := Render(s, p, o)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func at(m map[string]any, path ...string) any {
	var v any = m
	for _, p := range path {
		mm, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = mm[p]
	}
	return v
}

func TestRenderInfected(t *testing.T) {
	s := completed("infected")
	s.Findings = []records.Finding{
		{Signature: "Eicar-Signature", Kind: "malware", Severity: "critical"},
		{Signature: "Win.Test", Kind: "malware", Severity: "high", Location: []string{"a.zip", "dir", "eicar.com"}},
		{Signature: "Pua.Thing", Kind: "pua", Severity: "low", Location: []string{"b.zip", "x.exe"}},
	}
	m := rendered(t, s, queue.Progress{}, Options{})
	for path, want := range map[string]any{
		"data_id":                                        strings.ReplaceAll(scanUUID, "-", ""),
		"file_info.display_name":                         "app.tar.gz",
		"file_info.file_size":                            float64(48213377),
		"file_info.sha256":                               strings.Repeat("ab", 32),
		"file_info.upload_timestamp":                     "2026-12-02T10:40:59.000Z",
		"scan_results.scan_all_result_i":                 float64(1),
		"scan_results.scan_all_result_a":                 "Infected",
		"scan_results.progress_percentage":               float64(100),
		"scan_results.start_time":                        "2026-12-02T10:40:59.000Z",
		"scan_results.total_time":                        float64(8120),
		"scan_results.total_avs":                         float64(1),
		"scan_results.scan_details.ClamAV.scan_result_i": float64(1),
		"scan_results.scan_details.ClamAV.threat_found":  "Eicar-Signature",
		"scan_results.scan_details.ClamAV.scan_time":     float64(8120),
		"process_info.progress_percentage":               float64(100),
		"process_info.result":                            "Blocked",
		"process_info.blocked_reason":                    "Infected",
		"process_info.profile":                           "payments",
	} {
		if got := at(m, strings.Split(path, ".")...); got != want {
			t.Errorf("%s is %v, want %v", path, got, want)
		}
	}
	if at(m, "scan_results", "scan_details", "ClamAV", "def_time") != nil {
		t.Errorf("def_time is given")
	}
	files := at(m, "extracted_files", "files_in_archive").([]any)
	if len(files) != 2 || at(files[0].(map[string]any)) == nil {
		t.Fatalf("extracted files %v: only the entries with findings", files)
	}
	first, second := files[0].(map[string]any), files[1].(map[string]any)
	if first["display_name"] != "a.zip/dir/eicar.com" || first["scan_all_result_i"] != float64(1) ||
		second["display_name"] != "b.zip/x.exe" || second["scan_all_result_i"] != float64(22) {
		t.Errorf("extracted files %v", files)
	}
}

func TestRenderCleanAndCaution(t *testing.T) {
	m := rendered(t, completed("clean"), queue.Progress{}, Options{})
	if at(m, "scan_results", "scan_all_result_i") != float64(0) || at(m, "process_info", "result") != "Allowed" ||
		at(m, "process_info", "blocked_reason") != nil || m["extracted_files"] != nil ||
		at(m, "scan_results", "scan_details", "ClamAV", "threat_found") != "" {
		t.Errorf("clean: %v", m)
	}
	s := completed("clean")
	s.Caution, s.CautionReasons = true, []string{"partial_coverage", "unscanned_entries"}
	m = rendered(t, s, queue.Progress{}, Options{})
	if at(m, "scan_results", "scan_all_result_i") != float64(2) || at(m, "process_info", "result") != "Blocked" ||
		at(m, "process_info", "blocked_reason") != "partial_coverage, unscanned_entries" {
		t.Errorf("caution: %v", m)
	}
}

func TestRenderPUA(t *testing.T) {
	for _, allowed := range []bool{false, true} {
		m := rendered(t, completed("pua"), queue.Progress{}, Options{PUAAllowed: allowed})
		want := "Blocked"
		if allowed {
			want = "Allowed"
		}
		if at(m, "scan_results", "scan_all_result_i") != float64(22) || at(m, "process_info", "result") != want {
			t.Errorf("PUA allowed=%v: %v", allowed, m)
		}
	}
}

// A scan submitted with metadata gives it back as a top-level metadata, running or completed, and one without has no
// such key.
func TestRenderMetadata(t *testing.T) {
	given := map[string]string{"repository": "example/app", "component": "web", "version": "1.4.2"}
	s := completed("clean")
	s.Metadata = given
	got, ok := at(rendered(t, s, queue.Progress{}, Options{}), "metadata").(map[string]any)
	if !ok || len(got) != 3 || got["repository"] != "example/app" || got["version"] != "1.4.2" {
		t.Errorf("completed: %v", got)
	}
	running := completed("clean")
	running.State, running.Outcome, running.CompletedAt, running.Metadata = "running", nil, nil, given
	if got, _ := at(rendered(t, running, queue.Progress{}, Options{}), "metadata").(map[string]any); len(got) != 3 {
		t.Errorf("running: %v", got)
	}
	if v := at(rendered(t, completed("clean"), queue.Progress{}, Options{}), "metadata"); v != nil {
		t.Errorf("a scan with none has %v", v)
	}
}

func TestRenderNoGroup(t *testing.T) {
	s := completed("clean")
	s.GroupID = nil
	if m := rendered(t, s, queue.Progress{}, Options{}); at(m, "process_info", "profile") != "" {
		t.Errorf("profile %v", at(m, "process_info", "profile"))
	}
}

func TestRenderRunning(t *testing.T) {
	for _, tc := range []struct {
		progress queue.Progress
		percent  float64
	}{
		{queue.Progress{}, 0},
		{queue.Progress{Done: 0, Total: 4}, 0},
		{queue.Progress{Done: 1, Total: 4}, 25},
		{queue.Progress{Done: 4, Total: 4}, 100},
	} {
		s := completed("clean")
		s.State, s.Outcome, s.CompletedAt = "running", nil, nil
		m := rendered(t, s, tc.progress, Options{})
		if at(m, "scan_results", "scan_all_result_i") != float64(255) || at(m, "scan_results", "scan_all_result_a") != "In Progress" ||
			at(m, "scan_results", "progress_percentage") != tc.percent || at(m, "process_info", "progress_percentage") != tc.percent ||
			at(m, "process_info", "result") != "Processing" || at(m, "scan_results", "total_time") != nil ||
			at(m, "process_info", "blocked_reason") != nil {
			t.Errorf("%+v: %v", tc.progress, m)
		}
	}
}

// A scan that was not given a name or a size still renders, with the fields that are always there.
func TestRenderBare(t *testing.T) {
	s := completed("failed")
	s.Reason, s.FileName, s.Size, s.SHA256, s.GroupID = ptr("fetch_failed"), nil, nil, nil, nil
	m := rendered(t, s, queue.Progress{}, Options{})
	if at(m, "scan_results", "scan_all_result_i") != float64(3) || at(m, "file_info", "display_name") != "" ||
		at(m, "file_info", "file_size") != float64(0) || at(m, "file_info", "sha256") != nil {
		t.Errorf("%v", m)
	}
}
