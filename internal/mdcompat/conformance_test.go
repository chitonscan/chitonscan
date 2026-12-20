package mdcompat

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/chitonscan/chitonscan/internal/queue"
)

// The conformance suite is written from MetaDefender Core 5.x's published API documentation, and reads the answers
// as a client of that API does: by the documented names and the documented codes, and nothing the documentation does
// not give. What the documentation leaves open (the body of an error, the body of a callback) is held to the contract
// file instead (contract_test.go).

// documented is the table of scan result codes of the documentation: the code and the text it is shown with. It is
// written out here, apart from the emulation's own table, so that the two are compared.
var documented = map[int]string{
	0:   "No Threat Detected",
	1:   "Infected",
	2:   "Suspicious",
	3:   "Failed",
	9:   "Exceeded Archive Depth",
	10:  "Not Scanned",
	12:  "Encrypted Archive",
	13:  "Exceeded Archive Size",
	14:  "Exceeded Archive File Number",
	19:  "Cancelled",
	22:  "Potentially Unwanted",
	23:  "Unsupported File Type",
	24:  "Extraction Failed",
	255: "In Progress",
}

// A client reads the verdict of a scan from scan_results.scan_all_result_i, and the text beside it from
// scan_all_result_a, for every outcome ChitonScan has.
func TestConformanceVerdictOfEveryOutcome(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		outcome, reason, detail string
		caution                 bool
		code                    int
		result                  string // process_info.result
	}{
		{"clean", "clean", "", "", false, 0, "Allowed"},
		{"clean flagged caution", "clean", "", "", true, 2, "Blocked"},
		{"infected", "infected", "", "", false, 1, "Blocked"},
		{"PUA", "pua", "", "", false, 22, "Blocked"},
		{"fetch failed", "failed", queue.ReasonFetchFailed, "", false, 3, "Blocked"},
		{"timeout", "failed", queue.ReasonTimeout, "", false, 3, "Blocked"},
		{"cancelled", "failed", queue.ReasonCancelled, "", false, 19, "Blocked"},
		{"archive depth", "rejected", queue.ReasonBombLimit, "depth", false, 9, "Blocked"},
		{"archive size", "rejected", queue.ReasonBombLimit, "size", false, 13, "Blocked"},
		{"expansion ratio", "rejected", queue.ReasonBombLimit, "ratio", false, 13, "Blocked"},
		{"archive entries", "rejected", queue.ReasonBombLimit, "entries", false, 14, "Blocked"},
		{"overlapping entries", "rejected", queue.ReasonBombLimit, "overlap", false, 24, "Blocked"},
		{"unopenable", "rejected", queue.ReasonUnopenable, "", false, 24, "Blocked"},
		{"encrypted", "rejected", queue.ReasonEncryptedNoPassword, "", false, 12, "Blocked"},
		{"wrong password", "rejected", queue.ReasonEncryptedWrongPassword, "", false, 12, "Blocked"},
		{"unsupported format", "rejected", queue.ReasonUnsupportedFormat, "", false, 23, "Blocked"},
		{"too large", "rejected", queue.ReasonTooLarge, "", false, 10, "Blocked"},
		{"engine limit", "rejected", queue.ReasonEngineLimit, "", false, 10, "Blocked"},
	} {
		s := completed(tc.outcome)
		s.Reason, s.Detail, s.Caution = nilIfEmpty(tc.reason), nilIfEmpty(tc.detail), tc.caution
		a := call(t, &fake{row: s}, "GET", "/file/"+scanUUID, "", key...)
		var got struct {
			ScanResults struct {
				I int    `json:"scan_all_result_i"`
				A string `json:"scan_all_result_a"`
			} `json:"scan_results"`
			ProcessInfo struct {
				Result string `json:"result"`
			} `json:"process_info"`
		}
		if err := json.Unmarshal(a.body, &got); err != nil {
			t.Fatal(err)
		}
		if got.ScanResults.I != tc.code || got.ScanResults.A != documented[tc.code] || got.ProcessInfo.Result != tc.result {
			t.Errorf("%s: %d %q, %s; the documentation has %d %q", tc.name, got.ScanResults.I, got.ScanResults.A,
				got.ProcessInfo.Result, tc.code, documented[tc.code])
		}
	}
}

// Every code the emulation can answer is a documented one, with the documented text.
func TestConformanceCodesAreDocumented(t *testing.T) {
	for k, r := range outcomes {
		if documented[r.Code] != r.Text {
			t.Errorf("%+v is %d %q, the documentation has %q", k, r.Code, r.Text, documented[r.Code])
		}
	}
	for _, r := range []result{suspicious, inProgress} {
		if documented[r.Code] != r.Text {
			t.Errorf("%d %q is not as documented: %q", r.Code, r.Text, documented[r.Code])
		}
	}
}

// A scan that has not finished is 255 In Progress, with a progress percentage a client can poll on, and Processing.
func TestConformancePolling(t *testing.T) {
	s := completed("clean")
	s.State, s.Outcome, s.CompletedAt = "running", nil, nil
	for _, tc := range []struct {
		progress queue.Progress
		percent  float64
	}{{queue.Progress{}, 0}, {queue.Progress{Done: 1, Total: 2}, 50}} {
		m := call(t, &fake{row: s, progress: tc.progress}, "GET", "/file/"+scanUUID, "", key...).json(t)
		if at(m, "scan_results", "scan_all_result_i") != float64(255) || at(m, "scan_results", "progress_percentage") != tc.percent ||
			at(m, "process_info", "progress_percentage") != tc.percent || at(m, "process_info", "result") != "Processing" {
			t.Errorf("%+v: %v", tc.progress, m)
		}
	}
	m := call(t, &fake{row: completed("clean")}, "GET", "/file/"+scanUUID, "", key...).json(t)
	if at(m, "scan_results", "progress_percentage") != float64(100) || at(m, "process_info", "progress_percentage") != float64(100) {
		t.Errorf("a completed scan is at 100: %v", m)
	}
}

// POST /file answers the data_id, which every other endpoint takes, with or without hyphens.
func TestConformanceDataID(t *testing.T) {
	f := &fake{row: completed("clean")}
	id := call(t, f, "POST", "/file", "x", key...).json(t)["data_id"].(string)
	if len(id) != 32 || strings.Contains(id, "-") {
		t.Fatalf("data_id %q", id)
	}
	if m := call(t, f, "GET", "/file/"+id, "", key...).json(t); m["data_id"] != id {
		t.Errorf("the result is of %v", m["data_id"])
	}
}

// The documented engine fields are there, and def_time, which ChitonScan does not keep, is not.
func TestConformanceEngines(t *testing.T) {
	a := call(t, &fake{status: Status{Up: true, SignatureVersion: "27100"}}, "GET", "/stat/engines", "", key...)
	var engines []map[string]any
	if err := json.Unmarshal(a.body, &engines); err != nil || len(engines) != 1 {
		t.Fatalf("%s", a.body)
	}
	for _, field := range []string{"active", "eng_id", "eng_name", "eng_type", "eng_ver", "engine_type", "state"} {
		if _, ok := engines[0][field]; !ok {
			t.Errorf("no %s in %v", field, engines[0])
		}
	}
	if _, ok := engines[0]["def_time"]; ok {
		t.Errorf("def_time is given")
	}
}

func nilIfEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
