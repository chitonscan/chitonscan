package mdcompat

import (
	"encoding/json"
	"strings"

	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/records"
)

// engine is the one engine that scans, as MetaDefender names its engines.
const engine = "ClamAV"

// timeFormat is how MetaDefender writes a time.
const timeFormat = "2006-01-02T15:04:05.000Z"

// The body of GET /file/{data_id}, with the fields an integration relies on.
type fileResult struct {
	DataID         string            `json:"data_id"`
	FileInfo       fileInfo          `json:"file_info"`
	ScanResults    scanResults       `json:"scan_results"`
	ProcessInfo    processInfo       `json:"process_info"`
	Metadata       map[string]string `json:"metadata,omitempty"`
	ExtractedFiles *extractedList    `json:"extracted_files,omitempty"`
}

type fileInfo struct {
	DisplayName     string `json:"display_name"`
	FileSize        int64  `json:"file_size"`
	SHA256          string `json:"sha256,omitempty"`
	UploadTimestamp string `json:"upload_timestamp"`
}

type scanResults struct {
	ScanAllResultI     int                   `json:"scan_all_result_i"`
	ScanAllResultA     string                `json:"scan_all_result_a"`
	ProgressPercentage int                   `json:"progress_percentage"`
	StartTime          string                `json:"start_time"`
	TotalTime          *int64                `json:"total_time,omitempty"`
	TotalAVs           int                   `json:"total_avs"`
	ScanDetails        map[string]scanDetail `json:"scan_details,omitempty"`
}

type scanDetail struct {
	ScanResultI int    `json:"scan_result_i"`
	ThreatFound string `json:"threat_found"`
	ScanTime    int64  `json:"scan_time"`
}

type processInfo struct {
	ProgressPercentage int    `json:"progress_percentage"`
	Result             string `json:"result"`
	BlockedReason      string `json:"blocked_reason,omitempty"`
	Profile            string `json:"profile"`
}

type extractedList struct {
	FilesInArchive []extracted `json:"files_in_archive"`
}

type extracted struct {
	DisplayName    string `json:"display_name"`
	ScanAllResultI int    `json:"scan_all_result_i"`
	ScanAllResultA string `json:"scan_all_result_a"`
}

// Options are what rendering takes from the settings.
type Options struct {
	// PUAAllowed is metadefender.pua_allowed: a PUA result is Allowed, and not Blocked.
	PUAAllowed bool
}

// Render is the scan as GET /file/{data_id} answers it, which is also the body of a callback. progress is how far a
// scan that has not completed has got. The profile is the scan's group, which the record keeps as its id.
func Render(scan *records.Scan, progress queue.Progress, o Options) ([]byte, error) {
	return json.Marshal(render(scan, progress, o))
}

func render(scan *records.Scan, progress queue.Progress, o Options) fileResult {
	out := fileResult{
		DataID: dataID(scan.ID),
		FileInfo: fileInfo{
			DisplayName: deref(scan.FileName), FileSize: derefInt(scan.Size), SHA256: deref(scan.SHA256),
			UploadTimestamp: scan.ReceivedAt.UTC().Format(timeFormat),
		},
		ScanResults: scanResults{StartTime: scan.ReceivedAt.UTC().Format(timeFormat), TotalAVs: 1},
		ProcessInfo: processInfo{Profile: deref(scan.GroupID)},
		Metadata:    scan.Metadata,
	}
	if scan.State != "completed" || scan.Outcome == nil || scan.CompletedAt == nil {
		pct := 0
		if progress.Total > 0 {
			pct = min(100, progress.Done*100/progress.Total)
		}
		out.ScanResults.ScanAllResultI, out.ScanResults.ScanAllResultA = inProgress.Code, inProgress.Text
		out.ScanResults.ProgressPercentage, out.ProcessInfo.ProgressPercentage = pct, pct
		out.ProcessInfo.Result = "Processing"
		return out
	}

	scan = effective(scan)
	res := resultOf(*scan.Outcome, deref(scan.Reason), deref(scan.Detail), scan.Caution)
	took := scan.CompletedAt.Sub(scan.ReceivedAt).Milliseconds()
	threat := ""
	if len(scan.Findings) > 0 {
		threat = scan.Findings[0].Signature
	}
	out.ScanResults.ScanAllResultI, out.ScanResults.ScanAllResultA = res.Code, res.Text
	out.ScanResults.ProgressPercentage, out.ProcessInfo.ProgressPercentage = 100, 100
	out.ScanResults.TotalTime = &took
	out.ScanResults.ScanDetails = map[string]scanDetail{
		engine: {ScanResultI: res.Code, ThreatFound: threat, ScanTime: took},
	}
	out.ProcessInfo.Result, out.ProcessInfo.BlockedReason = verdict(scan, res, o)
	for _, f := range scan.Findings {
		if len(f.Location) == 0 {
			continue // the artefact itself, not an entry of it
		}
		code := infected
		if f.Kind == "pua" {
			code = unwanted
		}
		if out.ExtractedFiles == nil {
			out.ExtractedFiles = &extractedList{FilesInArchive: []extracted{}}
		}
		out.ExtractedFiles.FilesInArchive = append(out.ExtractedFiles.FilesInArchive,
			extracted{DisplayName: strings.Join(f.Location, "/"), ScanAllResultI: code.Code, ScanAllResultA: code.Text})
	}
	return out
}

// verdict is process_info's result and, when it is Blocked, why: Allowed for a clean scan that is not flagged caution,
// and for PUA when it is allowed; Blocked for the rest.
func verdict(scan *records.Scan, res result, o Options) (allowed, reason string) {
	switch {
	case res == noThreat:
		return "Allowed", ""
	case res == unwanted && o.PUAAllowed:
		return "Allowed", ""
	case res == suspicious && len(scan.CautionReasons) > 0:
		return "Blocked", strings.Join(scan.CautionReasons, ", ")
	}
	return "Blocked", res.Text
}

// dataID is a scan's id as MetaDefender writes one: the UUID without hyphens.
func dataID(id string) string { return strings.ReplaceAll(id, "-", "") }

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func derefInt(n *int64) int64 {
	if n == nil {
		return 0
	}
	return *n
}
