package frontdoor

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/chitonscan/chitonscan/internal/records"
)

// scanBody is a scan as the API gives it, whether or not it has completed (schemas/scan-result.schema.json). Every
// field is present; one that is not known is null.
type scanBody struct {
	ScanID           string            `json:"scanId"`
	JobID            *string           `json:"jobId"`
	Name             *string           `json:"name"`
	State            string            `json:"state"`
	Outcome          *string           `json:"outcome"`
	Reason           *string           `json:"reason"`
	Detail           *string           `json:"detail"`
	Findings         []finding         `json:"findings"`
	SHA256           *string           `json:"sha256"`
	Size             *int64            `json:"size"`
	DetectedType     *string           `json:"detectedType"`
	Mode             *string           `json:"mode"`
	Coverage         *string           `json:"coverage"`
	SignatureVersion *string           `json:"signatureVersion"`
	Caution          bool              `json:"caution"`
	CautionReasons   []string          `json:"cautionReasons"`
	Placement        string            `json:"placement"`
	ReceivedAt       time.Time         `json:"receivedAt"`
	CompletedAt      *time.Time        `json:"completedAt"`
	Metadata         map[string]string `json:"metadata"`
	// CorrectedTo is present only when an administrator has corrected this scan.
	CorrectedTo *string `json:"correctedTo,omitempty"`
}

type finding struct {
	Signature string   `json:"signature"`
	Kind      string   `json:"kind"`
	Severity  string   `json:"severity"`
	Location  []string `json:"location"`
	Corrected bool     `json:"corrected,omitempty"`
}

// placementNone is the placement of a scan that has no storage location.
const placementNone = "none"

func bodyOf(s *records.Scan) scanBody {
	b := scanBody{
		ScanID: s.ID, JobID: s.CallerJobID, Name: s.FileName, State: s.State, Outcome: s.Outcome, Reason: s.Reason,
		Detail: s.Detail, Findings: make([]finding, 0, len(s.Findings)), SHA256: s.SHA256, Size: s.Size,
		DetectedType: s.DetectedType, Mode: s.Mode, Coverage: s.Coverage, SignatureVersion: s.SignatureVersion,
		Caution: s.Caution, CautionReasons: append([]string{}, s.CautionReasons...), Placement: s.Placement,
		ReceivedAt: s.ReceivedAt.UTC(), Metadata: s.Metadata, CorrectedTo: s.CorrectedTo,
	}
	if b.Placement == "" {
		b.Placement = placementNone
	}
	if s.CompletedAt != nil {
		at := s.CompletedAt.UTC()
		b.CompletedAt = &at
	}
	for _, f := range s.Findings {
		b.Findings = append(b.Findings, finding{
			Signature: f.Signature, Kind: f.Kind, Severity: f.Severity, Location: append([]string{}, f.Location...),
			Corrected: f.Corrected,
		})
	}
	return b
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
