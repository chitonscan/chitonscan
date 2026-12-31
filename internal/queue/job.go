package queue

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"
)

// keep is how long a scan's keys stay after it completes (system design: Valkey keys).
const keep = 24 * time.Hour

// The service's own Valkey keys, all under chiton: (system design: Valkey keys).
func jobKey(scanID string) string        { return "chiton:job:" + scanID }
func partKey(scanID string) string       { return "chiton:part:" + scanID }
func partMadeKey(scanID string) string   { return "chiton:part:" + scanID + ":made" }
func partDoneKey(scanID string) string   { return "chiton:part:" + scanID + ":done" }
func pwKey(scanID string) string         { return "chiton:pw:" + scanID }
func finChannel(scanID string) string    { return "chiton:fin:" + scanID }
func idemKey(owner, jobID string) string { return "chiton:idem:" + owner + ":" + jobID }
func admOwnerKey(owner string) string    { return "chiton:adm:owner:" + owner }

const admAllKey = "chiton:adm:all"

// Phases, stages and outcomes of the job record.
const (
	PhaseReserved         = "reserved"
	PhaseActive           = "active"
	PhaseAwaitingPassword = "awaiting_password"
	PhaseDone             = "done"

	StagePrepare = "prepare"
	StageScan    = "scan"
	StageParts   = "parts"
	StageFinish  = "finish"

	OutcomeClean    = "clean"
	OutcomeInfected = "infected"
	OutcomePUA      = "pua"
	OutcomeRejected = "rejected"
	OutcomeFailed   = "failed"
)

// The values of a job record's deferred field.
const (
	DeferredPending = "1"
	DeferredDone    = "0"
)

// Job is the job record, chiton:job:{scanId}: one field for every row of the system design's table, with the same
// name. Fields that are JSON there (origin, split, webhook) are strings holding JSON, decoded by the stage that uses
// them. Times are Unix seconds.
type Job struct {
	ID        string  `redis:"-"`
	Phase     string  `redis:"phase"`
	Stage     string  `redis:"stage"`
	Task      string  `redis:"task"`
	Group     string  `redis:"group"`
	Owner     string  `redis:"owner"`
	Submitter string  `redis:"submitter"`
	Via       string  `redis:"via"`
	Storage   string  `redis:"storage"`
	Target    string  `redis:"target"`
	ETag      string  `redis:"etag"`
	SHA256    string  `redis:"sha256"`
	SHA1      string  `redis:"sha1"`
	MD5       string  `redis:"md5"`
	Size      int64   `redis:"size"`
	Entropy   float64 `redis:"entropy"`
	Format    string  `redis:"format"`
	// Corrected is what was corrected for the content, as records.Corrected has it in JSON; empty when nothing was.
	Corrected   string `redis:"corrected"`
	Split       string `redis:"split"`
	Profile     string `redis:"profile"`
	WebhookJSON string `redis:"webhook"`
	NoCache     bool   `redis:"nocache"`
	Outcome     string `redis:"outcome"`
	Reason      string `redis:"reason"`
	Placed      string `redis:"placed"`
	QueuedUntil int64  `redis:"queuedUntil"`
	Deadline    int64  `redis:"deadline"`
	WaitUntil   int64  `redis:"waitUntil"`
	// Deferred is DeferredPending for an interactive scan whose prepare left checks for the scan stage, because they
	// need the archive's password, and DeferredDone once the scan stage has run them. A string, because a field that is
	// zero is never written.
	Deferred  string `redis:"deferred"`
	ExpiresAt int64  `redis:"expiresAt"`
	JobID     string `redis:"jobId"` // a webhook's jobId, so release can remove its idem: key
}

// Webhook is what the job record's webhook field holds: where the artefact is and what to fetch it with, where the
// callback goes, and the token whose key signs it. It is written by ingress and read by the worker, and never logged.
type Webhook struct {
	URL         string `json:"url,omitempty"` // the artefact's address
	Token       string `json:"token,omitempty"`
	CallbackURL string `json:"callbackUrl"`
	KeyID       string `json:"keyId"`
}

// LogValue and String keep the addresses and the credential out of a log, whoever formats the value.
func (Webhook) LogValue() slog.Value { return slog.StringValue("[redacted]") }

func (Webhook) String() string { return "[redacted]" }

// GoString is what %#v prints.
func (Webhook) GoString() string { return "[redacted]" }

// Encode is the value of the job record's webhook field.
func (w Webhook) Encode() (string, error) {
	b, err := json.Marshal(w)
	if err != nil {
		return "", fmt.Errorf("queue: webhook record: %w", err)
	}
	return string(b), nil
}

// Webhook decodes the job record's webhook field; nil when the scan is not a webhook.
func (j *Job) Webhook() (*Webhook, error) {
	if j.WebhookJSON == "" {
		return nil, nil
	}
	var w Webhook
	if err := json.Unmarshal([]byte(j.WebhookJSON), &w); err != nil {
		return nil, fmt.Errorf("queue: the job record's webhook: %w", err)
	}
	return &w, nil
}

// Job reads the job record; nil, nil when there is none.
func (c *Client) Job(ctx context.Context, scanID string) (*Job, error) {
	cmd := c.rdb.HGetAll(ctx, jobKey(scanID))
	m, err := cmd.Result()
	if err != nil {
		return nil, fmt.Errorf("queue: read job %s: %w", scanID, err)
	}
	if len(m) == 0 {
		return nil, nil
	}
	j := &Job{ID: scanID}
	if err := cmd.Scan(j); err != nil {
		return nil, fmt.Errorf("queue: read job %s: %w", scanID, err)
	}
	return j, nil
}
