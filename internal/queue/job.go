package queue

import (
	"context"
	"fmt"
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

// Job is the job record, chiton:job:{scanId}: one field for every row of the system design's table, with the same
// name. Fields that are JSON there (origin, split, webhook) are strings holding JSON, decoded by the stage that uses
// them. Times are Unix seconds.
type Job struct {
	ID          string `redis:"-"`
	Phase       string `redis:"phase"`
	Stage       string `redis:"stage"`
	Task        string `redis:"task"`
	Group       string `redis:"group"`
	Owner       string `redis:"owner"`
	Submitter   string `redis:"submitter"`
	Via         string `redis:"via"`
	Storage     string `redis:"storage"`
	Target      string `redis:"target"`
	Ref         bool   `redis:"ref"`
	Origin      string `redis:"origin"`
	InPlace     bool   `redis:"inPlace"`
	SHA256      string `redis:"sha256"`
	SHA1        string `redis:"sha1"`
	MD5         string `redis:"md5"`
	Size        int64  `redis:"size"`
	Format      string `redis:"format"`
	Split       string `redis:"split"`
	Profile     string `redis:"profile"`
	Webhook     string `redis:"webhook"`
	NoCache     bool   `redis:"nocache"`
	Outcome     string `redis:"outcome"`
	Reason      string `redis:"reason"`
	Placed      string `redis:"placed"`
	QueuedUntil int64  `redis:"queuedUntil"`
	Deadline    int64  `redis:"deadline"`
	WaitUntil   int64  `redis:"waitUntil"`
	ExpiresAt   int64  `redis:"expiresAt"`
	JobID       string `redis:"jobId"` // a webhook's jobId, so release can remove its idem: key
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
