package queue

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The kinds of Event the dashboard is told.
const (
	EventCompleted        = "completed"
	EventPasswordRequired = "password_required"
	EventHeld             = "held"
)

// Event is what the dashboard is told of a scan. It is a hint to fetch the scan again, not the scan.
type Event struct {
	Type   string `json:"type"`
	ScanID string `json:"scanId"`
}

// UserChannel and GroupChannel are the Pub/Sub channels a dashboard listens on (system design: Valkey keys).
func UserChannel(userID string) string   { return "chiton:ev:user:" + userID }
func GroupChannel(groupID string) string { return "chiton:ev:group:" + groupID }

// EventPattern matches every event channel, for the one subscription a web pod keeps.
const EventPattern = "chiton:ev:*"

// Publish sends e to the scan's user, when it has one, and to its group, when it is assigned. The group is the job
// record's; the user is the scan row's, which the job record does not hold. A failure is logged and not returned: an
// event is a hint, and the list is the truth.
func (c *Client) Publish(ctx context.Context, userID string, job *Job, e Event) {
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	channels := []string{}
	if userID != "" {
		channels = append(channels, UserChannel(userID))
	}
	if job != nil && job.Group != "" {
		channels = append(channels, GroupChannel(job.Group))
	}
	for _, ch := range channels {
		if err := c.rdb.Publish(ctx, ch, b).Err(); err != nil {
			c.log.Warn("queue: event not published", "scan", e.ScanID, "type", e.Type, "error", err)
		}
	}
}

// ParseChannel says whose channel a message came on: "user" or "group", and the id.
func ParseChannel(channel string) (kind, id string, ok bool) {
	rest, found := strings.CutPrefix(channel, "chiton:ev:")
	if !found {
		return "", "", false
	}
	kind, id, ok = strings.Cut(rest, ":")
	return kind, id, ok && (kind == "user" || kind == "group") && id != ""
}

// HeartbeatTTL is how long a worker's entry lasts without being written: three heartbeats.
const HeartbeatTTL = 15 * time.Second

// Heartbeat is what a worker writes of itself to w:{pod}, and what the status page reads.
type Heartbeat struct {
	Pod              string    `json:"pod"`
	Slots            int       `json:"slots"`
	Busy             int       `json:"busy"`
	SignatureVersion string    `json:"signatureVersion"`
	Profile          string    `json:"profile"`
	LoadedAt         time.Time `json:"loadedAt"` // when the signatures were loaded
	Seen             time.Time `json:"seen"`     // when the entry was written
}

func workerKey(pod string) string { return "chiton:w:" + pod }

// WriteHeartbeat writes h to w:{pod}, stamping Seen, and gives it its time to live.
func (c *Client) WriteHeartbeat(ctx context.Context, h Heartbeat) error {
	h.Seen = c.now()
	key := workerKey(h.Pod)
	pipe := c.rdb.TxPipeline()
	pipe.HSet(ctx, key, "slots", h.Slots, "busy", h.Busy, "signatureVersion", h.SignatureVersion,
		"profile", h.Profile, "loadedAt", h.LoadedAt.Unix(), "seen", h.Seen.Unix())
	pipe.Expire(ctx, key, HeartbeatTTL)
	if _, err := pipe.Exec(ctx); err != nil {
		return fmt.Errorf("queue: heartbeat: %w", err)
	}
	return nil
}

// Workers returns every worker that has written within the time to live, by pod name.
func (c *Client) Workers(ctx context.Context) ([]Heartbeat, error) {
	var out []Heartbeat
	var cursor uint64
	for {
		keys, next, err := c.rdb.Scan(ctx, cursor, "chiton:w:*", 100).Result()
		if err != nil {
			return nil, fmt.Errorf("queue: workers: %w", err)
		}
		for _, k := range keys {
			m, err := c.rdb.HGetAll(ctx, k).Result()
			if err != nil {
				return nil, fmt.Errorf("queue: workers: %w", err)
			}
			if len(m) == 0 { // expired between the scan and the read
				continue
			}
			out = append(out, heartbeatOf(strings.TrimPrefix(k, "chiton:w:"), m))
		}
		if cursor = next; cursor == 0 {
			break
		}
	}
	return out, nil
}

func heartbeatOf(pod string, m map[string]string) Heartbeat {
	n := func(k string) int { v, _ := strconv.Atoi(m[k]); return v }
	at := func(k string) time.Time { v, _ := strconv.ParseInt(m[k], 10, 64); return time.Unix(v, 0).UTC() }
	return Heartbeat{Pod: pod, Slots: n("slots"), Busy: n("busy"), SignatureVersion: m["signatureVersion"],
		Profile: m["profile"], LoadedAt: at("loadedAt"), Seen: at("seen")}
}

// QueueStats is one queue's figures from the library's statistics.
type QueueStats struct {
	Queue                                       string
	Pending, Active, Scheduled, Retry, Archived int
	Latency                                     time.Duration // the age of the oldest pending task
}

// Stats returns the figures of every queue the service uses, in a fixed order. A queue nothing has been queued to is
// all zeros.
func (c *Client) Stats(_ context.Context) ([]QueueStats, error) {
	// GetQueueInfo does not report a missing queue as ErrQueueNotFound, so the queues that exist are listed first.
	existing, err := c.in.Queues()
	if err != nil {
		return nil, fmt.Errorf("queue: stats: %w", err)
	}
	var out []QueueStats
	for _, q := range allQueues() {
		if !slices.Contains(existing, q) {
			out = append(out, QueueStats{Queue: q})
			continue
		}
		info, err := c.in.GetQueueInfo(q)
		if err != nil {
			return nil, fmt.Errorf("queue: stats: %w", err)
		}
		out = append(out, QueueStats{Queue: q, Pending: info.Pending, Active: info.Active, Scheduled: info.Scheduled,
			Retry: info.Retry, Archived: info.Archived, Latency: info.Latency})
	}
	return out, nil
}

// allQueues is every queue name, sorted by name.
func allQueues() []string {
	out := []string{queueCopy}
	for q := range scanningQueues {
		out = append(out, q)
	}
	for q := range otherQueues {
		out = append(out, q)
	}
	slices.Sort(out)
	return out
}
