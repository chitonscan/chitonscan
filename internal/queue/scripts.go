package queue

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"strings"

	"github.com/redis/go-redis/v9"
)

//go:embed scripts/*.lua
var scriptFiles embed.FS

// The six scripts of the system design, each loaded with redis.NewScript, whose Run sends EVALSHA and falls back to
// EVAL when the server has not cached the script.
var (
	reserveScript  = loadScript("reserve")
	releaseScript  = loadScript("release")
	decideScript   = loadScript("decide")
	noCacheScript  = loadScript("nocache")
	setPhaseScript = loadScript("setPhase")
	partDoneScript = loadScript("partDone")
	completeScript = loadScript("complete")
)

func loadScript(name string) *redis.Script {
	b, err := scriptFiles.ReadFile("scripts/" + name + ".lua")
	if err != nil {
		panic(err) // embedded; cannot fail
	}
	return redis.NewScript(string(b))
}

// Errors the scripts' statuses become.
var (
	ErrQueueFull      = errors.New("queue: queue limit reached")
	ErrOwnerShare     = errors.New("queue: owner's share reached")
	ErrInProgress     = errors.New("queue: the scan with this job id is still reserved")
	ErrNotFound       = errors.New("queue: no job record")
	ErrAlreadyDecided = errors.New("queue: scan already decided")
	ErrPhase          = errors.New("queue: scan not in the expected phase")
)

// DuplicateError is a webhook's jobId already used by the owner within 24 hours, for a scan that is past reserved.
type DuplicateError struct{ ScanID string }

func (e *DuplicateError) Error() string { return "queue: job id already used by scan " + e.ScanID }

// statusDecided is partDone's status when it set the outcome.
const statusDecided = "decided"

// run runs script and returns its status: "ok", "decided" or "duplicate:{scanId}" with a nil error; any other
// status as its error.
func run(ctx context.Context, rdb *redis.Client, s *redis.Script, keys []string, args ...any) (string, error) {
	status, err := s.Run(ctx, rdb, keys, args...).Text()
	if err != nil {
		return "", fmt.Errorf("queue: script: %w", err)
	}
	switch {
	case status == "ok", status == statusDecided, strings.HasPrefix(status, "duplicate:"):
		return status, nil
	case status == "refused:queue_full":
		return "", ErrQueueFull
	case status == "refused:owner_share":
		return "", ErrOwnerShare
	case status == "not_found":
		return "", ErrNotFound
	case status == "already_decided":
		return "", ErrAlreadyDecided
	case status == "phase":
		return "", ErrPhase
	}
	return "", fmt.Errorf("queue: script: unexpected status %q", status)
}
