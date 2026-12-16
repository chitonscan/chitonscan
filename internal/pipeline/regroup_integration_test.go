//go:build integration

package pipeline

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/queue"
)

// A retried walk that groups the entries into other bundles than the first did ends the scan failed part_failed, even
// when every part of the first walk has its result: a finished part is never taken for the one the retry would make.
func TestRetriedWalkGroupedDifferently(t *testing.T) {
	addr := os.Getenv("CHITOND_TEST_VALKEY")
	if addr == "" {
		t.Skip("CHITOND_TEST_VALKEY is not set")
	}
	// A database of this package's own: the queue's tests use 1 to 12, the cache's 14 and the worker's 15.
	rdb := redis.NewClient(&redis.Options{Addr: addr, Password: "valkey", DB: 13})
	if err := rdb.FlushDB(t.Context()).Err(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = rdb.FlushDB(context.Background()).Err()
		_ = rdb.Close()
	})
	const id = "regrouped"
	c := queue.NewClient(rdb)
	var files []file
	for i := range 10 {
		files = append(files, file{fmt.Sprintf("f%d", i), "content"})
	}
	data := zipOf(t, files...)

	walk := func(ctx context.Context, entries int, emit func(queue.Part) error) error {
		settings := config.Defaults()
		p := New(&byContent{}, evil{}, &fakeHashes{}, &memoryParts{}, 2, func() config.Settings { return settings })
		p.bundleEntries = entries
		_, err := p.Scan(ctx, Artefact{ScanID: id, Reader: &memory{data: data}, Type: sigZIP,
			Split: &Split{Stride: int64(settings.ScanChunkSize), Overlap: int64(settings.ScanChunkOverlap)}}, emit)
		return err
	}
	retried := make(chan error, 1)
	log := slog.New(slog.NewTextHandler(t.Output(), nil))
	srv := queue.NewServer(rdb, queue.Handlers{
		Scan: func(ctx context.Context, _ *queue.Job, emit func(queue.Part) error) error {
			if err := walk(ctx, 4, emit); err != nil {
				retried <- fmt.Errorf("the first walk: %w", err)
				return nil
			}
			// Three bundles, each with its result before the walk is made again.
			for {
				n, err := rdb.HLen(ctx, "chiton:part:"+id+":done").Result()
				if err != nil || n == 3 {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			retried <- walk(ctx, 5, emit)
			return nil
		},
		Part: func(context.Context, *queue.Job, queue.Part) (queue.PartResult, error) {
			return queue.PartResult{}, nil
		},
		Finish: func(context.Context, *queue.Job) error { return nil },
	}, 2, 1, time.Second, log)
	ctx, stop := context.WithCancel(context.Background())
	stopped := make(chan error, 1)
	go func() { stopped <- srv.Run(ctx) }()
	t.Cleanup(func() {
		stop()
		if err := <-stopped; err != nil {
			t.Error(err)
		}
	})

	err := c.Reserve(t.Context(), queue.Reservation{ScanID: id, Owner: "o", QueueLimit: 100, OwnerShare: 100,
		Record: queue.Job{Via: "api", Submitter: "test", QueuedUntil: time.Now().Add(time.Hour).Unix()}})
	if err != nil {
		t.Fatal(err)
	}
	empty := hex.EncodeToString(make([]byte, 32))
	err = c.SetPhase(t.Context(), id, queue.PhaseChange{From: queue.PhaseReserved, To: queue.PhaseActive,
		SHA256: empty, SHA1: empty[:40], MD5: empty[:32], Size: int64(len(data)),
		Set: queue.Job{Stage: queue.StageScan, Task: queue.KindScan}})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Enqueue(t.Context(), queue.Task{Kind: queue.KindScan, ScanID: id}); err != nil {
		t.Fatal(err)
	}

	select {
	case err := <-retried:
		if !errors.Is(err, queue.ErrPartChanged) {
			t.Errorf("the retried walk: %v, want a changed part", err)
		}
	case <-time.After(time.Minute):
		t.Fatal("the walk was not made twice")
	}
	job, err := c.Job(t.Context(), id)
	if err != nil || job == nil || job.Outcome != queue.OutcomeFailed || job.Reason != "part_failed" {
		t.Errorf("the scan: %+v, %v", job, err)
	}
}
