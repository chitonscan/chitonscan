//go:build integration

package queue

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/hibiken/asynq"
)

// placements records the scans a server's place handler is given.
func placements(got chan string, fail error) Handlers {
	return Handlers{Place: func(_ context.Context, id string, _ json.RawMessage) error {
		got <- id
		return fail
	}}
}

func taken(t *testing.T, got chan string) string {
	t.Helper()
	select {
	case id := <-got:
		return id
	case <-time.After(10 * time.Second):
		t.Fatal("no task taken")
		return ""
	}
}

func TestCopyQueue(t *testing.T) {
	rdb := testValkey(t)
	c := NewClient(rdb)
	ctx := t.Context()
	for _, task := range []Task{
		{Kind: KindPlace, ScanID: "s3"},
		{Kind: KindPlace, ScanID: "vol", Volume: true},
	} {
		if err := c.Enqueue(ctx, task); err != nil {
			t.Fatal(err)
		}
	}
	if !queued(t, rdb, "copy", "vol:place") || !queued(t, rdb, "transfer", "s3:place") ||
		queued(t, rdb, "transfer", "vol:place") || queued(t, rdb, "copy", "s3:place") {
		t.Fatal("a place task with Volume goes on copy, and one without on transfer")
	}
	for _, id := range []string{"s3", "vol"} {
		if found, err := c.TaskQueued(ctx, KindPlace, id); err != nil || !found {
			t.Errorf("TaskQueued %s: %v, %v", id, found, err)
		}
	}

	// Each server takes its own, and the other's stays: a second is waited for, many times task_check.
	for _, tc := range []struct {
		server *Server
		got    chan string
		want   string
	}{
		{want: "s3", got: make(chan string, 4)},
		{want: "vol", got: make(chan string, 4)},
	} {
		if tc.want == "s3" {
			tc.server = NewServer(rdb, placements(tc.got, nil), 2, 1, time.Second, quiet())
		} else {
			tc.server = NewCopyServer(rdb, placements(tc.got, nil), 2, time.Second, quiet())
		}
		stop := runServer(t, tc.server)
		if id := taken(t, tc.got); id != tc.want {
			t.Errorf("took %s, want %s", id, tc.want)
		}
		select {
		case id := <-tc.got:
			t.Errorf("also took %s", id)
		case <-time.After(time.Second):
		}
		stop()
	}
}

func TestDropWaitingCopy(t *testing.T) {
	rdb := testValkey(t)
	c := NewClient(rdb)
	ctx := t.Context()
	in := asynq.NewInspectorFromRedisClient(rdb)
	add := func(id string) {
		t.Helper()
		if err := c.Enqueue(ctx, Task{Kind: KindPlace, ScanID: id, Volume: true}); err != nil {
			t.Fatal(err)
		}
	}
	drop := func(name, id string, want bool) {
		t.Helper()
		got, err := c.DropWaitingCopy(ctx, id)
		if err != nil || got != want {
			t.Errorf("%s: %v, %v, want %v", name, got, err, want)
		}
		if id != "none" && queued(t, rdb, "copy", id+":place") == want {
			t.Errorf("%s: the task is there: %v", name, !want)
		}
	}
	state := func(id string, want asynq.TaskState) {
		t.Helper()
		var last asynq.TaskState
		for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			info, err := in.GetTaskInfo("copy", id+":place")
			if err != nil {
				t.Fatal(err)
			}
			if last = info.State; last == want {
				return
			}
		}
		t.Fatalf("%s: state %v, want %v", id, last, want)
	}

	drop("before the queue is there", "none", false)
	add("pending")
	drop("pending", "pending", true)
	drop("not there", "none", false)

	// Running.
	started, release := make(chan struct{}), make(chan struct{})
	s := NewCopyServer(rdb, Handlers{Place: func(context.Context, string, json.RawMessage) error {
		started <- struct{}{}
		<-release
		return nil
	}}, 1, time.Second, quiet())
	stop := runServer(t, s)
	add("running")
	<-started
	drop("running", "running", false)
	close(release)
	stop()

	// Failed, and put back as not yet possible: waiting to be retried, and pending again once the delay ends.
	for id, fail := range map[string]error{"failed": errors.New("broken"), "notyet": ErrNotYet} {
		got := make(chan string, 1)
		s := NewCopyServer(rdb, placements(got, fail), 1, time.Second, quiet())
		s.retryDelay = time.Hour
		stop := runServer(t, s)
		add(id)
		taken(t, got)
		state(id, asynq.TaskStateRetry)
		stop()
		drop(id+", waiting to be retried", id, false)
		if err := in.RunTask("copy", id+":place"); err != nil { // as when its delay ends
			t.Fatal(err)
		}
		state(id, asynq.TaskStatePending)
		drop(id+", pending again", id, false)
	}
}

func TestCopies(t *testing.T) {
	rdb := testValkey(t)
	c := NewClient(rdb)
	ctx := t.Context()
	count := func(want int) {
		t.Helper()
		if n, err := c.Copies(ctx); err != nil || n != want {
			t.Errorf("copies: %d, %v, want %d", n, err, want)
		}
	}
	count(0)
	for _, task := range []Task{{Kind: KindPlace, ScanID: "s3"}, {Kind: KindCallback, ScanID: "c"}} {
		if err := c.Enqueue(ctx, task); err != nil {
			t.Fatal(err)
		}
	}
	count(0)

	// One retrying and one running, then one pending and one scheduled.
	started, release := make(chan struct{}, 1), make(chan struct{})
	s := NewCopyServer(rdb, Handlers{Place: func(_ context.Context, id string, _ json.RawMessage) error {
		if id == "retry" {
			return errors.New("broken")
		}
		started <- struct{}{}
		<-release
		return nil
	}}, 1, time.Second, quiet())
	s.retryDelay = time.Hour
	stop := runServer(t, s)
	t.Cleanup(func() { close(release); stop() })
	add := func(id string, opts ...asynq.Option) {
		t.Helper()
		if err := c.enqueue(ctx, Task{Kind: KindPlace, ScanID: id, Volume: true}, opts...); err != nil {
			t.Fatal(err)
		}
	}
	add("retry")
	add("running")
	<-started
	add("pending")
	add("scheduled", asynq.ProcessIn(time.Hour))
	in := asynq.NewInspectorFromRedisClient(rdb)
	var states []asynq.TaskState
	for _, id := range []string{"running", "pending", "scheduled"} {
		info, err := in.GetTaskInfo("copy", id+":place")
		if err != nil {
			t.Fatal(err)
		}
		states = append(states, info.State)
	}
	if want := []asynq.TaskState{asynq.TaskStateActive, asynq.TaskStatePending, asynq.TaskStateScheduled}; !slices.Equal(states, want) {
		t.Fatalf("states %v, want %v", states, want)
	}
	count(4)
}
