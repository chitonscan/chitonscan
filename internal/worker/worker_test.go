package worker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/engine"
	"github.com/chitonscan/chitonscan/internal/obs"
	"github.com/chitonscan/chitonscan/internal/pipeline"
	"github.com/chitonscan/chitonscan/internal/queue"
)

func clean() pipeline.Prepared {
	return pipeline.Prepared{Type: "text", Found: pipeline.PartResult{Detail: pipeline.Detail{SignatureVersion: "daily-1"}}}
}

func TestPrepareClean(t *testing.T) {
	e := newEnv(t)
	job := e.f.active("s", []byte("hello"))
	e.p.prepared = clean()
	before := time.Now()
	if err := e.w.Prepare(t.Context(), job); err != nil {
		t.Fatal(err)
	}
	j := e.f.job("s")
	if j.Stage != queue.StageScan || j.Task != queue.KindScan || j.Format != "text" || j.Outcome != "" {
		t.Errorf("job after prepare: %+v", j)
	}
	timeout := time.Duration(config.Defaults().ScanTimeout)
	if d := time.Unix(j.Deadline, 0); d.Before(before.Add(timeout).Add(-time.Second)) || d.After(time.Now().Add(timeout)) {
		t.Errorf("deadline %v, want now + scan.timeout", d)
	}
	if !e.f.running["s"] || !e.f.queued(queue.KindScan, "s") {
		t.Error("the row is running and scan is queued")
	}
	if _, ok := e.f.parts["s"][keyPrepare]; !ok {
		t.Error("what prepare found is kept under prepare")
	}
	if e.p.got.SignatureVersion != "daily-1" || e.p.got.Reader.Size() != 5 || e.p.got.Hashes.SHA256 != "ab" || e.p.got.Entropy != 6.5 {
		t.Errorf("artefact %+v", e.p.got)
	}
	// Running is set before scan is queued.
	if i := slices.Index(e.f.calls, "SetRunning"); i < 0 || i != len(e.f.calls)-1 {
		t.Errorf("calls %v", e.f.calls)
	}

	// A second take keeps the deadline of the first.
	again := e.f.job("s")
	again.Stage, again.Task = queue.StagePrepare, queue.KindPrepare
	e.f.jobs["s"].Stage = queue.StagePrepare
	time.Sleep(1100 * time.Millisecond)
	if err := e.w.Prepare(t.Context(), &again); err != nil {
		t.Fatal(err)
	}
	if e.f.job("s").Deadline != j.Deadline {
		t.Error("the deadline is set on the first take only")
	}
}

func TestPrepareQueueTimeout(t *testing.T) {
	e := newEnv(t)
	job := e.f.active("s", []byte("x"))
	job.QueuedUntil = time.Now().Add(-time.Second).Unix()
	if err := e.w.Prepare(t.Context(), job); err != nil {
		t.Fatal(err)
	}
	if j := e.f.job("s"); j.Outcome != queue.OutcomeFailed || j.Reason != queue.ReasonQueueTimeout || j.Deadline != 0 {
		t.Errorf("job %+v", j)
	}
	if !e.f.queued(queue.KindFinish, "s") || e.p.got.Reader != nil {
		t.Error("finish is queued and nothing is checked")
	}

	// Past queuedUntil, a prepare whose work had started goes on.
	e = newEnv(t)
	job = e.f.active("s", []byte("x"))
	job.QueuedUntil, job.Deadline = time.Now().Add(-time.Second).Unix(), time.Now().Add(time.Hour).Unix()
	e.p.prepared = clean()
	if err := e.w.Prepare(t.Context(), job); err != nil || e.f.job("s").Outcome != "" {
		t.Errorf("started: %v, %+v", err, e.f.job("s"))
	}
}

func TestPrepareDecides(t *testing.T) {
	for _, tc := range []struct {
		name            string
		found           pipeline.PartResult
		outcome, reason string
	}{
		{"hash match", pipeline.PartResult{Infected: true, Detail: pipeline.Detail{Findings: []pipeline.Finding{
			{Signature: "Blocklist.x", Kind: pipeline.KindMalware}}}}, queue.OutcomeInfected, ""},
		{"rejected", pipeline.PartResult{Rejected: true, Reason: queue.ReasonUnsupportedFormat}, queue.OutcomeRejected,
			queue.ReasonUnsupportedFormat},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			job := e.f.active("s", []byte("x"))
			e.p.prepared = pipeline.Prepared{Found: tc.found, Decided: true}
			matches := testutil.ToFloat64(obs.HashMatches.WithLabelValues("blocklist"))
			if err := e.w.Prepare(t.Context(), job); err != nil {
				t.Fatal(err)
			}
			j := e.f.job("s")
			if j.Outcome != tc.outcome || j.Reason != tc.reason || j.Stage != queue.StagePrepare {
				t.Errorf("job %+v", j)
			}
			if !e.f.queued(queue.KindFinish, "s") || e.f.queued(queue.KindScan, "s") || e.f.running["s"] {
				t.Errorf("finish only: %v", e.f.tasks)
			}
			if tc.found.Infected && testutil.ToFloat64(obs.HashMatches.WithLabelValues("blocklist")) != matches+1 {
				t.Error("a blocklist match is counted")
			}
		})
	}
}

// A scan decided while prepare runs (a cancel) ends with finish queued, and the scan is not queued.
func TestPrepareDecidedMidway(t *testing.T) {
	e := newEnv(t)
	job := e.f.active("s", []byte("x"))
	e.p.prepared = clean()
	e.f.jobs["s"].Outcome, e.f.jobs["s"].Reason = queue.OutcomeFailed, queue.ReasonCancelled
	if err := e.w.Prepare(t.Context(), job); err != nil {
		t.Fatal(err)
	}
	if !e.f.queued(queue.KindFinish, "s") || e.f.queued(queue.KindScan, "s") || e.f.running["s"] {
		t.Errorf("tasks %v, running %v", e.f.tasks, e.f.running["s"])
	}
}

// Each dependency down is not yet possible; anything else counts towards max_attempts.
func TestDependencyDown(t *testing.T) {
	for _, tc := range []struct {
		name    string
		set     func(e *env)
		notYet  bool
		handler string
	}{
		{"valkey", func(e *env) { e.f.fail["SetPhase"] = fmt.Errorf("queue: %w", down) }, true, "prepare"},
		{"postgres", func(e *env) { e.f.fail["SetRunning"] = fmt.Errorf("records: %w", down) }, true, "prepare"},
		{"s3 open", func(e *env) { e.f.fail["Get"] = fmt.Errorf("store: %w", down) }, true, "prepare"},
		{"inspector down", func(e *env) { e.p.err = errors.New("type detection"); e.inspector.err = down }, true, "prepare"},
		{"inspector up", func(e *env) { e.p.err = errors.New("type detection") }, false, "prepare"},
		{"clamd not ready", func(e *env) { e.w.Signatures.err = errors.New("no") }, true, "scan"},
		{"clamd down", func(e *env) { e.p.err = fmt.Errorf("pipeline: scan: %w", down); e.clamd.err = down }, true, "scan"},
		{"clamd busy", func(e *env) { e.p.err = errors.New("scan"); e.clamd.err = engine.ErrNoSlot }, false, "scan"},
		{"clamd up", func(e *env) { e.p.err = fmt.Errorf("pipeline: scan: %w", down) }, false, "scan"},
		{"finish postgres", func(e *env) { e.f.fail["RecordsComplete"] = fmt.Errorf("records: %w", down) }, true, "finish"},
		{"finish s3", func(e *env) { e.f.fail["DeleteScan"] = fmt.Errorf("store: %w", down) }, true, "finish"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			job := e.f.active("s", []byte("x"))
			e.p.prepared = clean()
			e.p.result = &pipeline.PartResult{}
			tc.set(e)
			var err error
			switch tc.handler {
			case "prepare":
				err = e.w.Prepare(t.Context(), job)
			case "scan":
				err = e.w.Scan(t.Context(), job, nil)
			case "finish":
				job.Outcome = queue.OutcomeClean
				err = e.w.Finish(t.Context(), job)
			}
			if err == nil {
				t.Fatal("no error")
			}
			if got := errors.Is(err, queue.ErrNotYet); got != tc.notYet {
				t.Errorf("%v: not yet %v, want %v", err, got, tc.notYet)
			}
		})
	}
}

// A stopping worker's task goes back at once, without using a retry.
func TestStopping(t *testing.T) {
	e := newEnv(t)
	job := e.f.active("s", []byte("x"))
	e.w.retryDelay = time.Hour
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	e.p.err = context.Canceled
	if err := e.w.Scan(ctx, job, nil); !errors.Is(err, queue.ErrNotYet) {
		t.Errorf("%v, want not yet", err)
	}
	e.f.fail["SetPhase"] = fmt.Errorf("queue: %w", down)
	start := time.Now()
	if err := e.w.Prepare(ctx, job); !errors.Is(err, queue.ErrNotYet) || time.Since(start) > time.Second {
		t.Errorf("%v after %v, want not yet at once", err, time.Since(start))
	}
}

func TestScanWhole(t *testing.T) {
	e := newEnv(t)
	job := e.f.active("s", []byte("x"))
	job.Format = "zip"
	e.f.passwords["s"] = []string{"pw", "second", "third"}
	e.p.result = &pipeline.PartResult{Infected: true, Detail: pipeline.Detail{Findings: []pipeline.Finding{
		{Signature: "Eicar-Signature", Kind: pipeline.KindMalware, Severity: pipeline.SeverityCritical}}}}
	if err := e.w.Scan(t.Context(), job, nil); err != nil {
		t.Fatal(err)
	}
	// All of them, in the order they were given.
	if !slices.Equal(e.p.got.Passwords, []obs.Secret{"pw", "second", "third"}) || e.p.got.Type != "zip" {
		t.Errorf("artefact %+v", e.p.got)
	}
	// A password given for the scan means the verdict is not cached, whether or not it was needed.
	if got := fmt.Sprint(e.f.calls); got != "[SetNoCache PartDone whole true]" {
		t.Errorf("calls %s", got)
	}
	if j := e.f.job("s"); j.Outcome != queue.OutcomeInfected || !e.f.queued(queue.KindFinish, "s") {
		t.Errorf("a whole scan decides inline: %+v", j)
	}
}

func TestScanWalkEnds(t *testing.T) {
	e := newEnv(t)
	job := e.f.active("s", []byte("x"))
	e.f.jobs["s"].Stage = queue.StageScan
	e.p.result = nil // the parts went through emit
	if err := e.w.Scan(t.Context(), job, nil); err != nil {
		t.Fatal(err)
	}
	if got := e.f.calls[0]; got != "PartDone walk true" {
		t.Errorf("calls %v", e.f.calls)
	}
}

// A whole scan that could not look at all of an archive keeps what it found, records the split, and walks.
func TestScanWalksInstead(t *testing.T) {
	e := newEnv(t)
	job := e.f.active("s", []byte("x"))
	e.f.jobs["s"].Stage = queue.StageScan
	e.p.walk = &pipeline.Split{Stride: 40, Overlap: 8}
	if err := e.w.Scan(t.Context(), job, nil); err != nil {
		t.Fatal(err)
	}
	if len(e.f.calls) < 3 || e.f.calls[0] != "PartDone whole false" || !strings.HasPrefix(e.f.calls[1], "SetPhase") ||
		e.f.calls[2] != "PartDone walk true" {
		t.Errorf("calls %v", e.f.calls)
	}
	if got := e.f.job("s").Split; got != `{"stride":40,"overlap":8}` {
		t.Errorf("split %q", got)
	}
	// A retry goes straight to the walk.
	again := e.f.job("s")
	e.f.calls = nil
	if err := e.w.Scan(t.Context(), &again, nil); err != nil {
		t.Fatal(err)
	}
	if len(e.f.calls) == 0 || e.f.calls[0] != "PartDone walk true" {
		t.Errorf("a retry: %v", e.f.calls)
	}
}

// The split of an archive that is to be walked is recorded with the stage.
func TestPrepareRecordsSplit(t *testing.T) {
	e := newEnv(t)
	job := e.f.active("s", []byte("x"))
	e.p.prepared = pipeline.Prepared{Type: "zip", Split: &pipeline.Split{Stride: 40, Overlap: 8}}
	if err := e.w.Prepare(t.Context(), job); err != nil {
		t.Fatal(err)
	}
	if got := e.f.job("s"); got.Split != `{"stride":40,"overlap":8}` || got.Format != "zip" {
		t.Errorf("job %+v", got)
	}
}

// A part is read against the hash it was written with.
func TestPartsHash(t *testing.T) {
	e := newEnv(t)
	parts := Parts{Store: e.f}
	sum, err := parts.PutPart(t.Context(), "s", 0, strings.NewReader("what was written"))
	if err != nil {
		t.Fatal(err)
	}
	read := func(want string) error {
		body, err := parts.OpenPart(t.Context(), "s", 0, want)
		if err != nil {
			return err
		}
		defer func() { _ = body.Close() }()
		_, err = io.ReadAll(body)
		return err
	}
	if err := read(sum); err != nil {
		t.Error(err)
	}
	if err := read(strings.Repeat("0", 64)); !errors.Is(err, errPartChanged) {
		t.Errorf("a changed part: %v", err)
	}
	body, err := parts.OpenPartRange(t.Context(), "s", 0, 5, 3)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(body); err != nil || string(got) != "was" {
		t.Errorf("a range: %q, %v", got, err)
	}
}

func TestPart(t *testing.T) {
	e := newEnv(t)
	job := e.f.active("s", []byte("x"))
	e.p.part = pipeline.PartResult{Detail: pipeline.Detail{Discarded: []string{"Heuristics.Broken.X"}}}
	got, err := e.w.Part(t.Context(), job, queue.Part{N: 3})
	if err != nil || !strings.Contains(string(got.Detail), "Heuristics.Broken.X") {
		t.Fatalf("%+v, %v", got, err)
	}
	// What was set aside is in the timeline.
	if got := fmt.Sprint(e.f.calls); got != "[Event s reply_discarded map[part:3 signature:Heuristics.Broken.X]]" {
		t.Errorf("calls %s", got)
	}
	e.f.fail["Event"] = down
	e.w.retryDelay = 0
	if _, err := e.w.Part(t.Context(), job, queue.Part{N: 3}); err == nil {
		t.Error("a part whose timeline entry was not written")
	}
}

// The split is recorded before anything is cut, and a retry uses the record's, not the settings'.
func TestScanSplit(t *testing.T) {
	e := newEnv(t)
	job := e.f.active("s", []byte("x"))
	e.f.jobs["s"].Stage = queue.StageScan
	e.p.split = &pipeline.Split{Stride: 40, Overlap: 8}
	if err := e.w.Scan(t.Context(), job, nil); err != nil {
		t.Fatal(err)
	}
	if got := e.f.job("s").Split; got != `{"stride":40,"overlap":8}` || !strings.HasPrefix(e.f.calls[0], "SetPhase") {
		t.Errorf("split %q, calls %v", got, e.f.calls)
	}
	if e.p.got.Split == nil || !reflect.DeepEqual(*e.p.got.Split, pipeline.Split{Stride: 40, Overlap: 8}) {
		t.Errorf("artefact's split %+v", e.p.got.Split)
	}

	again := e.f.job("s")
	e.p.split = &pipeline.Split{Stride: 99}
	if err := e.w.Scan(t.Context(), &again, nil); err != nil {
		t.Fatal(err)
	}
	if e.p.got.Split == nil || !reflect.DeepEqual(*e.p.got.Split, pipeline.Split{Stride: 40, Overlap: 8}) {
		t.Errorf("a retry's split %+v", e.p.got.Split)
	}

	again.Split = "{"
	if err := e.w.Scan(t.Context(), &again, nil); err == nil {
		t.Error("a split that cannot be read")
	}
}

func TestFinish(t *testing.T) {
	e := newEnv(t)
	job := e.f.active("s", []byte("hello"))
	job.Format = "text"
	e.f.jobs["s"].Outcome = queue.OutcomeInfected
	job.Outcome = queue.OutcomeInfected
	found, _ := pipeline.PartResult{Infected: true, Detail: pipeline.Detail{SignatureVersion: "daily-1",
		Caution: []string{"mismatch"}, Findings: []pipeline.Finding{
			{Signature: "Eicar-Signature", Kind: pipeline.KindMalware, Severity: pipeline.SeverityCritical}}}}.Queue()
	e.f.parts["s"] = map[string]queue.PartResult{keyWhole: found}

	completed := obs.ScansCompleted.WithLabelValues("api", queue.OutcomeInfected)
	n := testutil.ToFloat64(completed)
	for range 2 {
		if err := e.w.Finish(t.Context(), job); err != nil {
			t.Fatal(err)
		}
	}
	row := e.f.rows["s"]
	if row.Outcome != queue.OutcomeInfected || row.Mode != pipeline.ModeWhole || row.SignatureVersion != "daily-1" ||
		row.DetectedType != "text" || row.Size == nil || *row.Size != 5 || row.SHA256 != "ab" || !row.Caution ||
		len(row.Findings) != 1 || row.Findings[0].Signature != "Eicar-Signature" || row.CallbackPending {
		t.Errorf("row %+v", row)
	}
	if got := strings.Join(e.f.calls, ","); got != "RecordsComplete,Finished,Publish,DeleteScan,Complete,Finished,Publish,DeleteScan,Complete" {
		t.Errorf("order: %s", got)
	}
	if len(e.f.objects) != 0 || e.f.job("s").Phase != queue.PhaseDone {
		t.Error("the artefact is deleted and the scan is done")
	}
	if testutil.ToFloat64(completed) != n+1 {
		t.Error("a scan is counted once, however often finish runs")
	}
}

func TestFinishGaveUp(t *testing.T) {
	e := newEnv(t)
	job := e.f.active("s", []byte("x"))
	if err := e.w.FinishGaveUp(t.Context(), job); err != nil {
		t.Fatal(err)
	}
	if row := e.f.rows["s"]; row.Outcome != queue.OutcomeFailed || row.Reason != queue.ReasonFinishFailed ||
		len(row.Findings) != 0 || row.SHA256 != "ab" {
		t.Errorf("no outcome: row %+v", row)
	}
	if j := e.f.job("s"); j.Outcome != queue.OutcomeFailed || j.Reason != queue.ReasonFinishFailed || j.Phase != queue.PhaseDone {
		t.Errorf("job %+v", j)
	}

	e = newEnv(t)
	job = e.f.active("s", []byte("x"))
	job.Outcome, job.Reason = queue.OutcomeRejected, queue.ReasonEngineLimit
	e.f.jobs["s"].Outcome = job.Outcome
	if err := e.w.FinishGaveUp(t.Context(), job); err != nil {
		t.Fatal(err)
	}
	if row := e.f.rows["s"]; row.Outcome != queue.OutcomeRejected || row.Reason != queue.ReasonEngineLimit {
		t.Errorf("decided: row %+v", row)
	}
}

func TestSignatures(t *testing.T) {
	v := &versioner{err: down}
	s := NewSignatures(v)
	if s.Ready() == nil {
		t.Error("ready before the first VERSION")
	}
	s.check(t.Context())
	if s.Ready() == nil {
		t.Error("ready with clamd down")
	}
	built := time.Now().Add(-time.Hour)
	v.v, v.err = engine.Version{Engine: "1.5.1", Signature: "daily-2", BuiltAt: built}, nil
	s.check(t.Context())
	if s.Ready() != nil || s.Version().Signature != "daily-2" {
		t.Errorf("after VERSION: %v, %+v", s.Ready(), s.Version())
	}
	if age := testutil.ToFloat64(obs.SignatureAge); age < 3599 || age > 3700 {
		t.Errorf("signature_age_seconds %v", age)
	}
	// A slot held by a long scan is not clamd being down.
	v.err = fmt.Errorf("%w: %w", engine.ErrNoSlot, context.DeadlineExceeded)
	s.check(t.Context())
	if s.Ready() != nil {
		t.Error("no free slot made the watch unready")
	}
	v.err = down
	s.check(t.Context())
	if s.Ready() == nil || s.Version().Signature != "daily-2" {
		t.Error("clamd down: not ready, keeping the version it had")
	}
	// The test signatures have no version, and are loaded.
	v.v, v.err = engine.Version{Engine: "1.5.5"}, nil
	s.check(t.Context())
	if s.Ready() != nil {
		t.Error("not ready without a signature version")
	}
}

// hangingClamd answers PING and VERSION, and takes a scan's stream but never replies to it, as clamd stuck on a file.
func hangingClamd(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "clamd.sock")
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				cmd := make([]byte, 0, 16)
				b := make([]byte, 1)
				for {
					if _, err := c.Read(b); err != nil {
						return
					}
					if b[0] == 0 {
						break
					}
					cmd = append(cmd, b[0])
				}
				switch string(cmd) {
				case "zPING":
					_, _ = c.Write([]byte("PONG\x00"))
				case "zVERSION":
					_, _ = c.Write([]byte("ClamAV 1.5.5\x00"))
				default: // zINSTREAM: read until the worker gives up
					buf := make([]byte, 64<<10)
					for {
						if _, err := c.Read(buf); err != nil {
							return
						}
					}
				}
			}()
		}
	}()
	return path
}

// A file that hangs clamd is not "not yet possible": every attempt ends at the engine's ceiling and counts, so the
// queue gives the scan task up at max_attempts and decides the scan part_failed (queue's TestWrapper), rather than
// retrying it for ever.
func TestHangingClamdCountsEachAttempt(t *testing.T) {
	e := newEnv(t)
	eng := engine.New(hangingClamd(t), 1, 100*time.Millisecond)
	e.w.Engine = eng
	e.w.Signatures = NewSignatures(eng)
	e.w.Signatures.check(t.Context())
	e.w.Pipeline = pipeline.New(nil, eng, nil, nil, 1, config.Defaults)
	e.w.retryDelay = time.Hour // a not-yet-possible answer would wait, and the test would time out
	e.f.profile = e.w.profile(t.Context())
	job := e.f.active("s", []byte("stuck"))
	for attempt := range config.MaxAttempts + 1 {
		start := time.Now()
		err := e.w.Scan(t.Context(), job, nil)
		if err == nil || errors.Is(err, queue.ErrNotYet) {
			t.Fatalf("attempt %d: %v, want an error that counts", attempt, err)
		}
		if !strings.Contains(err.Error(), "ceiling") {
			t.Fatalf("attempt %d: %v, want the engine's ceiling", attempt, err)
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Fatalf("attempt %d took %v, want about the ceiling", attempt, d)
		}
	}
	if len(e.f.calls) != 0 {
		t.Errorf("nothing is recorded for a scan that did not end: %v", e.f.calls)
	}
}
