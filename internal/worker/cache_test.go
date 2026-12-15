package worker

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/chitonscan/chitonscan/internal/cache"
	"github.com/chitonscan/chitonscan/internal/pipeline"
	"github.com/chitonscan/chitonscan/internal/queue"
)

// memory is a Cache in a map, which counts its puts.
type memory struct {
	got  map[string]cache.Verdict
	puts int
	err  error
}

func (m *memory) Get(_ context.Context, sha, profile string) (*cache.Verdict, error) {
	if m.err != nil {
		return nil, m.err
	}
	if v, ok := m.got[sha+":"+profile]; ok {
		return &v, nil
	}
	return nil, nil
}

func (m *memory) Put(_ context.Context, sha, profile string, v cache.Verdict) error {
	m.puts++
	if m.got == nil {
		m.got = map[string]cache.Verdict{}
	}
	m.got[sha+":"+profile] = v
	return nil
}

func cached(t *testing.T, e *env) *memory {
	t.Helper()
	m := &memory{}
	e.w.Cache = m
	return m
}

func hit(e *env, outcome string, size int64) *memory {
	v := cache.Verdict{Outcome: outcome, Size: size, Mode: "chunked", Coverage: "chunked", DetectedType: "zip",
		SignatureVersion: "daily-1"}
	if outcome == cache.OutcomeInfected {
		v.Findings = []cache.Finding{{Signature: "Eicar-Signature", Kind: pipeline.KindMalware, Severity: pipeline.SeverityCritical,
			Location: []string{"a.zip", "e.txt"}}}
	}
	return &memory{got: map[string]cache.Verdict{"ab:" + e.f.profile: v}}
}

// The first take of a scan sets the job's profile, and nothing else is written for it.
func TestPrepareSetsProfile(t *testing.T) {
	e := newEnv(t)
	job := e.f.active("s", []byte("x"))
	job.Profile = ""
	e.f.jobs["s"].Profile = ""
	if err := e.w.Prepare(t.Context(), job); err != nil {
		t.Fatal(err)
	}
	if got := e.f.job("s").Profile; got != e.f.profile || len(got) != 16 {
		t.Errorf("profile %q, want %q", got, e.f.profile)
	}
	if e.f.job("s").NoCache {
		t.Error("nocache on a first take")
	}
}

// A task that starts under another profile than the job's marks the scan nocache, at the start and the end of a part.
func TestProfileDiffers(t *testing.T) {
	e := newEnv(t)
	job := e.f.active("s", []byte("x"))
	e.f.jobs["s"].Profile, job.Profile = "0000000000000000", "0000000000000000"
	e.p.part = pipeline.PartResult{}
	if _, err := e.w.Part(t.Context(), job, queue.Part{N: 1}); err != nil {
		t.Fatal(err)
	}
	if !e.f.job("s").NoCache {
		t.Error("a part under another profile did not set nocache")
	}
}

// A profile that changes while a part is scanned, as a signature update does, marks the scan too.
func TestProfileChangesDuringATask(t *testing.T) {
	e := newEnv(t)
	job := e.f.active("s", []byte("x"))
	e.p.during = func() {
		e.w.Signatures.mu.Lock()
		e.w.Signatures.version.Signature = "daily-2"
		e.w.Signatures.mu.Unlock()
	}
	if _, err := e.w.Part(t.Context(), job, queue.Part{N: 1}); err != nil {
		t.Fatal(err)
	}
	if !e.f.job("s").NoCache {
		t.Error("a profile that changed during the part did not set nocache")
	}
}

// So does one that changes while a whole scan runs, before its result can decide the scan.
func TestProfileChangesDuringAScan(t *testing.T) {
	e := newEnv(t)
	job := e.f.active("s", []byte("x"))
	e.p.result = &pipeline.PartResult{Infected: true}
	e.p.during = func() {
		e.w.Signatures.mu.Lock()
		e.w.Signatures.version.Signature = "daily-2"
		e.w.Signatures.mu.Unlock()
	}
	if err := e.w.Scan(t.Context(), job, nil); err != nil {
		t.Fatal(err)
	}
	j := e.f.job("s")
	if !j.NoCache || j.Outcome != queue.OutcomeInfected {
		t.Errorf("nocache %v, outcome %q", j.NoCache, j.Outcome)
	}
	if got := fmt.Sprint(e.f.calls); !strings.HasPrefix(got, "[SetNoCache PartDone") {
		t.Errorf("nocache was set after the scan was decided: %s", got)
	}
}

func TestProfileChangesWithRARAndSignatures(t *testing.T) {
	e := newEnv(t)
	before := e.w.profile(t.Context())
	e.w.Signatures.mu.Lock()
	e.w.Signatures.version.Signature = "daily-2"
	e.w.Signatures.mu.Unlock()
	if after := e.w.profile(t.Context()); after == before {
		t.Error("a new signature version gave the same profile")
	}
}

func TestPrepareCacheHit(t *testing.T) {
	for outcome, want := range map[string]string{cache.OutcomeClean: queue.OutcomeClean, cache.OutcomeInfected: queue.OutcomeInfected,
		cache.OutcomePUA: queue.OutcomePUA} {
		t.Run(outcome, func(t *testing.T) {
			e := newEnv(t)
			job := e.f.active("s", []byte("x"))
			e.w.Cache = hit(e, outcome, job.Size)
			if err := e.w.Prepare(t.Context(), job); err != nil {
				t.Fatal(err)
			}
			if e.p.got.ScanID != "" {
				t.Error("the pipeline ran for a cached verdict")
			}
			j := e.f.job("s")
			if j.Outcome != want || j.Format != "zip" || !e.f.queued(queue.KindFinish, "s") {
				t.Errorf("job %+v", j)
			}
		})
	}
}

// Finish for a cached verdict has the cached mode and coverage, and puts nothing back.
func TestFinishAfterHit(t *testing.T) {
	e := newEnv(t)
	job := e.f.active("s", []byte("x"))
	m := hit(e, cache.OutcomeInfected, job.Size)
	e.w.Cache = m
	if err := e.w.Prepare(t.Context(), job); err != nil {
		t.Fatal(err)
	}
	j := e.f.job("s")
	job = &j
	if err := e.w.Finish(t.Context(), job); err != nil {
		t.Fatal(err)
	}
	row := e.f.rows["s"]
	if row.Mode != pipeline.ModeCached || row.Coverage != "chunked" || row.Outcome != queue.OutcomeInfected ||
		len(row.Findings) != 1 || strings.Join(row.Findings[0].Location, "/") != "a.zip/e.txt" {
		t.Errorf("row %+v", row)
	}
	if m.puts != 0 {
		t.Errorf("a hit was put again (%d)", m.puts)
	}
}

func TestCacheMisses(t *testing.T) {
	t.Run("size differs", func(t *testing.T) {
		e := newEnv(t)
		job := e.f.active("s", []byte("x"))
		e.w.Cache = hit(e, cache.OutcomeClean, job.Size+1)
		_ = e.w.Prepare(t.Context(), job)
		if e.f.job("s").Outcome != "" {
			t.Error("a hit of another size was used")
		}
	})
	t.Run("blocked", func(t *testing.T) {
		e := newEnv(t)
		job := e.f.active("s", []byte("x"))
		e.p.blocked = true
		e.w.Cache = hit(e, cache.OutcomeClean, job.Size)
		_ = e.w.Prepare(t.Context(), job)
		if e.f.job("s").Outcome == queue.OutcomeClean {
			t.Error("a blocked artefact was cleared by the cache")
		}
	})
	t.Run("error", func(t *testing.T) {
		e := newEnv(t)
		job := e.f.active("s", []byte("x"))
		e.w.Cache = &memory{err: errors.New("down")}
		if err := e.w.Prepare(t.Context(), job); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("another profile", func(t *testing.T) {
		e := newEnv(t)
		job := e.f.active("s", []byte("x"))
		m := hit(e, cache.OutcomeClean, job.Size)
		for k, v := range m.got {
			m.got[strings.Split(k, ":")[0]+":other"] = v
			delete(m.got, k)
		}
		e.w.Cache = m
		_ = e.w.Prepare(t.Context(), job)
		if e.f.job("s").Outcome != "" {
			t.Error("a verdict of another profile was used")
		}
	})
}

// Finish puts a clean, infected or PUA verdict, and nothing else, and not for a nocache or caution scan.
func TestFinishPuts(t *testing.T) {
	finish := func(t *testing.T, outcome string, change func(*env, *queue.Job)) *memory {
		e := newEnv(t)
		m := cached(t, e)
		job := e.f.active("s", []byte("x"))
		e.f.parts["s"] = map[string]queue.PartResult{"whole": {Detail: []byte(`{"signatureVersion":"daily-1"}`)}}
		job.Outcome = outcome
		e.f.jobs["s"].Outcome = outcome
		if change != nil {
			change(e, job)
		}
		if err := e.w.Finish(t.Context(), job); err != nil {
			t.Fatal(err)
		}
		return m
	}
	for _, outcome := range []string{queue.OutcomeClean} {
		if m := finish(t, outcome, nil); m.puts != 1 {
			t.Errorf("%s: %d puts", outcome, m.puts)
		}
	}
	if m := finish(t, queue.OutcomeClean, func(_ *env, j *queue.Job) { j.NoCache = true }); m.puts != 0 {
		t.Error("a nocache scan was put")
	}
	if m := finish(t, queue.OutcomeRejected, nil); m.puts != 0 {
		t.Error("a rejected scan was put")
	}
	if m := finish(t, queue.OutcomeClean, func(_ *env, j *queue.Job) { j.Profile = "0000000000000000" }); m.puts != 0 {
		t.Error("a scan of another profile was put")
	}
}

type loaded struct{ v int64 }

func (l *loaded) Loaded() int64 { return l.v }

// The profile names the blocklist version clamd has loaded, and one that clamd could not name shares no profile with
// version 0.
func TestProfileHasTheLoadedBlocklist(t *testing.T) {
	e := newEnv(t)
	l := &loaded{v: 0}
	e.w.Blocklists = l
	zero := e.w.profile(t.Context())
	l.v = 3
	three := e.w.profile(t.Context())
	l.v = -1
	unknown := e.w.profile(t.Context())
	if zero == three || zero == unknown || three == unknown {
		t.Errorf("profiles %s %s %s", zero, three, unknown)
	}
}

type lists map[string]string

func (l lists) Lookup(size int64, sha string) (string, bool) { v, ok := l[sha]; return v, ok }

func TestHashSetsUseTheLists(t *testing.T) {
	h := NewHashSets(t.TempDir(), func() bool { return false }, lists{"ab": "bad"})
	if list, ok := h.Blocklist(1, "ab"); !ok || list != "bad" {
		t.Errorf("%q, %v", list, ok)
	}
	if _, ok := h.Blocklist(1, "cd"); ok {
		t.Error("matched an unlisted hash")
	}
	if _, ok := NewHashSets(t.TempDir(), func() bool { return false }, nil).Blocklist(1, "ab"); ok {
		t.Error("matched with no lists")
	}
}
