package config

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeSource returns the settings it holds, or err; each Load can be held until release is closed.
type fakeSource struct {
	mu       sync.Mutex
	settings string
	err      error
	loads    int
	hold     chan struct{} // when set, Load waits on it
	loading  chan struct{} // when set, Load signals it first
}

func (f *fakeSource) set(settings string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.settings, f.err = settings, err
}

func (f *fakeSource) Load(ctx context.Context, role Role) (Raw, error) {
	f.mu.Lock()
	f.loads++
	hold, loading, settings, err := f.hold, f.loading, f.settings, f.err
	f.mu.Unlock()
	if loading != nil {
		loading <- struct{}{}
	}
	if hold != nil {
		select {
		case <-hold:
		case <-ctx.Done():
			return Raw{}, ctx.Err()
		}
	}
	return Raw{Settings: json.RawMessage(settings)}, err
}

func (f *fakeSource) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.loads
}

// fakeNotifier returns from Next once for each value sent on c, and counts the calls to Next.
type fakeNotifier struct {
	c     chan struct{}
	calls *atomic.Int32
}

func (n fakeNotifier) Next(ctx context.Context) error {
	if n.calls != nil {
		n.calls.Add(1)
	}
	select {
	case <-n.c:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func newTestReloader(t *testing.T, src *fakeSource) (*Reloader, fakeNotifier, chan *Snapshot) {
	t.Helper()
	n := fakeNotifier{c: make(chan struct{}), calls: new(atomic.Int32)}
	r := NewReloader(RoleWorker, testDeployment(t), src, n, slog.New(slog.DiscardHandler))
	changed := make(chan *Snapshot, 10)
	r.OnChange(func(old, new *Snapshot) { changed <- new })
	if err := r.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	go r.Run(t.Context())
	return r, n, changed
}

func waitChange(t *testing.T, c chan *Snapshot) *Snapshot {
	t.Helper()
	select {
	case s := <-c:
		return s
	case <-time.After(5 * time.Second):
		t.Fatal("no OnChange")
		return nil
	}
}

// waitStatus waits until the Reloader's Status meets ok.
func waitStatus(t *testing.T, r *Reloader, ok func(Status) bool) Status {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if s := r.Status(); ok(s) {
			return s
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("status never as expected: %+v", r.Status())
	return Status{}
}

func TestReloadReplaces(t *testing.T) {
	src := &fakeSource{settings: `{"scan.timeout": "1h"}`}
	r, n, changed := newTestReloader(t, src)
	first := r.Current()
	if time.Duration(first.Settings.ScanTimeout) != time.Hour || r.Status().LoadedAt.IsZero() {
		t.Fatalf("first snapshot %+v, status %+v", first.Settings.ScanTimeout, r.Status())
	}
	src.set(`{"scan.timeout": "30m"}`, nil)
	n.c <- struct{}{}
	s := waitChange(t, changed)
	if s != r.Current() || time.Duration(s.Settings.ScanTimeout) != 30*time.Minute {
		t.Errorf("reloaded snapshot %v", time.Duration(s.Settings.ScanTimeout))
	}
}

func TestReloadKeepsLastGood(t *testing.T) {
	src := &fakeSource{settings: `{"scan.timeout": "1h"}`}
	r, n, changed := newTestReloader(t, src)
	good := r.Current()

	src.set(`{}`, errors.New("connection refused"))
	n.c <- struct{}{}
	st := waitStatus(t, r, func(s Status) bool { return s.Error != "" })
	if r.Current() != good || st.LoadedAt != good.LoadedAt {
		t.Error("a failed load replaced the snapshot")
	}

	src.set(`{"scan.timeout": "48h"}`, nil)
	n.c <- struct{}{}
	st = waitStatus(t, r, func(s Status) bool { return len(s.Violations) > 0 })
	if r.Current() != good || st.Error != "" || !slices.Equal(ruleNames(st.Violations), []string{"scan_timeout"}) {
		t.Errorf("a broken rule: current replaced or status %+v", st)
	}

	src.set(`{"scan.timeout": "soon"}`, nil)
	n.c <- struct{}{}
	st = waitStatus(t, r, func(s Status) bool { return s.Error != "" })
	if r.Current() != good || len(st.Violations) != 0 {
		t.Errorf("a value that does not decode: status %+v", st)
	}

	src.set(`{"scan.timeout": "3h"}`, nil)
	n.c <- struct{}{}
	waitChange(t, changed)
	if st := r.Status(); st.Error != "" || len(st.Violations) != 0 {
		t.Errorf("a good reload did not clear the status: %+v", st)
	}
	select {
	case <-changed:
		t.Error("OnChange called for a failed reload")
	default:
	}
}

func TestReloadRestartSettings(t *testing.T) {
	src := &fakeSource{settings: `{"archive.depth": 4}`}
	r, n, changed := newTestReloader(t, src)
	src.set(`{"archive.depth": 8, "scan.pua": true, "scan.timeout": "1h"}`, nil)
	n.c <- struct{}{}
	s := waitChange(t, changed)
	if s.Settings.ArchiveDepth != 4 || s.Settings.ScanPUA || time.Duration(s.Settings.ScanTimeout) != time.Hour {
		t.Errorf("restart settings changed or reload setting not: %+v", s.Settings)
	}
	if want := []string{"scan.pua", "archive.depth"}; !slices.Equal(s.Pending, want) || !slices.Equal(r.Status().Pending, want) {
		t.Errorf("pending %v, status %v, want %v", s.Pending, r.Status().Pending, want)
	}
	src.set(`{"archive.depth": 4}`, nil)
	n.c <- struct{}{}
	if s := waitChange(t, changed); len(s.Pending) != 0 {
		t.Errorf("pending %v after the stored value went back", s.Pending)
	}
}

func TestReloadMergesNotifications(t *testing.T) {
	src := &fakeSource{settings: `{}`}
	r, n, changed := newTestReloader(t, src)
	_ = r
	hold, loading := make(chan struct{}), make(chan struct{})
	src.mu.Lock()
	src.hold, src.loading = hold, loading
	src.mu.Unlock()

	n.c <- struct{}{}
	<-loading // the first reload is running
	for range 3 {
		n.c <- struct{}{}
	}
	// A send returns when Next receives it, before the goroutine has signalled the reload. Its fifth call to Next
	// means all three have been signalled, so they can only merge into one more reload.
	for n.calls.Load() < 5 {
		time.Sleep(time.Millisecond)
	}
	src.mu.Lock()
	src.hold, src.loading = nil, nil
	src.mu.Unlock()
	close(hold)
	waitChange(t, changed)
	waitChange(t, changed)
	time.Sleep(100 * time.Millisecond)
	if got := src.count(); got != 3 { // Start, the first reload, one merged reload
		t.Errorf("%d loads, want 3", got)
	}
}

func TestStartRetriesUntilUsable(t *testing.T) {
	src := &fakeSource{settings: `{"audit.retention_days": 0}`}
	r := NewReloader(RoleWorker, testDeployment(t), src, fakeNotifier{}, slog.New(slog.DiscardHandler))
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if err := r.Start(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Start = %v, want the context's error", err)
	}
	if r.Current() != nil || !slices.Equal(ruleNames(r.Status().Violations), []string{"audit_retention"}) {
		t.Errorf("status %+v", r.Status())
	}
}

// slowNotifier's Next returns a while after ctx ends, and records that it has.
type slowNotifier struct{ returned atomic.Bool }

func (n *slowNotifier) Next(ctx context.Context) error {
	<-ctx.Done()
	time.Sleep(50 * time.Millisecond)
	n.returned.Store(true)
	return ctx.Err()
}

func TestRunWaitsForNext(t *testing.T) {
	n := &slowNotifier{}
	r := NewReloader(RoleWorker, testDeployment(t), &fakeSource{settings: `{}`}, n, slog.New(slog.DiscardHandler))
	if err := r.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	r.Run(ctx)
	if !n.returned.Load() {
		t.Error("Run returned before its call to Next")
	}
}
