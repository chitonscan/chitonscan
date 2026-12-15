package blocklist

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/chitonscan/chitonscan/internal/engine"
	"github.com/chitonscan/chitonscan/internal/obs"
)

const (
	h1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	h2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func TestFile(t *testing.T) {
	s := NewSet(7, []Entry{{"zeta", h2, -1}, {"alpha", h2, 12}, {"alpha", h1, -1}})
	b, err := s.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	want := h1 + ":*:Blocklist.alpha:73\n" + h2 + ":12:Blocklist.alpha\n" + h2 + ":*:Blocklist.zeta:73\n"
	sum := sha256.Sum256([]byte("chitonscan-blocklist:7"))
	want += hex.EncodeToString(sum[:]) + ":22:ChitonScan.BlocklistVersion.7\n"
	if string(b) != want {
		t.Errorf("file:\n%s\nwant:\n%s", b, want)
	}
	b2, _ := NewSet(7, []Entry{{"alpha", h1, -1}, {"alpha", h2, 12}, {"zeta", h2, -1}}).Bytes()
	if string(b) != string(b2) {
		t.Error("the same set in another order gave other bytes")
	}
	empty, err := NewSet(0, nil).Bytes()
	if err != nil || strings.Count(string(empty), "\n") != 1 || !strings.Contains(string(empty), "BlocklistVersion.0") {
		t.Errorf("no entries: %q, %v", empty, err)
	}
	for _, bad := range []Entry{{"has space", h1, -1}, {"a:b", h1, -1}, {"", h1, -1}, {"a", "XYZ", -1}, {"a", h1, -2},
		{"a\nb", h1, 1}, {strings.Repeat("x", 65), h1, -1}} {
		if _, err := NewSet(1, []Entry{bad}).Bytes(); !errors.Is(err, ErrEntry) {
			t.Errorf("%+v was written: %v", bad, err)
		}
	}
}

func TestLookup(t *testing.T) {
	s := NewSet(1, []Entry{{"b", h1, -1}, {"a", h1, 5}, {"c", h2, 9}})
	for _, c := range []struct {
		size int64
		hash string
		list string
		ok   bool
	}{{5, h1, "a", true}, {6, h1, "b", true}, {9, h2, "c", true}, {8, h2, "", false}, {5, "cc", "", false}} {
		if list, ok := s.Lookup(c.size, c.hash); list != c.list || ok != c.ok {
			t.Errorf("%d %s: %q, %v", c.size, c.hash[:2], list, ok)
		}
	}
}

// fakeClamd answers the marker as a clamd that loads the file does, when it has reloaded.
type fakeClamd struct {
	dir       string
	mu        sync.Mutex
	loaded    string // the file as of the last reload
	reloads   int
	slow      int  // reloads to wait before a reload shows
	broken    bool // a file that does not load: clamd keeps what it had
	pending   int
	reloadErr error
	scanErr   error
}

func (c *fakeClamd) Reload(context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.reloadErr != nil {
		return c.reloadErr
	}
	c.reloads++
	c.pending = c.slow
	return nil
}

func (c *fakeClamd) Scan(_ context.Context, r io.Reader) (engine.Reply, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.scanErr != nil {
		return engine.Reply{}, c.scanErr
	}
	if c.pending > 0 {
		c.pending--
	} else if !c.broken {
		b, _ := os.ReadFile(filepath.Join(c.dir, File))
		c.loaded = string(b)
	}
	text, _ := io.ReadAll(r)
	v := strings.TrimPrefix(string(text), "chitonscan-blocklist:")
	if strings.HasSuffix(c.loaded, ":ChitonScan.BlocklistVersion."+v+"\n") {
		return engine.Reply{Signature: "ChitonScan.BlocklistVersion." + v + ".UNOFFICIAL"}, nil
	}
	return engine.Reply{Clean: true}, nil
}

func applier(t *testing.T) (*Applier, *fakeClamd, string) {
	t.Helper()
	dir := t.TempDir()
	c := &fakeClamd{dir: dir}
	a := NewApplier(dir, c, slog.New(slog.DiscardHandler))
	a.confirmEvery, a.confirmFor = time.Millisecond, 100*time.Millisecond
	return a, c, dir
}

func TestApply(t *testing.T) {
	a, c, dir := applier(t)
	if a.Due() || a.Ready() {
		t.Error("due with no set")
	}
	a.Offer(NewSet(1, []Entry{{"a", h1, -1}}))
	if !a.Due() || a.Loaded() != Unknown {
		t.Fatalf("at start: due %v, loaded %d", a.Due(), a.Loaded())
	}
	// At start it is due whatever the clock says, since nothing is known of what an earlier pod left.
	a.now = func() time.Time { return time.Time{} }
	if !a.Due() {
		t.Error("not due at start with the clock at its zero")
	}
	a.now = time.Now
	c.slow = 3 // a reload that is slow is waited for
	if err := a.Apply(t.Context()); err != nil {
		t.Fatal(err)
	}
	if a.Loaded() != 1 || c.reloads != 1 || a.Due() || a.Failure() != "" {
		t.Errorf("loaded %d, reloads %d, due %v, failure %q", a.Loaded(), c.reloads, a.Due(), a.Failure())
	}
	if _, err := os.Stat(filepath.Join(dir, Previous)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a previous file where there was none: %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*.tmp")); len(left) != 0 {
		t.Errorf("temporary files left: %v", left)
	}

	// Another version is not due until the window has passed, and then replaces the file, keeping the old.
	a.Offer(NewSet(2, []Entry{{"a", h1, -1}, {"b", h2, 3}}))
	if a.Due() {
		t.Error("due inside the window")
	}
	a.now = func() time.Time { return time.Now().Add(Window) }
	if !a.Due() {
		t.Fatal("not due after the window")
	}
	if err := a.Apply(t.Context()); err != nil || a.Loaded() != 2 {
		t.Fatalf("%v, loaded %d", err, a.Loaded())
	}
	prev, _ := os.ReadFile(filepath.Join(dir, Previous)) //nolint:gosec // the test's own directory
	if !strings.HasSuffix(string(prev), "BlocklistVersion.1\n") {
		t.Errorf("previous file %q", prev)
	}
	// Lookup is the newest set's at once.
	if list, ok := a.Lookup(3, h2); !ok || list != "b" {
		t.Errorf("lookup %q, %v", list, ok)
	}
}

func TestApplyFailurePutsTheFileBack(t *testing.T) {
	a, c, dir := applier(t)
	a.Offer(NewSet(1, []Entry{{"a", h1, -1}}))
	if err := a.Apply(t.Context()); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(dir, File)) //nolint:gosec // the test's own directory
	fails := testutil.ToFloat64(obs.BlocklistApplyFails)

	c.broken = true // the new file does not load
	a.Offer(NewSet(2, []Entry{{"a", h1, -1}, {"b", h2, -1}}))
	reloads := c.reloads
	if err := a.Apply(t.Context()); err == nil {
		t.Fatal("a file that did not load was accepted")
	}
	after, _ := os.ReadFile(filepath.Join(dir, File)) //nolint:gosec // the test's own directory
	if string(after) != string(before) {
		t.Error("the previous file was not put back")
	}
	if c.reloads != reloads+2 {
		t.Errorf("reloads %d, want the apply's and the restore's", c.reloads-reloads)
	}
	if testutil.ToFloat64(obs.BlocklistApplyFails) != fails+1 || a.Failure() == "" {
		t.Error("the failure was not counted and kept")
	}
	c.broken = false // clamd reloaded the file that was put back
	if err := a.Confirm(t.Context()); err != nil || a.Loaded() != 1 {
		t.Errorf("%v, loaded %d, want the version still there", err, a.Loaded())
	}
	// With none before, the file is taken away.
	b, _, dirB := applier(t)
	b.clamd.(*fakeClamd).broken = true
	b.Offer(NewSet(1, nil))
	if err := b.Apply(t.Context()); err == nil {
		t.Fatal("accepted")
	}
	if _, err := os.Stat(filepath.Join(dirB, File)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the file of a failed first apply stays: %v", err)
	}
}

func TestApplyReloadRefused(t *testing.T) {
	a, c, _ := applier(t)
	c.reloadErr = errors.New("clamd is down")
	a.Offer(NewSet(1, nil))
	if err := a.Apply(t.Context()); err == nil || a.Failure() == "" {
		t.Errorf("%v", err)
	}
}

func TestConfirm(t *testing.T) {
	a, c, dir := applier(t)
	a.Offer(NewSet(4, nil))
	if err := a.Apply(t.Context()); err != nil || a.Loaded() != 4 {
		t.Fatal(err, a.Loaded())
	}
	// A busy clamd leaves what was known.
	c.scanErr = engine.ErrNoSlot
	if err := a.Confirm(t.Context()); err == nil || a.Loaded() != 4 {
		t.Errorf("%v, loaded %d", err, a.Loaded())
	}
	c.scanErr = nil
	// The file taken away, and clamd reloads: it names nothing, which is Unknown, and an apply is due at once.
	_ = os.Remove(filepath.Join(dir, File))
	c.mu.Lock()
	c.loaded = ""
	c.mu.Unlock()
	if err := a.Confirm(t.Context()); err != nil || a.Loaded() != Unknown {
		t.Errorf("%v, loaded %d", err, a.Loaded())
	}
	if !a.Due() {
		t.Error("a lost marker is not due at once")
	}
	if err := a.Apply(t.Context()); err != nil || a.Loaded() != 4 || a.Due() {
		t.Errorf("%v, loaded %d, due %v", err, a.Loaded(), a.Due())
	}
}

func TestMarkerNames(t *testing.T) {
	text, name := Marker(12)
	if text != "chitonscan-blocklist:12" || name != "ChitonScan.BlocklistVersion.12" {
		t.Error(text, name)
	}
}
