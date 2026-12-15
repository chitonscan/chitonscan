//go:build integration

package blocklist

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/engine"
)

// testClamd is the compose stack's second clamd, whose database directory the test writes as a worker does.
// CHITOND_TEST_CLAMD_APPLY is the directory that holds its socket and its db directory.
func testClamd(t *testing.T) (*engine.Engine, string) {
	t.Helper()
	dir := os.Getenv("CHITOND_TEST_CLAMD_APPLY")
	if dir == "" {
		t.Skip("CHITOND_TEST_CLAMD_APPLY is not set")
	}
	return engine.New(filepath.Join(dir, "clamd.sock"), 2, time.Minute), filepath.Join(dir, "db")
}

func zipOf(t *testing.T, name, content string) ([]byte, string, int64) {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	f, err := w.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(content))
	return b.Bytes(), hex.EncodeToString(sum[:]), int64(len(content))
}

func applyReal(t *testing.T) (*Applier, *engine.Engine, string) {
	t.Helper()
	eng, dir := testClamd(t)
	a := NewApplier(dir, eng, slog.New(slog.NewTextHandler(t.Output(), nil)))
	a.confirmFor = 2 * time.Minute
	t.Cleanup(func() { // leave the directory as the stack made it
		_ = os.Remove(filepath.Join(dir, File))
		_ = os.Remove(filepath.Join(dir, Previous))
		_ = eng.Reload(t.Context())
	})
	return a, eng, dir
}

// Entries with and without a size are found inside a ZIP, which clamd opens itself, and the marker confirms the
// version.
func TestRealApply(t *testing.T) {
	a, eng, _ := applyReal(t)
	archiveA, hashA, sizeA := zipOf(t, "inner/a.txt", "a file an administrator listed, with its size\n")
	archiveB, hashB, _ := zipOf(t, "b.txt", "a file an administrator listed, with no size\n")
	a.Offer(NewSet(5, []Entry{{"sized", hashA, sizeA}, {"unsized", hashB, -1}}))
	if err := a.Apply(t.Context()); err != nil {
		t.Fatal(err)
	}
	if a.Loaded() != 5 {
		t.Fatalf("loaded %d", a.Loaded())
	}
	for archive, want := range map[*[]byte]string{&archiveA: "Blocklist.sized.UNOFFICIAL", &archiveB: "Blocklist.unsized.UNOFFICIAL"} {
		reply, err := eng.Scan(t.Context(), bytes.NewReader(*archive))
		if err != nil || reply.Signature != want {
			t.Errorf("%v: %+v, %v", want, reply, err)
		}
	}
	// A size that is not the file's is no match.
	a.Offer(NewSet(6, []Entry{{"sized", hashA, sizeA + 1}}))
	a.now = func() time.Time { return time.Now().Add(Window) }
	if err := a.Apply(t.Context()); err != nil || a.Loaded() != 6 {
		t.Fatalf("%v, loaded %d", err, a.Loaded())
	}
	if reply, err := eng.Scan(t.Context(), bytes.NewReader(archiveA)); err != nil || !reply.Clean {
		t.Errorf("a wrong size matched: %+v, %v", reply, err)
	}
}

// A file that does not load is put back, and clamd reloaded with it.
func TestRealApplyRestores(t *testing.T) {
	a, eng, dir := applyReal(t)
	archive, hash, size := zipOf(t, "x.txt", "listed once, then not\n")
	a.Offer(NewSet(1, []Entry{{"first", hash, size}}))
	if err := a.Apply(t.Context()); err != nil {
		t.Fatal(err)
	}
	// A clamd that never names the new version, as one that could not load the file.
	a.clamd = silent{eng, "chitonscan-blocklist:2"}
	a.confirmFor = 5 * time.Second
	a.Offer(NewSet(2, []Entry{{"second", hash, size}}))
	if err := a.Apply(t.Context()); err == nil {
		t.Fatal("a version that was not confirmed was accepted")
	}
	b, _ := os.ReadFile(filepath.Join(dir, File)) //nolint:gosec // the test's own directory
	if !strings.HasSuffix(string(b), "BlocklistVersion.1\n") {
		t.Errorf("the file was not put back: %q", b)
	}
	a.clamd = eng
	deadline := time.Now().Add(time.Minute)
	for a.Loaded() != 1 && time.Now().Before(deadline) {
		time.Sleep(time.Second)
		_ = a.Confirm(t.Context())
	}
	if a.Loaded() != 1 {
		t.Errorf("loaded %d, want the restored version", a.Loaded())
	}
	if reply, err := eng.Scan(t.Context(), bytes.NewReader(archive)); err != nil || reply.Signature != "Blocklist.first.UNOFFICIAL" {
		t.Errorf("%+v, %v", reply, err)
	}
}

// silent is clamd, except that it does not recognise one marker text.
type silent struct {
	*engine.Engine
	text string
}

func (s silent) Scan(ctx context.Context, r io.Reader) (engine.Reply, error) {
	body, _ := io.ReadAll(r)
	if string(body) == s.text {
		return engine.Reply{Clean: true}, nil
	}
	return s.Engine.Scan(ctx, bytes.NewReader(body))
}

// A reload that something else starts, with the file replaced, is noticed: the version is no longer named, and an apply
// is due at once.
func TestRealReloadFromOutside(t *testing.T) {
	a, eng, dir := applyReal(t)
	a.Offer(NewSet(3, nil))
	if err := a.Apply(t.Context()); err != nil || a.Loaded() != 3 {
		t.Fatalf("%v, loaded %d", err, a.Loaded())
	}
	if err := os.Remove(filepath.Join(dir, File)); err != nil {
		t.Fatal(err)
	}
	if err := eng.Reload(t.Context()); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Minute)
	for a.Loaded() != Unknown && time.Now().Before(deadline) {
		time.Sleep(time.Second)
		_ = a.Confirm(t.Context())
	}
	if a.Loaded() != Unknown || !a.Due() {
		t.Errorf("loaded %d, due %v", a.Loaded(), a.Due())
	}
	if err := a.Apply(t.Context()); err != nil || a.Loaded() != 3 {
		t.Errorf("%v, loaded %d", err, a.Loaded())
	}
}
