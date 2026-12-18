package storage

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// An object written some other way, in one request, is not our earlier attempt when the file is larger than a part:
// its checksum is not the combined one.
// The condition on completing a multipart upload is the guard against an object that appears after the HeadObject.
// A store that rejects the condition is written to without it.
func TestDeliverVolume(t *testing.T) {
	e := newEnv(t, false)
	loc := e.loc("vol")
	data := pattern(300_000, 4)
	if err := e.l.Deliver(t.Context(), source(data), loc, "deep/er/file.bin", hashesOf(data)); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(e.dir, "deep/er/file.bin"))
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("file: %v", err)
	}
	if err := e.l.Deliver(t.Context(), source(data), loc, "deep/er/file.bin", hashesOf(data)); err != nil {
		t.Errorf("identical file: %v", err)
	}
	other := pattern(len(data), 8)
	if err := e.l.Deliver(t.Context(), source(other), loc, "deep/er/file.bin", hashesOf(other)); reason(err) != ReasonTargetExists {
		t.Errorf("a different file: %v", err)
	}
	// Not what the scan recorded: nothing is left, not even the temporary name.
	if err := e.l.Deliver(t.Context(), source(other), loc, "deep/bad.bin", hashesOf(data)); reason(err) != ReasonVerifyFailed {
		t.Errorf("wrong bytes: %v", err)
	}
	entries, _ := os.ReadDir(filepath.Join(e.dir, "deep"))
	for _, f := range entries {
		if f.Name() != "er" {
			t.Errorf("left behind: %s", f.Name())
		}
	}
	// A source that fails part-way leaves no final file and no temporary one.
	failing := Source(func(context.Context) (io.ReadCloser, error) {
		return io.NopCloser(io.MultiReader(bytes.NewReader(data[:1000]), errReader{})), nil
	})
	err = e.l.Deliver(t.Context(), failing, loc, "deep/part.bin", hashesOf(data))
	if !Retryable(err) {
		t.Errorf("a failing source: %v", err)
	}
	entries, _ = os.ReadDir(filepath.Join(e.dir, "deep"))
	if len(entries) != 1 {
		t.Errorf("left behind: %v", entries)
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("the working copy failed") }

func TestDeliverVolumeNotMounted(t *testing.T) {
	e := newEnv(t, false)
	loc := e.loc("vol")
	loc.Path = filepath.Join(e.dir, "nowhere")
	data := []byte("x")
	if err := e.l.Deliver(t.Context(), source(data), loc, "f", hashesOf(data)); !Retryable(err) {
		t.Errorf("a volume that is not mounted: %v", err)
	}
}

// A symbolic link or ".." inside the location cannot reach outside it.
func TestVolumeCannotEscape(t *testing.T) {
	e := newEnv(t, false)
	loc := e.loc("vol")
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(e.dir, "link")); err != nil {
		t.Fatal(err)
	}
	data := []byte("data")
	if err := e.l.Deliver(t.Context(), source(data), loc, "link/escaped.bin", hashesOf(data)); err == nil {
		t.Error("delivered through a symbolic link")
	}
	if _, err := os.Stat(filepath.Join(outside, "escaped.bin")); err == nil {
		t.Error("a file reached outside the location")
	}
	if err := e.l.Deliver(t.Context(), source(data), loc, "../x", hashesOf(data)); err == nil {
		t.Error("delivered through ..")
	}
	if _, _, err := e.l.Open(t.Context(), loc, "link/escaped.bin"); err == nil {
		t.Error("opened through a symbolic link")
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hexDecode(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
