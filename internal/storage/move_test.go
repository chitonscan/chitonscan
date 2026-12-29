package storage

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/chitonscan/chitonscan/internal/config"
)

// Move to a volume: written and verified; an identical file counts as done; a different one is left and the scan id is
// added; wrong bytes and a failing source leave nothing.
func TestMoveVolume(t *testing.T) {
	e := newVolumeEnv(t)
	to := config.Storage{Path: e.dir}
	data := pattern(300_000, 4)
	at, err := e.l.Move(t.Context(), source(data), to, "deep/er/file.bin", "s1", hashesOf(data))
	if err != nil {
		t.Fatal(err)
	}
	if at != (At{Path: e.dir, Name: "deep/er/file.bin"}) {
		t.Errorf("at %+v", at)
	}
	got, err := os.ReadFile(filepath.Join(e.dir, "deep/er/file.bin"))
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("file: %v", err)
	}
	if again, err := e.l.Move(t.Context(), source(data), to, "deep/er/file.bin", "s1", hashesOf(data)); err != nil ||
		again != at {
		t.Errorf("identical file: %+v %v", again, err)
	}

	other := pattern(len(data), 8)
	at, err = e.l.Move(t.Context(), source(other), to, "deep/er/file.bin", "s2", hashesOf(other))
	if err != nil || at.Name != "deep/er/file-s2.bin" {
		t.Errorf("a taken name: %+v %v", at, err)
	}
	if got, _ := os.ReadFile(filepath.Join(e.dir, "deep/er/file.bin")); !bytes.Equal(got, data) {
		t.Error("an existing file was replaced")
	}
	if got, _ := os.ReadFile(filepath.Join(e.dir, "deep/er/file-s2.bin")); !bytes.Equal(got, other) {
		t.Error("the second file was not written")
	}
	// Both names taken by other files.
	third := pattern(len(data), 9)
	if _, err := e.l.Move(t.Context(), source(third), to, "deep/er/file.bin", "s2", hashesOf(third)); reason(err) != ReasonVerifyFailed {
		t.Errorf("both names taken: %v", err)
	}

	// Not what the scan recorded: nothing is left, not even the temporary name.
	if _, err := e.l.Move(t.Context(), source(other), to, "deep/bad.bin", "s", hashesOf(data)); reason(err) != ReasonVerifyFailed {
		t.Errorf("wrong bytes: %v", err)
	}
	// A source that fails part-way leaves no final file and no temporary one.
	if _, err := e.l.Move(t.Context(), failing(data[:1000]), to, "deep/part.bin", "s", hashesOf(data)); !Retryable(err) {
		t.Errorf("a failing source: %v", err)
	}
	entries, _ := os.ReadDir(filepath.Join(e.dir, "deep"))
	if len(entries) != 1 {
		t.Errorf("left behind: %v", entries)
	}
}

func TestMoveVolumeNotMounted(t *testing.T) {
	e := newVolumeEnv(t)
	data := []byte("x")
	_, err := e.l.Move(t.Context(), source(data), config.Storage{Path: filepath.Join(e.dir, "nowhere")}, "f", "s",
		hashesOf(data))
	if !Retryable(err) {
		t.Errorf("a volume that is not mounted: %v", err)
	}
}

// A symbolic link or ".." inside the directory cannot reach outside it.
func TestVolumeCannotEscape(t *testing.T) {
	e := newVolumeEnv(t)
	to := config.Storage{Path: e.dir}
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(e.dir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "kept"), []byte("kept"), 0o600); err != nil {
		t.Fatal(err)
	}
	data := []byte("data")
	if _, err := e.l.Move(t.Context(), source(data), to, "link/escaped.bin", "s", hashesOf(data)); err == nil {
		t.Error("written through a symbolic link")
	}
	if _, err := os.Stat(filepath.Join(outside, "escaped.bin")); err == nil {
		t.Error("a file reached outside the directory")
	}
	if _, err := e.l.Move(t.Context(), source(data), to, "../x", "s", hashesOf(data)); err == nil {
		t.Error("written through ..")
	}
	for _, name := range []string{"link/kept", "../" + filepath.Base(outside) + "/kept"} {
		if err := e.l.Delete(t.Context(), At{Path: e.dir, Name: name}); err == nil {
			t.Errorf("%s: deleted outside the directory", name)
		}
	}
	if _, err := os.Stat(filepath.Join(outside, "kept")); err != nil {
		t.Errorf("a file outside the directory: %v", err)
	}
}

func TestDeleteVolume(t *testing.T) {
	e := newVolumeEnv(t)
	at := At{Path: e.dir, Name: "f"}
	if err := os.WriteFile(filepath.Join(e.dir, "f"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for range 2 { // one already gone is deleted
		if err := e.l.Delete(t.Context(), at); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Lstat(filepath.Join(e.dir, "f")); err == nil {
		t.Error("not deleted")
	}
}

// What is at a destination and is not a regular file is never taken for the upload, or replaced, whatever it holds.
func TestMoveVolumeRefusesWhatIsNotARegularFile(t *testing.T) {
	e := newVolumeEnv(t)
	data := []byte("data")
	if err := os.WriteFile(filepath.Join(e.dir, "real"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real", filepath.Join(e.dir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(e.dir, "folder"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"link", "folder"} {
		at, err := e.l.Move(t.Context(), source(data), config.Storage{Path: e.dir}, name, "s", hashesOf(data))
		if err != nil || at.Name != name+"-s" {
			t.Errorf("%s: %+v %v", name, at, err)
		}
	}
	if fi, err := os.Lstat(filepath.Join(e.dir, "link")); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the link was replaced: %v", err)
	}
}
