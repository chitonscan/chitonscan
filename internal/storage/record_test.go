package storage

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// readAll reads what an Open or an OpenRange gave.
func readAll(t *testing.T) func(io.ReadCloser, error) []byte {
	return func(r io.ReadCloser, err error) []byte {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = r.Close() }()
		b, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
}

// In a versioned bucket the artefact is read in place, pinned: an overwrite during the scan does not change what is read.
// Not versioned: the artefact is copied, and a read of an object that changed is refused.
// Without versioning a changed object is origin_changed.
func TestMoveVolume(t *testing.T) {
	e := newEnv(t, false)
	ctx := t.Context()
	loc := e.loc("vol")
	file := filepath.Join(e.dir, "in.bin")
	if err := os.WriteFile(file, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, o, err := e.l.Open(ctx, loc, "in.bin")
	if err != nil {
		t.Fatal(err)
	}
	out := Outcome{Result: "infected", ScanID: "s9", Signatures: "Sig", SHA256: "ab"}
	if err := e.l.Record(ctx, loc, "in.bin", o, out); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(file); err == nil {
		t.Error("the original was not removed")
	}
	if b, _ := os.ReadFile(filepath.Join(e.dir, "infected/in.bin")); string(b) != "payload" {
		t.Error("the file was not moved")
	}
	if b, _ := os.ReadFile(filepath.Join(e.dir, "infected/in.bin.chitonscan.json")); !strings.Contains(string(b), `"scan":"s9"`) {
		t.Errorf("sidecar: %s", b)
	}
	// A retry after the original was removed completes.
	if err := e.l.Record(ctx, loc, "in.bin", o, out); err != nil {
		t.Errorf("a retry after the move: %v", err)
	}
}

// The record is readable by whoever can read the file, whatever the umask, and writable by its owner alone: a
// writable file does not make a writable verdict.
func TestMoveVolumeRecordMode(t *testing.T) {
	for _, c := range []struct{ file, record os.FileMode }{
		{0o600, 0o600}, {0o640, 0o640}, {0o644, 0o644}, {0o660, 0o640}, {0o666, 0o644}, {0o604, 0o604}, {0o400, 0o600},
	} {
		t.Run(c.file.String(), func(t *testing.T) {
			// A strict umask, which would cut the record's mode if it were not set exactly.
			defer syscall.Umask(syscall.Umask(0o077))
			e := newEnv(t, false)
			ctx := t.Context()
			loc := e.loc("vol")
			file := filepath.Join(e.dir, "in.bin")
			if err := os.WriteFile(file, []byte("payload"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(file, c.file); err != nil {
				t.Fatal(err)
			}
			_, o, err := e.l.Open(ctx, loc, "in.bin")
			if err != nil {
				t.Fatal(err)
			}
			if err := e.l.Record(ctx, loc, "in.bin", o, Outcome{Result: "clean", ScanID: "s1"}); err != nil {
				t.Fatal(err)
			}
			for name, want := range map[string]os.FileMode{"clean/in.bin": c.file, "clean/in.bin.chitonscan.json": c.record} {
				fi, err := os.Stat(filepath.Join(e.dir, name))
				if err != nil {
					t.Errorf("%s: %v", name, err)
				} else if fi.Mode().Perm() != want {
					t.Errorf("%s: mode %v, want %v", name, fi.Mode().Perm(), want)
				}
			}
		})
	}
}

// An unsure result is moved to the unsure directory, with its sidecar.
func TestMoveVolumeUnsure(t *testing.T) {
	e := newEnv(t, false)
	loc := e.loc("vol")
	file := filepath.Join(e.dir, "in.bin")
	if err := os.WriteFile(file, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, o, err := e.l.Open(t.Context(), loc, "in.bin")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.l.Record(t.Context(), loc, "in.bin", o, Outcome{Result: "unsure", ScanID: "s1"}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(e.dir, "unsure/in.bin.chitonscan.json")); !strings.Contains(string(b), `"outcome":"unsure"`) {
		t.Errorf("sidecar: %s", b)
	}
	if _, err := os.Lstat(file); err == nil {
		t.Error("the original was not removed")
	}
}

// A crash between the link and the removal leaves both names: the retry only removes the original.
func TestMoveVolumeRetryAfterCrash(t *testing.T) {
	e := newEnv(t, false)
	loc := e.loc("vol")
	file := filepath.Join(e.dir, "in.bin")
	if err := os.WriteFile(file, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, o, _ := e.l.Open(t.Context(), loc, "in.bin")
	if err := os.Link(file, filepath.Join(e.dir, "clean/in.bin")); err != nil {
		t.Fatal(err)
	}
	if err := e.l.Record(t.Context(), loc, "in.bin", o, Outcome{Result: "clean", ScanID: "s"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(file); err == nil {
		t.Error("the original is still there")
	}
	// Another file at the outcome path is target_exists.
	if err := os.WriteFile(file, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, o2, _ := e.l.Open(t.Context(), loc, "in.bin")
	if err := e.l.Record(t.Context(), loc, "in.bin", o2, Outcome{Result: "clean", ScanID: "s"}); reason(err) != ReasonTargetExists {
		t.Errorf("another file at the outcome path: %v", err)
	}
}

func TestMoveVolumeChanged(t *testing.T) {
	e := newEnv(t, false)
	loc := e.loc("vol")
	file := filepath.Join(e.dir, "in.bin")
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("payload")
	_, o, _ := e.l.Open(t.Context(), loc, "in.bin")

	write("payload2") // changed after the scan
	if err := e.l.Record(t.Context(), loc, "in.bin", o, Outcome{Result: "clean"}); reason(err) != ReasonOriginChanged {
		t.Errorf("a changed file: %v", err)
	}
	// Swapped for a symbolic link after the scan: not linked into the outcome directory.
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("payload2"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, o2, _ := e.l.Open(t.Context(), loc, "in.bin")
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, file); err != nil {
		t.Fatal(err)
	}
	if err := e.l.Record(t.Context(), loc, "in.bin", o2, Outcome{Result: "clean"}); reason(err) != ReasonOriginChanged {
		t.Errorf("a path swapped for a symbolic link: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(e.dir, "clean/in.bin")); err == nil {
		t.Error("the link was placed in the outcome directory")
	}
	// A directory is refused too.
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(file, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := e.l.Record(t.Context(), loc, "in.bin", o2, Outcome{Result: "clean"}); reason(err) != ReasonOriginChanged {
		t.Errorf("a path that became a directory: %v", err)
	}
}

// A reference to a symbolic link, a directory or a device is not read.
func TestOpenVolumeRefusesWhatIsNotARegularFile(t *testing.T) {
	e := newEnv(t, false)
	loc := e.loc("vol")
	target := filepath.Join(e.dir, "real.bin")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(e.dir, "link.bin")); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"link.bin", "clean", "missing.bin"} {
		if _, _, err := e.l.Open(t.Context(), loc, p); !errorsIs(err, ErrGone) {
			t.Errorf("%s: %v", p, err)
		}
	}
	r, _, err := e.l.Open(t.Context(), loc, "real.bin")
	if err != nil {
		t.Fatal(err)
	}
	if got := readAll(t)(r.OpenRange(t.Context(), 0, 1)); string(got) != "x" {
		t.Error("read")
	}
}

// A reload that changes a location's credentials is used from the next call.
// A location with no credentials is never given the SDK's own.
func errorsIs(err, target error) bool { return errors.Is(err, target) }

// A path swapped after it was found is not read: Root.Open follows links, so what was opened is compared with what
// was found.
func TestVolumeReadRefusesASwappedPath(t *testing.T) {
	for name, swap := range map[string]func(dir string) error{
		"another file": func(dir string) error {
			return os.Rename(filepath.Join(dir, "other.bin"), filepath.Join(dir, "in.bin"))
		},
		"a link to another file": func(dir string) error {
			if err := os.Remove(filepath.Join(dir, "in.bin")); err != nil {
				return err
			}
			return os.Symlink("other.bin", filepath.Join(dir, "in.bin"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, false)
			loc := e.loc("vol")
			for f, b := range map[string]string{"in.bin": "payload", "other.bin": "PAYLOAD"} {
				if err := os.WriteFile(filepath.Join(e.dir, f), []byte(b), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			r, _, err := e.l.Open(t.Context(), loc, "in.bin")
			if err != nil {
				t.Fatal(err)
			}
			if err := swap(e.dir); err != nil {
				t.Fatal(err)
			}
			if _, err := r.Open(t.Context()); !errorsIs(err, ErrGone) {
				t.Errorf("Open after the swap: %v", err)
			}
			if _, err := r.OpenRange(t.Context(), 0, 3); !errorsIs(err, ErrGone) {
				t.Errorf("OpenRange after the swap: %v", err)
			}
		})
	}
}

// A path swapped between the check and the link is linked as it is then; what was linked is compared with what was
// scanned, and taken out again if it is another file or a link.
func TestMoveVolumeSwappedBeforeTheLink(t *testing.T) {
	for name, swap := range map[string]func(dir string) error{
		"a symbolic link": func(dir string) error {
			if err := os.Remove(filepath.Join(dir, "in.bin")); err != nil {
				return err
			}
			return os.Symlink("other.bin", filepath.Join(dir, "in.bin"))
		},
		"another file": func(dir string) error {
			return os.Rename(filepath.Join(dir, "other.bin"), filepath.Join(dir, "in.bin"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, false)
			loc := e.loc("vol")
			for f, b := range map[string]string{"in.bin": "payload", "other.bin": "unscanned"} {
				if err := os.WriteFile(filepath.Join(e.dir, f), []byte(b), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			_, o, err := e.l.Open(t.Context(), loc, "in.bin")
			if err != nil {
				t.Fatal(err)
			}
			beforeLink = func() {
				if err := swap(e.dir); err != nil {
					t.Error(err)
				}
			}
			t.Cleanup(func() { beforeLink = func() {} })
			err = e.l.Record(t.Context(), loc, "in.bin", o, Outcome{Result: "clean", ScanID: "s"})
			if reason(err) != ReasonOriginChanged {
				t.Errorf("a path swapped before the link: %v", err)
			}
			if _, err := os.Lstat(filepath.Join(e.dir, "clean/in.bin")); err == nil {
				t.Error("what was linked is still in the outcome directory")
			}
			if _, err := os.Lstat(filepath.Join(e.dir, "in.bin")); err != nil {
				t.Errorf("the path was removed: %v", err)
			}
		})
	}
}
