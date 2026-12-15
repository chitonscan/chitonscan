package worker

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/chitonscan/chitonscan/internal/engine"
	"github.com/chitonscan/chitonscan/internal/pipeline"
)

type versions struct{ v *engine.Version }

func (c versions) Version(context.Context) (engine.Version, error) { return *c.v, nil }

// The watch loads on clamd's first answer and on each change, is not ready until one load has succeeded, tries a
// failed load again, and stays ready when a later one fails.
func TestSignaturesLoad(t *testing.T) {
	current := engine.Version{Signature: "daily-1"}
	s := NewSignatures(versions{&current})
	loads, fail := 0, true
	s.Loads(func(context.Context) error {
		loads++
		if fail {
			return errors.New("unreadable")
		}
		return nil
	}, slog.New(slog.DiscardHandler))

	step := func(what string, wantLoads int, ready bool) {
		t.Helper()
		s.check(t.Context())
		if loads != wantLoads || (s.Ready() == nil) != ready {
			t.Errorf("%s: %d loads, ready %v; want %d, %v", what, loads, s.Ready(), wantLoads, ready)
		}
	}
	step("the first load fails", 1, false)
	fail = false
	step("and is tried again", 2, true)
	step("nothing changed", 2, true)
	current.Signature, fail = "daily-2", true
	step("a later load fails", 3, true)
	fail = false
	step("and is tried again too", 4, true)
	step("then nothing changed", 4, true)
}

func TestHashSets(t *testing.T) {
	const md5 = "44d88612fea8a8f36de82e1278abb02f"
	dir := t.TempDir()
	h := NewHashSets(dir, func() bool { return false }, nil)
	if _, _, ok := h.Engine(68, pipeline.Hashes{MD5: md5}); ok {
		t.Error("found before any load")
	}
	if err := os.WriteFile(filepath.Join(dir, "test.hdb"), []byte(md5+":68:Test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.Load(t.Context()); err != nil {
		t.Fatal(err)
	}
	h.dbDir = filepath.Join(dir, "gone")
	if err := h.Load(t.Context()); err == nil {
		t.Error("loading from no directory succeeded")
	}
	if name, _, ok := h.Engine(68, pipeline.Hashes{MD5: md5}); !ok || name != "Test" {
		t.Errorf("after a failed load the set in use is gone: %q %v", name, ok)
	}
}
