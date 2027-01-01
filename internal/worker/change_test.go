package worker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/records"
	"github.com/chitonscan/chitonscan/internal/storage"
)

// stopping is real storage on a volume whose next move or delete can stop after it is made.
type stopping struct {
	*storage.Locations
	move, delete bool
}

var errStopped = &storage.Error{Reason: storage.ReasonStorageUnavailable, Err: errors.New("stopped")}

func (s *stopping) Move(ctx context.Context, src storage.Source, to config.Storage, name, id string,
	h storage.Hashes) (storage.At, error) {
	at, err := s.Locations.Move(ctx, src, to, name, id, h)
	if err == nil && s.move {
		s.move = false
		return storage.At{}, errStopped
	}
	return at, err
}

func (s *stopping) Delete(ctx context.Context, at storage.At) error {
	err := s.Locations.Delete(ctx, at)
	if err == nil && s.delete {
		s.delete = false
		return errStopped
	}
	return err
}

const changedContent = "hello"

// changing is a placed upload on a volume with a correction's move or a delete claimed.
type changing struct {
	*env
	dir   string
	files *stopping
	task  json.RawMessage
}

func newChanging(t *testing.T, change string) *changing {
	t.Helper()
	c := &changing{env: newEnv(t), dir: t.TempDir()}
	old := filepath.Join(c.dir, "old")
	if err := errors.Join(os.MkdirAll(old, 0o700), os.MkdirAll(filepath.Join(c.dir, "new"), 0o700)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(old, "f.bin"), []byte(changedContent), 0o600); err != nil {
		t.Fatal(err)
	}
	c.files = &stopping{Locations: storage.New(storage.Deps{Config: func() *config.Snapshot {
		return &config.Snapshot{Settings: config.Defaults()}
	}})}
	c.w.Locations = c.files
	at := storage.At{Path: old, Name: "f.bin"}
	c.row("s", at, change)
	sum := sha256.Sum256([]byte(changedContent))
	task := placeTask{Change: change}
	task.Kind, task.Location, task.At, task.Name = storage.PlaceDelete, "builds", at, "f.bin"
	task.SHA256, task.Size = hex.EncodeToString(sum[:]), int64(len(changedContent))
	if change == records.ChangeCorrect {
		task.Kind, task.To = storage.PlaceMove, config.Storage{Path: filepath.Join(c.dir, "new")}
	}
	b, err := json.Marshal(task)
	if err != nil {
		t.Fatal(err)
	}
	c.task = b
	return c
}

// row adds a completed scan whose upload is at at; with a change it is claimed for it.
func (c *changing) row(id string, at storage.At, change string) {
	sum := sha256.Sum256([]byte(changedContent))
	b, _ := json.Marshal(at)
	row := &records.Scan{ID: id, Via: "ui", State: "completed", Outcome: ptr(queue.OutcomeClean),
		SHA256: ptr(hex.EncodeToString(sum[:])), Size: ptr(int64(len(changedContent))), StoredAt: b,
		Placement: placementDone}
	if change != "" {
		row.Placement, row.PlacementChange = placementPending, ptr(change)
	}
	c.f.scans[id] = row
}

// left are the files under the volume, relative to it.
func (c *changing) left(t *testing.T) []string {
	t.Helper()
	var out []string
	if err := filepath.WalkDir(c.dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(c.dir, path)
		out = append(out, rel)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	slices.Sort(out)
	return out
}

// A task stopped after each step and run again ends with one file, in the right place.
func TestStoppedCorrections(t *testing.T) {
	for _, change := range []string{records.ChangeCorrect, records.ChangeDelete} {
		for name, stop := range map[string]func(*changing){
			"after the copy":   func(c *changing) { c.files.move = true },
			"at the record":    func(c *changing) { c.f.fail["SetStored"] = down },
			"after the delete": func(c *changing) { c.files.delete = true },
			"at the placement": func(c *changing) { c.f.fail["SetPlacement"] = down },
		} {
			if change == records.ChangeDelete && (name == "after the copy" || name == "at the record") {
				continue // a delete has neither step
			}
			c := newChanging(t, change)
			stop(c)
			if err := c.w.Place(t.Context(), "s", c.task); err == nil {
				t.Fatalf("%s, %s: it did not stop", change, name)
			}
			delete(c.f.fail, "SetStored")
			delete(c.f.fail, "SetPlacement")
			if err := c.w.Place(t.Context(), "s", c.task); err != nil {
				t.Fatalf("%s, %s: %v", change, name, err)
			}
			want, placement := []string{"new/f.bin"}, placementDone
			if change == records.ChangeDelete {
				want, placement = nil, placementDeleted
			}
			row := c.f.scans["s"]
			at, _, err := stored(row)
			if err != nil {
				t.Fatal(err)
			}
			if got := c.left(t); !slices.Equal(got, want) || row.Placement != placement {
				t.Errorf("%s, %s: files %q, placement %q", change, name, got, row.Placement)
			}
			if change == records.ChangeCorrect && at.Path != filepath.Join(c.dir, "new") {
				t.Errorf("%s: the row names %q", name, at.Path)
			}
		}
	}
}

// With two scans naming one file, deleting or correcting one leaves the other's file. A delete takes its scan off the
// file, and a correction's move takes it to the copy.
func TestChangeOfASharedFile(t *testing.T) {
	for _, other := range []string{placementDone, placementHeld} {
		for _, change := range []string{records.ChangeCorrect, records.ChangeDelete} {
			c := newChanging(t, change)
			c.row("other", storage.At{Path: filepath.Join(c.dir, "old"), Name: "f.bin"}, "")
			c.f.scans["other"].Placement = other
			if err := c.w.Place(t.Context(), "s", c.task); err != nil {
				t.Fatalf("%s, %s: %v", change, other, err)
			}
			row := c.f.scans["s"]
			want := []string{"new/f.bin", "old/f.bin"}
			if change == records.ChangeDelete {
				want = []string{"old/f.bin"}
				if row.Placement != placementDeleted || len(row.StoredAt) != 0 || row.PlacementChange != nil ||
					row.PlacementReason == nil || *row.PlacementReason != records.ReasonShared {
					t.Errorf("%s: the scan is not off the file: %+v", other, row)
				}
			}
			if got := c.left(t); !slices.Equal(got, want) {
				t.Errorf("%s, %s: files %q, want %q", change, other, got, want)
			}
		}
	}
}

// sharedPair is two scans that name one file, each claimed for a delete.
func sharedPair(t *testing.T) *changing {
	t.Helper()
	c := newChanging(t, records.ChangeDelete)
	c.row("other", storage.At{Path: filepath.Join(c.dir, "old"), Name: "f.bin"}, records.ChangeDelete)
	return c
}

// offFile is that both scans are deleted and name no file, and that the file is gone.
func (c *changing) offFile(t *testing.T, what string) {
	t.Helper()
	for _, id := range []string{"s", "other"} {
		if row := c.f.scans[id]; row.Placement != placementDeleted || len(row.StoredAt) != 0 {
			t.Errorf("%s: %s is %q, naming %s", what, id, row.Placement, row.StoredAt)
		}
	}
	if got := c.left(t); len(got) != 0 {
		t.Errorf("%s: files %q are left", what, got)
	}
}

func TestDeletesOfASharedFile(t *testing.T) {
	t.Run("in turn", func(t *testing.T) {
		c := sharedPair(t)
		must(t, c.w.Place(t.Context(), "s", c.task))
		if got := c.left(t); !slices.Equal(got, []string{"old/f.bin"}) {
			t.Fatalf("after the first: %q", got)
		}
		must(t, c.w.Place(t.Context(), "other", c.task))
		c.offFile(t, "after the second")
	})
	t.Run("at once", func(t *testing.T) {
		for range 50 {
			c := sharedPair(t)
			var wg sync.WaitGroup
			for _, id := range []string{"s", "other"} {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if err := c.w.Place(t.Context(), id, c.task); err != nil {
						t.Error(err)
					}
				}()
			}
			wg.Wait()
			c.offFile(t, "at once")
		}
	})
	t.Run("a removal that fails", func(t *testing.T) {
		c := sharedPair(t)
		must(t, c.w.Place(t.Context(), "s", c.task))
		path := filepath.Join(c.dir, "old", "f.bin")
		// Other content in its place: the file is not removed.
		must(t, os.WriteFile(path, []byte("other"), 0o600))
		must(t, c.w.Place(t.Context(), "other", c.task))
		row := c.f.scans["other"]
		if row.Placement != placementDone || len(row.StoredAt) == 0 || row.PlacementReason == nil {
			t.Fatalf("the last scan no longer names the file: %+v", row)
		}
		// Delete again, with the file as it was.
		must(t, os.WriteFile(path, []byte(changedContent), 0o600))
		row.Placement, row.PlacementChange = placementPending, ptr(records.ChangeDelete)
		must(t, c.w.Place(t.Context(), "other", c.task))
		c.offFile(t, "tried again")
	})
}

// A lost correction or delete, with the task gone or a copy no one took, is done with its reason: the file stays where
// it was, never held or expired.
func TestLostCorrections(t *testing.T) {
	for _, change := range []string{records.ChangeCorrect, records.ChangeDelete} {
		for name, reason := range map[string]string{
			"the task is lost":     queue.ReasonLost,
			"no one took the copy": storage.ReasonStorageUnavailable,
		} {
			c := newChanging(t, change)
			// The same for an upload in S3, where stored_at names a bucket.
			s3 := newChanging(t, change)
			s3.f.scans["s"].StoredAt = json.RawMessage(keptAt)
			for _, c := range []*changing{c, s3} {
				long := time.Now().Add(-2 * config.CopyWait)
				row := c.f.scans["s"]
				row.PlacementAt, row.CompletedAt, row.Storage = &long, &long, ptr("builds")
				if reason == storage.ReasonStorageUnavailable {
					c.f.tasks = append(c.f.tasks, queue.KindPlace+":s")
					c.f.waiting = map[string]bool{"s": true}
				}
				if err := c.w.Lost(t.Context()); err != nil {
					t.Fatalf("%s, %s: %v", change, name, err)
				}
				if row.Placement != placementDone || row.PlacementReason == nil || *row.PlacementReason != reason ||
					len(row.StoredAt) == 0 || !slices.Equal(c.left(t), []string{"old/f.bin"}) {
					t.Errorf("%s, %s: %q %v %s", change, name, row.Placement, row.PlacementReason, row.StoredAt)
				}
			}
		}
	}
}

// A later scan of corrected content has no change claimed: a first placement that is lost is still held.
func TestLostPlacementOfCorrectedContent(t *testing.T) {
	e := newEnv(t)
	long := time.Now().Add(-2 * config.CopyWait)
	e.f.scans["s"] = &records.Scan{ID: "s", Via: "ui", State: "completed", Outcome: ptr(queue.OutcomeClean),
		Storage: ptr("builds"), Correction: json.RawMessage(`{"result":"clean"}`), CompletedAt: &long,
		PlacementAt: &long, Placement: placementPending}
	e.f.objects[originalKey("s")] = []byte("x")
	if err := e.w.Lost(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := e.f.scans["s"].Placement; got != placementHeld {
		t.Errorf("placement %q, want held", got)
	}
}

func (c *changing) write(t *testing.T, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(c.dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (c *changing) holds(t *testing.T, name, content string) {
	t.Helper()
	got, err := os.ReadFile(filepath.Join(c.dir, name)) //nolint:gosec // a file the test made
	if err != nil || string(got) != content {
		t.Errorf("%s: %q, %v, want %q", name, got, err, content)
	}
}

func (c *changing) endedChanged(t *testing.T, what string) {
	t.Helper()
	row := c.f.scans["s"]
	if row.Placement != placementDone || row.PlacementReason == nil || *row.PlacementReason != storage.ReasonOriginChanged {
		t.Errorf("%s: %q, reason %v", what, row.Placement, row.PlacementReason)
	}
}

// Other content under the same name on a volume survives a delete and a correction, whether of the same size or not.
func TestChangeOfAReplacedFile(t *testing.T) {
	for _, change := range []string{records.ChangeCorrect, records.ChangeDelete} {
		for _, other := range []string{"HELLO", "something else"} {
			c := newChanging(t, change)
			c.write(t, "old/f.bin", other)
			if err := c.w.Place(t.Context(), "s", c.task); err != nil {
				t.Fatalf("%s, %q: %v", change, other, err)
			}
			c.holds(t, "old/f.bin", other)
			if got := c.left(t); !slices.Equal(got, []string{"old/f.bin"}) {
				t.Errorf("%s, %q: files %q", change, other, got)
			}
			c.endedChanged(t, change+" "+other)
		}
	}

	// Replaced after a move recorded its copy and before the old file was deleted.
	c := newChanging(t, records.ChangeCorrect)
	c.write(t, "new/f.bin", changedContent)
	b, err := json.Marshal(storage.At{Path: filepath.Join(c.dir, "new"), Name: "f.bin"})
	if err != nil {
		t.Fatal(err)
	}
	c.f.scans["s"].StoredAt = b
	c.write(t, "old/f.bin", "HELLO")
	if err := c.w.Place(t.Context(), "s", c.task); err != nil {
		t.Fatal(err)
	}
	c.holds(t, "old/f.bin", "HELLO")
	c.holds(t, "new/f.bin", changedContent)
	c.endedChanged(t, "after the record")
}

// A task whose At is out of date never deletes or tags the file it names: a delete and a tag act on the row's file, and
// a move, whose row names neither its old file nor its copy, changes nothing.
func TestChangeWithAnOutOfDateTask(t *testing.T) {
	stale := func(t *testing.T, change string) *changing {
		c := newChanging(t, change)
		c.write(t, "old/g.bin", changedContent)
		b, err := json.Marshal(storage.At{Path: filepath.Join(c.dir, "old"), Name: "g.bin"})
		if err != nil {
			t.Fatal(err)
		}
		c.f.scans["s"].StoredAt = b
		return c
	}

	c := stale(t, records.ChangeDelete)
	if err := c.w.Place(t.Context(), "s", c.task); err != nil {
		t.Fatal(err)
	}
	if got := c.left(t); !slices.Equal(got, []string{"old/f.bin"}) || c.f.scans["s"].Placement != placementDeleted {
		t.Errorf("delete: files %q, %q", got, c.f.scans["s"].Placement)
	}

	c = stale(t, records.ChangeCorrect)
	before := string(c.f.scans["s"].StoredAt)
	if err := c.w.Place(t.Context(), "s", c.task); err != nil {
		t.Fatal(err)
	}
	if got := c.left(t); !slices.Equal(got, []string{"old/f.bin", "old/g.bin"}) || string(c.f.scans["s"].StoredAt) != before {
		t.Errorf("move: files %q, row %s", got, c.f.scans["s"].StoredAt)
	}
	c.endedChanged(t, "move")

	e := newEnv(t)
	p := e.withLocations()
	at := storage.At{URL: "http://s3/b", Credentials: "keys", Name: "report.pdf", ETag: "e1"}
	task := placeTask{Change: records.ChangeCorrect}
	task.Kind, task.Location, task.At = storage.PlaceTag, "tagged", at
	payload, err := json.Marshal(task)
	if err != nil {
		t.Fatal(err)
	}
	e.f.scans["s"] = &records.Scan{ID: "s", State: "completed", Placement: placementPending,
		PlacementChange: ptr(records.ChangeCorrect),
		StoredAt:        json.RawMessage(`{"url":"http://s3/b","credentials":"keys","name":"now.pdf","etag":"e2"}`)}
	if err := e.w.Place(t.Context(), "s", payload); err != nil {
		t.Fatal(err)
	}
	if len(p.tagged) != 1 || !strings.HasPrefix(p.tagged[0], "now.pdf ") {
		t.Errorf("tagged %q", p.tagged)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
