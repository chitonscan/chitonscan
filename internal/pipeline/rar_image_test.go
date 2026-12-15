//go:build integration && inspector && rar

package pipeline

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/engine"
	"github.com/chitonscan/chitonscan/internal/inspect"
	"github.com/chitonscan/chitonscan/internal/queue"
)

// The inspector's tools, in the image the test runs in, and a clamd with the project's test signatures at
// CHITOND_TEST_CLAMD. The samples were made as internal/inspect/testdata/rar/README.md says.
const (
	imageExec     = "/usr/local/bin/inspect-exec"
	imageChitond  = "/usr/local/bin/chitond"
	imageMagika   = "/usr/local/bin/magika-pipe"
	imageBinwalk  = "/usr/local/bin/binwalk-pipe"
	imageSevenZip = "/usr/lib/7zip/7z"
	imageUnrar    = "/usr/bin/unrar"
)

func rarSample(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("../inspect/testdata/rar/" + name) //nolint:gosec // the test's own files
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// scanned is what scanning a program the whole way finds: whether it was decided at Prepare, and what the scan found.
type scanned struct {
	prepared Prepared
	infected bool
	rejected bool
	reason   string
}

func TestAppendedRARScanned(t *testing.T) {
	socket := os.Getenv("CHITOND_TEST_CLAMD")
	if socket == "" {
		t.Skip("CHITOND_TEST_CLAMD is not set")
	}
	dir, err := os.MkdirTemp("", "i")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	work := filepath.Join(dir, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	sup, err := inspect.NewSupervisor(inspect.Config{Exec: imageExec, Self: []string{imageChitond, "inspect"},
		Magika: imageMagika, Binwalk: imageBinwalk, SevenZip: imageSevenZip, WorkDir: work, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sup.Close)
	inspectorSocket := filepath.Join(dir, "s")
	ctx, stop := context.WithCancel(t.Context())
	t.Cleanup(stop)
	go func() { _ = sup.Serve(ctx, inspectorSocket, time.Second) }()
	client := inspect.NewClient(inspectorSocket, time.Minute)
	for until := time.Now().Add(time.Minute); client.Ping(t.Context()) != nil; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(until) {
			t.Fatal("the inspector is not ready")
		}
	}

	settings := config.Defaults()
	run := func(command string, data []byte) scanned {
		t.Helper()
		parts := &memoryParts{}
		p := New(client, engine.New(socket, 1, 150*time.Second), &fakeHashes{}, parts, 2,
			func() config.Settings { return settings }).WithRAR(command)
		a := Artefact{ScanID: "s", Reader: &memory{data: data}}
		var out scanned
		out.prepared, err = p.Prepare(t.Context(), a)
		if err != nil {
			t.Fatal(err)
		}
		a.Type, a.Split = out.prepared.Type, out.prepared.Split
		var queued []queue.Part
		if out.prepared.Decided {
			out.infected = out.prepared.Found.Infected
			out.rejected, out.reason = out.prepared.Found.Rejected, out.prepared.Found.Reason
			return out
		}
		if a.Split == nil {
			// Given to clamd whole.
			got, err := p.Scan(t.Context(), a, nil)
			if err != nil {
				t.Fatal(err)
			}
			out.infected = got.Result.Infected
			return out
		}
		got, err := p.Scan(t.Context(), a, func(part queue.Part) error { queued = append(queued, part); return nil })
		if err != nil {
			t.Fatal(err)
		}
		out.infected, out.rejected, out.reason = got.Result.Infected, got.Result.Rejected, got.Result.Reason
		for _, part := range queued {
			r, err := p.Part(t.Context(), a, part)
			if err != nil {
				t.Fatal(err)
			}
			out.infected = out.infected || r.Infected
		}
		return out
	}

	past := slices.Concat(rarSample(t, "stub.elf"), make([]byte, 3<<20))
	for name, c := range map[string][]byte{
		"RAR4 on a Linux program":    rarSample(t, "sfx4.elf"),
		"RAR5 on a Linux program":    rarSample(t, "sfx5.elf"),
		"RAR4 on a Windows program":  rarSample(t, "sfx4.exe"),
		"RAR5 on a Windows program":  rarSample(t, "sfx5.exe"),
		"RAR5 past 1 MiB of program": slices.Concat(past, rarSample(t, "eicar5.rar")),
		"RAR4 past 1 MiB of program": slices.Concat(past, rarSample(t, "eicar4.rar")),
	} {
		with := run(imageUnrar, c)
		if with.prepared.Decided || with.prepared.Split == nil || !with.infected || with.rejected {
			t.Errorf("%s, with the command: %+v", name, with)
		}
		without := run("", c)
		if !without.prepared.Decided || without.reason != ReasonUnsupportedFormat || !without.rejected {
			t.Errorf("%s, with no command: %+v", name, without)
		}
	}
	// The same inside a ZIP: walked with the command, Rejected without it.
	for _, name := range []string{"sfx4.elf", "sfx5.elf", "sfx4.exe", "sfx5.exe"} {
		zipped := zipOf(t, file{"installer", string(rarSample(t, name))})
		if got := run(imageUnrar, zipped); !got.infected || got.rejected {
			t.Errorf("%s in a ZIP, with the command: %+v", name, got)
		}
		if got := run("", zipped); !got.rejected || got.reason != ReasonUnsupportedFormat {
			t.Errorf("%s in a ZIP, with no command: %+v", name, got)
		}
	}
	// Archives on their own, and what holds no RAR.
	for _, name := range []string{"eicar4.rar", "eicar5.rar"} {
		if got := run(imageUnrar, rarSample(t, name)); !got.infected || got.rejected {
			t.Errorf("%s: %+v", name, got)
		}
		if got := run("", rarSample(t, name)); !got.rejected || got.reason != ReasonUnsupportedFormat {
			t.Errorf("%s with no command: %+v", name, got)
		}
	}
	if got := run(imageUnrar, rarSample(t, "stub.elf")); got.infected || got.rejected || got.prepared.Split != nil {
		t.Errorf("a program alone: %+v", got)
	}
	// basic5.rar holds the test file beside others, in a directory.
	if got := run("", rarSample(t, "basic5.rar")); !got.rejected {
		t.Errorf("a RAR with no command: %+v", got)
	}
	if got := run(imageUnrar, rarSample(t, "basic5.rar")); got.rejected || !got.infected {
		t.Errorf("a RAR holding the test file: %+v", got)
	}
}
