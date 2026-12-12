//go:build clamavdb

// Run inside the ClamAV image, against the databases it carries:
//
//	CGO_ENABLED=0 go test -c -tags clamavdb -o pipeline.test ./internal/pipeline

package pipeline

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

const imageDatabases = "/var/lib/clamav"

// eicarMD5 and eicarSize name the standard test file, whose hash signature is in ClamAV's main database.
const (
	eicarMD5  = "44d88612fea8a8f36de82e1278abb02f"
	eicarSize = 68
)

func heap() uint64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

// The files read from the real databases are those sigtool unpacks from them, byte for byte.
func TestImageDatabasesMatchSigtool(t *testing.T) {
	containers, err := filepath.Glob(imageDatabases + "/*.c[vl]d")
	if err != nil || len(containers) == 0 {
		t.Fatalf("no containers: %v", err)
	}
	for _, path := range containers {
		dir := t.TempDir()
		cmd := exec.CommandContext(t.Context(), "sigtool", "--unpack="+path) //nolint:gosec // the image's databases
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("sigtool %s: %v\n%s", path, err, out)
		}
		unpacked, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		read := 0
		err = readDatabase(path, true, func(name string, r io.Reader) error {
			read++
			want, err := os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // as sigtool wrote it
			if err != nil {
				return err
			}
			got, err := io.ReadAll(r)
			if err == nil && !bytes.Equal(got, want) {
				t.Errorf("%s: %s differs", path, name)
			}
			return err
		})
		if err != nil || read != len(unpacked) {
			t.Errorf("%s: %d files read, sigtool unpacked %d: %v", path, read, len(unpacked), err)
		}
	}
}

// The real databases load, and the set's size in the worker's memory is reported.
func TestImageDatabases(t *testing.T) {
	for _, pua := range []bool{false, true} {
		before := heap()
		set, err := LoadEngineHashes(t.Context(), imageDatabases, pua)
		if err != nil {
			t.Fatal(err)
		}
		held := heap() - before
		t.Logf("pua %v: %d signatures, %.1f MiB in memory", pua, set.Len(), float64(held)/(1<<20))
		if set.Len() < 100_000 {
			t.Errorf("pua %v: only %d signatures", pua, set.Len())
		}
		if name, isPUA, ok := set.Engine(eicarSize, Hashes{MD5: eicarMD5}); !ok || isPUA {
			t.Errorf("pua %v: the test file's hash: %q %v %v", pua, name, isPUA, ok)
		}
		runtime.KeepAlive(set)
	}
}
