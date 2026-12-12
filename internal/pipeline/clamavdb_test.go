//go:build clamavdb

// Run inside the ClamAV image, against the databases it carries:
//
//	CGO_ENABLED=0 go test -c -tags clamavdb -o pipeline.test ./internal/pipeline

package pipeline

import (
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

// The real databases load, and the set's size in the worker's memory is reported.
func TestImageDatabases(t *testing.T) {
	for _, pua := range []bool{false, true} {
		before := heap()
		set, err := LoadEngineHashes(t.Context(), imageDatabases, t.TempDir(), pua)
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
