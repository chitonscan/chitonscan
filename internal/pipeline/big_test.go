package pipeline

import (
	"archive/tar"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/clamd/clamdtest"
	"github.com/chitonscan/chitonscan/internal/config"
)

// The size tests of FR-6 and FR-9: a real 2.2 GiB file is scanned, and a 3 GiB tarball holding the test signature is reported
// infected with the path of the entry. They need the real engine and several gigabytes of scratch space, and take minutes on a
// small machine, so they run only when CHITOND_TEST_BIG is set (BIG=1 scripts/check.sh), before a release.

func bigOnly(t *testing.T) {
	t.Helper()
	if os.Getenv("CHITOND_TEST_BIG") == "" {
		t.Skip("CHITOND_TEST_BIG is not set")
	}
	if _, _, real := realEngine(); !real {
		t.Skip("needs the real engine")
	}
}

// zeros writes n bytes of zeros without holding them.
func zeros(w io.Writer, n int64) error {
	buf := make([]byte, 1<<20)
	for n > 0 {
		k := int64(len(buf))
		if n < k {
			k = n
		}
		if _, err := w.Write(buf[:k]); err != nil {
			return err
		}
		n -= k
	}
	return nil
}

func TestBigFileIsScannedInChunks(t *testing.T) {
	bigOnly(t)
	const size = 2200 << 20 // 2.2 GiB, over the engine's 2 GiB ceiling
	f := newFixture(t, func(c *config.Worker) {
		c.MaxFileBytes, c.ChunkSize, c.ChunkOverlap, c.MaxTotalBytes = 2047<<20, 1<<30, 16<<20, 4<<30
	})
	at := int64(2100 << 20) // in the last chunk
	f.mux.HandleFunc("/big", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", itoa(size))
		_ = zeros(w, at)
		_, _ = io.WriteString(w, clamdtest.Marker)
		_ = zeros(w, size-at-int64(len(clamdtest.Marker)))
	})
	res := f.run("/big")
	if res.Outcome != Infected || res.Mode != ModeChunked || res.Chunks < 3 {
		t.Fatalf("outcome %s, mode %s, chunks %d, body %s", res.Outcome, res.Mode, res.Chunks, res.Body)
	}
	t.Logf("scanned %d MiB in %d chunks, %s", size>>20, res.Chunks, res.ScanTime)
}

func itoa(n int64) string {
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func TestBigTarballIsExtractedAndScanned(t *testing.T) {
	bigOnly(t)
	f := newFixture(t, func(c *config.Worker) {
		c.MaxFileBytes, c.ChunkSize, c.ChunkOverlap, c.MaxTotalBytes = 2047<<20, 1<<30, 16<<20, 4<<30
		c.StreamChunk, c.StreamWholeMax = 128<<20, 512<<20
		c.Archives, c.ArchiveDepth, c.ArchiveEntries, c.ArchiveSize, c.ArchiveRatio, c.ArchiveRatioAfter = config.ArchivesOpen, 6, 100000, 32<<30, 1000, 1<<30
		c.JobTimeout = 2 * time.Hour
	})
	f.mux.HandleFunc("/tar", func(w http.ResponseWriter, r *http.Request) {
		tw := tar.NewWriter(w)
		for _, name := range []string{"layer/0.bin", "layer/1.bin", "layer/2.bin"} { // 3 GiB of zeros
			_ = tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: 1 << 30})
			_ = zeros(tw, 1<<30)
		}
		payload := "pad " + clamdtest.Marker
		_ = tw.WriteHeader(&tar.Header{Name: "usr/bin/payload", Typeflag: tar.TypeReg, Mode: 0o755, Size: int64(len(payload))})
		_, _ = io.WriteString(tw, payload)
		_ = tw.Close()
	})
	// The archive is over 3 GiB, so it is over the whole-file limit and is walked entry by entry; the ratio is 1 (a tar is not
	// compressed), so no budget stops it.
	res := f.run("/tar")
	if res.Outcome != Infected || res.Mode != ModeArchive || !strings.Contains(res.Body, `"package":"lodash!usr/bin/payload"`) {
		t.Fatalf("outcome %s, mode %s, body %s", res.Outcome, res.Mode, res.Body)
	}
	t.Logf("scanned %d MiB, %s", res.Size>>20, res.ScanTime)
}
