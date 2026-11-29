package pipeline

import (
	"bytes"
	"hash/crc32"
	"io"
	"testing"

	"github.com/bodgit/sevenzip"
)

// The 7z library, given no password, decrypts stored data to noise and does not say so. The extractor relies on the entry's own
// checksum to notice, so this holds the assumption: the noise does not match, and the plain archive's entries do.
func TestSevenzipNoiseFailsItsChecksum(t *testing.T) {
	for name, wantMatch := range map[string]bool{"marker.7z": true, "encrypted-store.7z": false} {
		b := testdata(t, name)
		zr, err := sevenzip.NewReader(bytes.NewReader(b), int64(len(b)))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, f := range zr.File {
			rc, err := f.Open()
			if err != nil {
				t.Fatalf("%s %s: %v", name, f.Name, err)
			}
			h := crc32.NewIEEE()
			_, err = io.Copy(h, rc)
			_ = rc.Close()
			if err != nil {
				t.Fatalf("%s %s: %v", name, f.Name, err)
			}
			if got := h.Sum32() == f.CRC32; got != wantMatch {
				t.Errorf("%s %s: checksum matches = %v, want %v", name, f.Name, got, wantMatch)
			}
		}
	}
}
