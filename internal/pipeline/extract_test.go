package pipeline

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"fmt"
	"math/rand"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/chitonscan/chitonscan/internal/clamd/clamdtest"
	"github.com/chitonscan/chitonscan/internal/config"
)

// FR-9: an archive over the engine's largest file is walked entry by entry. These tests use a small
// "largest file" so that small archives take that path; a real engine's limit is 2 GiB.

func archiveFixture(t *testing.T, mod func(*config.Worker)) *fixture {
	return newFixture(t, func(c *config.Worker) {
		c.MaxFileBytes = 8 << 10
		c.StreamWholeMax = 4 << 10
		c.StreamChunk = 2 << 10
		c.ChunkOverlap = 256
		c.Archives = config.ArchivesOpen
		c.ArchiveDepth, c.ArchiveEntries, c.ArchiveSize, c.ArchiveRatio = 6, 100, 1<<20, 1000
		if mod != nil {
			mod(c)
		}
	})
}

type ent struct {
	name string
	data []byte
	typ  byte // 0 is a regular file
}

// filler is incompressible, so that an archive stays over the largest file.
func filler(n int) []byte {
	b := make([]byte, n)
	rand.New(rand.NewSource(fillerSeed.Add(1))).Read(b)
	return b
}

var fillerSeed atomic.Int64

func tarOf(t *testing.T, es ...ent) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, e := range es {
		h := &tar.Header{Name: e.name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(e.data))}
		if e.typ != 0 {
			h.Typeflag, h.Size, h.Linkname = e.typ, 0, "/etc/shadow"
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Size > 0 {
			if _, err := tw.Write(e.data); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func gz(b []byte) []byte {
	var o bytes.Buffer
	w := gzip.NewWriter(&o)
	_, _ = w.Write(b)
	_ = w.Close()
	return o.Bytes()
}

func zipOf(t *testing.T, es ...ent) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for _, e := range es {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: e.name, Method: zip.Deflate})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write(e.data)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func marker() []byte { return []byte("pad " + clamdtest.Marker + " pad") }

func (f *fixture) archive(path string, data []byte) Result {
	f.t.Helper()
	f.serve(path, data)
	return f.run(path)
}

func wantInfected(t *testing.T, res Result, pkg string) {
	t.Helper()
	if res.Outcome != Infected || res.Mode != ModeArchive || !strings.Contains(res.Body, `"package":"`+pkg+`"`) {
		t.Fatalf("outcome %s, mode %s, body %s\nwant infected in %s", res.Outcome, res.Mode, res.Body, pkg)
	}
}

func wantLimit(t *testing.T, res Result, name string) {
	t.Helper()
	if res.Outcome != Limit || res.Signature != name || !strings.Contains(res.Body, "Scan incomplete: "+name+" exceeded") {
		t.Fatalf("outcome %s, signature %q, body %s\nwant the limit %s", res.Outcome, res.Signature, res.Body, name)
	}
}

// A detection is reported with the path of the entry, for each kind of archive.
func TestArchiveInfectedPath(t *testing.T) {
	f := archiveFixture(t, nil)
	tr := tarOf(t, ent{name: "a/filler.bin", data: filler(20 << 10)}, ent{name: "lib/payload.bin", data: marker()})
	wantInfected(t, f.archive("/tar", tr), "lodash!lib/payload.bin")
	wantInfected(t, f.archive("/tgz", gz(tr)), "lodash!lib/payload.bin")
	wantInfected(t, f.archive("/zip", zipOf(t, ent{name: "x.bin", data: filler(20 << 10)}, ent{name: "lib/payload.bin", data: marker()})), "lodash!lib/payload.bin")
}

// An image: a tar whose layers are gzip tars. The path names every level.
func TestArchiveNestedPath(t *testing.T) {
	f := archiveFixture(t, nil)
	layer := gz(tarOf(t, ent{name: "usr/bin/tool", data: marker()}))
	image := tarOf(t, ent{name: "blobs/sha256/fill", data: filler(20 << 10)}, ent{name: "blobs/sha256/ab12", data: layer})
	wantInfected(t, f.archive("/img", image), "lodash!blobs/sha256/ab12!usr/bin/tool")
}

func TestArchiveCleanHasNoFinding(t *testing.T) {
	f := archiveFixture(t, nil)
	// Entries within the whole-entry limit, so each is one scan with full coverage.
	var es []ent
	for i := 0; i < 8; i++ {
		es = append(es, ent{name: fmt.Sprintf("f%d", i), data: filler(3 << 10)})
	}
	res := f.archive("/c", gz(tarOf(t, es...)))
	if res.Outcome != Clean || res.Mode != ModeArchive || !strings.Contains(res.Body, `"findings":[]`) {
		t.Fatalf("%s %s %s", res.Outcome, res.Mode, res.Body)
	}
	if res.Verdict == nil {
		t.Fatal("a complete clean scan of an archive is cacheable")
	}
}

// An entry too large to stream whole is scanned in chunks: a marker that straddles the end of a
// chunk is found by the overlap, and a clean entry is plainly clean, and cacheable.
func TestArchiveEntryChunks(t *testing.T) {
	f := archiveFixture(t, nil)
	chunk := 2<<10 + 256
	e := filler(20 << 10)
	copy(e[chunk-10:], clamdtest.Marker)
	wantInfected(t, f.archive("/w", tarOf(t, ent{name: "big.bin", data: e})), "lodash!big.bin")

	res := f.archive("/wc", tarOf(t, ent{name: "big.bin", data: filler(20 << 10)}))
	if res.Outcome != Clean || strings.Contains(res.Body, "ChitonScan.") || res.Chunks < 2 {
		t.Fatalf("%s chunks %d %s", res.Outcome, res.Chunks, res.Body)
	}
	if res.Verdict == nil {
		t.Fatal("a chunked clean is a plain clean, and is cached as one")
	}
}

// Nothing is written under an entry's name, and links and devices are never followed. The fixture
// fails any test that leaves a file in the work directory.
func TestArchiveNamesAreLabels(t *testing.T) {
	f := archiveFixture(t, nil)
	res := f.archive("/n", tarOf(t,
		ent{name: "../../../etc/passwd", data: []byte("root")},
		ent{name: "link", typ: tar.TypeSymlink},
		ent{name: "dev", typ: tar.TypeChar},
		ent{name: "fill", data: filler(20 << 10)},
		ent{name: "evil\x1b[31m\nname", data: marker()}))
	wantInfected(t, res, "lodash!evil[31mname")
}

// An entry's name is shortened.
func TestArchiveLongNameIsShortened(t *testing.T) {
	f := archiveFixture(t, nil)
	res := f.archive("/l", tarOf(t, ent{name: "fill", data: filler(20 << 10)}, ent{name: strings.Repeat("n", 3000), data: marker()}))
	if res.Outcome != Infected || !strings.Contains(res.Body, strings.Repeat("n", labelMax)+`"`) || strings.Contains(res.Body, strings.Repeat("n", labelMax+1)) {
		t.Fatalf("%s", res.Body)
	}
}

// Every budget ends the scan as "not fully scanned", naming the budget.
func TestArchiveBudgets(t *testing.T) {
	t.Run("depth", func(t *testing.T) {
		f := archiveFixture(t, nil)
		data := tarOf(t, ent{name: "fill", data: filler(20 << 10)}, ent{name: "x", data: []byte("x")})
		for i := 0; i < 8; i++ {
			data = gz(data)
		}
		wantLimit(t, f.archive("/d", data), limDepth)
	})
	t.Run("entries", func(t *testing.T) {
		f := archiveFixture(t, nil)
		es := []ent{{name: "fill", data: filler(20 << 10)}}
		for i := 0; i < 150; i++ {
			es = append(es, ent{name: fmt.Sprintf("f%d", i), data: []byte("x")})
		}
		wantLimit(t, f.archive("/e", tarOf(t, es...)), limEntries)
		wantLimit(t, f.archive("/ez", zipOf(t, es...)), limEntries)
	})
	t.Run("path", func(t *testing.T) {
		f := archiveFixture(t, nil)
		wantLimit(t, f.archive("/p", tarOf(t, ent{name: "fill", data: filler(20 << 10)}, ent{name: strings.Repeat("p", 5000), data: []byte("x")})), limPath)
	})
	t.Run("size", func(t *testing.T) {
		f := archiveFixture(t, nil)
		wantLimit(t, f.archive("/s", gz(make([]byte, 64<<20))), limSize) // 64 MiB of zeros, against a 1 MiB budget
	})
	t.Run("ratio", func(t *testing.T) {
		f := archiveFixture(t, func(c *config.Worker) { c.ArchiveSize = 1 << 30; c.ArchiveRatio = 500; c.ArchiveRatioAfter = 256 << 10 })
		// Zeros compress about 1000:1, past the ratio of 500 once 256 KiB has expanded.
		z := make([]byte, 128<<20)
		z = append(z, filler(1)...)
		wantLimit(t, f.archive("/r", gz(z)), limRatio)
	})
}

// A damaged archive, or one that cannot be read, is not reported as clean.
func TestArchiveUnreadable(t *testing.T) {
	f := archiveFixture(t, nil)
	good := gz(tarOf(t, ent{name: "fill", data: filler(20 << 10)}, ent{name: "x", data: []byte("x")}))
	wantLimit(t, f.archive("/cut", good[:len(good)/2]), limFormat)
	bad := append([]byte{0x1f, 0x8b}, filler(20<<10)...)
	wantLimit(t, f.archive("/bad", bad), limFormat)
}

// A password-protected archive is rejected at its first encrypted entry, before anything is expanded,
// so a detection elsewhere in it is not looked for.
func TestArchiveEncryptedEntry(t *testing.T) {
	f := archiveFixture(t, nil)
	build := func(extra ...ent) []byte {
		var b bytes.Buffer
		zw := zip.NewWriter(&b)
		w, _ := zw.CreateRaw(&zip.FileHeader{Name: "secret.bin", Method: zip.Store, Flags: 0x1, CompressedSize64: 4, UncompressedSize64: 4})
		_, _ = w.Write([]byte("abcd"))
		for _, e := range extra {
			w, _ := zw.CreateHeader(&zip.FileHeader{Name: e.name, Method: zip.Deflate})
			_, _ = w.Write(e.data)
		}
		_ = zw.Close()
		return b.Bytes()
	}
	wantRejected(t, f.archive("/enc", build(ent{name: "fill", data: filler(20 << 10)})), "lodash!secret.bin")
	wantRejected(t, f.archive("/encm", build(ent{name: "fill", data: filler(20 << 10)}, ent{name: "m", data: marker()})), "lodash!secret.bin")
}

// With archives=skip an archive is scanned as chunks over its bytes, as any large file is.
func TestArchiveSkipOption(t *testing.T) {
	f := archiveFixture(t, nil)
	f.serve("/k", tarOf(t, ent{name: "fill", data: filler(40 << 10)}, ent{name: "m", data: marker()}))
	res := f.runJob(Job{Key: "k1", ArtefactURL: f.srv.URL + "/k?token=secret-token", Name: "lodash", Options: Options{Archives: config.ArchivesSkip}})
	if res.Mode != ModeChunked {
		t.Fatalf("mode %s", res.Mode)
	}
}

// A zip's directory is read for its length first, so a directory of millions of entries is refused
// before the reader allocates for it.
func TestZipEntriesFromTheEndRecord(t *testing.T) {
	z := zipOf(t, ent{name: "a", data: []byte("x")}, ent{name: "b", data: []byte("y")})
	n, ok := zipEntries(bytes.NewReader(z), int64(len(z)))
	if !ok || n != 2 {
		t.Fatalf("entries %d, %v", n, ok)
	}
	if _, ok := zipEntries(bytes.NewReader([]byte("not a zip")), 9); ok {
		t.Fatal("a file with no end record has no count")
	}
}
