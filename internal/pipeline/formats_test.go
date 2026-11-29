package pipeline

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"

	"github.com/chitonscan/chitonscan/internal/config"
)

// The extractor opens tar, gzip, zstd, xz, bzip2, zip and 7z (design: scan pipeline, step 5).

func zstdOf(t *testing.T, b []byte, opts ...zstd.EOption) []byte {
	t.Helper()
	var o bytes.Buffer
	w, err := zstd.NewWriter(&o, opts...)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return o.Bytes()
}

func xzOf(t *testing.T, b []byte, dict int) []byte {
	t.Helper()
	var o bytes.Buffer
	w, err := xz.WriterConfig{DictCap: dict}.NewWriter(&o)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return o.Bytes()
}

func testdata(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func wantPlainClean(t *testing.T, res Result) {
	t.Helper()
	if res.Outcome != Clean || res.Mode != ModeArchive || strings.Contains(res.Body, "ChitonScan.") {
		t.Fatalf("outcome %s, mode %s, body %s\nwant a plain clean of an archive", res.Outcome, res.Mode, res.Body)
	}
}

// The same marker file is found, with its path in the archive, in every format; a clean one is plainly clean.
func TestEveryFormatIsOpened(t *testing.T) {
	infected := tarOf(t, ent{name: "fill", data: filler(20 << 10)}, ent{name: "m", data: marker()})
	clean := tarOf(t, ent{name: "fill", data: filler(20 << 10)}, ent{name: "ok", data: []byte("fine")})
	for name, enc := range map[string]func(*testing.T, []byte) []byte{
		"tar.zst": func(t *testing.T, b []byte) []byte { return zstdOf(t, b) },
		"tar.xz":  func(t *testing.T, b []byte) []byte { return xzOf(t, b, 1<<20) },
		"tar.gz":  func(_ *testing.T, b []byte) []byte { return gz(b) },
	} {
		t.Run(name, func(t *testing.T) {
			f := archiveFixture(t, nil)
			wantInfected(t, f.archive("/i", enc(t, infected)), "lodash!m")
			res := f.archive("/c", enc(t, clean))
			wantPlainClean(t, res)
			if res.Verdict == nil {
				t.Fatal("a clean archive is cached")
			}
		})
	}
	t.Run("tar.bz2", func(t *testing.T) {
		wantInfected(t, archiveFixture(t, nil).archive("/i", testdata(t, "marker.tar.bz2")), "lodash!m.bin")
	})
	t.Run("7z", func(t *testing.T) {
		wantInfected(t, archiveFixture(t, nil).archive("/i", testdata(t, "marker.7z")), "lodash!m.bin")
	})
}

// A bare compressed file is one entry, whatever its size: found when infected, plainly clean otherwise. zstd is opened at any
// size, because the engine cannot open it; xz and bzip2 within the largest file are the engine's.
func TestBareCompressedFile(t *testing.T) {
	f := archiveFixture(t, nil)
	wantInfected(t, f.archive("/z", zstdOf(t, marker())), "lodash")
	wantPlainClean(t, f.archive("/zc", zstdOf(t, []byte("hello"))))
	wantInfected(t, f.archive("/zbig", zstdOf(t, append(filler(20<<10), marker()...))), "lodash")
	wantPlainClean(t, f.archive("/zbigc", zstdOf(t, filler(20<<10))))
	// Within the largest file the engine opens xz itself, so the extractor is not involved.
	if res := f.archive("/x", xzOf(t, []byte("hello"), 1<<20)); res.Outcome != Clean || res.Mode != ModeWhole {
		t.Fatalf("%+v", res)
	}
}

// With archives skipped, zstd is not opened and a tar.zst above the limit is an ordinary large file.
func TestSkippedArchivesAreNotOpened(t *testing.T) {
	f := archiveFixture(t, func(c *config.Worker) { c.Archives = config.ArchivesSkip })
	res := f.archive("/s", zstdOf(t, tarOf(t, ent{name: "fill", data: filler(20 << 10)})))
	if res.Outcome != Clean || res.Mode != ModeChunked || strings.Contains(res.Body, "ChitonScan.") {
		t.Fatalf("%+v", res)
	}
}

// A decoder that needs more memory than CHITOND_DECODER_MEMORY allows ends the archive as a limit naming decoder.
func TestDecoderMemoryIsALimit(t *testing.T) {
	data := tarOf(t, ent{name: "fill", data: filler(20 << 10)})
	for name, tc := range map[string]struct {
		enc []byte
		cap int64
	}{
		"zstd": {zstdOf(t, data, zstd.WithWindowSize(1<<20)), 4 << 10},
		"xz":   {xzOf(t, data, 1<<20), 64 << 10},
	} {
		t.Run(name, func(t *testing.T) {
			f := archiveFixture(t, func(c *config.Worker) { c.DecoderMemory = tc.cap })
			wantLimit(t, f.archive("/d", tc.enc), "decoder")
		})
	}
	// The same stream within the cap is opened.
	f := archiveFixture(t, nil)
	wantPlainClean(t, f.archive("/ok", zstdOf(t, data, zstd.WithWindowSize(1<<20))))
}

// A password-protected 7z is rejected at its first encrypted entry, before anything is expanded, or, when the names are encrypted
// too, by the archive's name. Stored (not compressed) and encrypted, it decrypts to noise that its checksums catch: never clean.
func TestEncrypted7zIsRejected(t *testing.T) {
	f := archiveFixture(t, nil)
	if res := f.archive("/e", testdata(t, "encrypted.7z")); res.Outcome != Rejected || res.Verdict != nil {
		t.Fatalf("%s %s", res.Outcome, res.Body)
	}
	wantRejected(t, f.archive("/en", testdata(t, "encrypted-names.7z")), "lodash")
	if res := f.archive("/es", testdata(t, "encrypted-store.7z")); res.Outcome == Clean || res.Outcome == Infected {
		t.Fatalf("stored and encrypted: %s %s", res.Outcome, res.Body)
	}
}

// A RAR inside an archive, with no command set, is scanned as an ordinary entry and reported as not opened, naming rar. What
// it says cannot be rebuilt from the file, so it is not cached.
func TestNestedRarWithNoCommand(t *testing.T) {
	rar := append([]byte("Rar!\x1a\x07\x01\x00"), filler(2<<10)...)
	f := archiveFixture(t, nil)
	res := f.archive("/n", tarOf(t, ent{name: "fill", data: filler(20 << 10)}, ent{name: "x.rar", data: rar}))
	if res.Outcome != Clean || !strings.Contains(res.Body, `"vulnId":"ChitonScan.ContentNotOpened"`) || !strings.Contains(res.Body, "The rar contents were not opened") {
		t.Fatalf("%s %s", res.Outcome, res.Body)
	}
	if res.Verdict != nil {
		t.Fatal("a finding that came from inside an archive is not cached")
	}
}

// rarStub writes an executable that stands in for the operator's RAR tool: it checks that it was given a file, and runs body.
func rarStub(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "unrar-stub.sh")
	script := "#!/bin/sh\ntest -f \"$1\" || exit 2\n" + body + "\n"
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func rarFiles(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var left []string
	for _, e := range es {
		if strings.HasPrefix(e.Name(), "rar-") {
			left = append(left, e.Name())
		}
	}
	return left
}

// With a command set, a RAR above the largest file is opened by it: the tar it writes is walked, and its scratch files are gone.
func TestRarThroughTheOperatorsCommand(t *testing.T) {
	rar := append([]byte("Rar!\x1a\x07\x01\x00"), filler(20<<10)...)
	tarOK := filepath.Join(t.TempDir(), "ok.tar")
	tarBad := filepath.Join(t.TempDir(), "bad.tar")
	if err := os.WriteFile(tarOK, tarOf(t, ent{name: "a", data: []byte("fine")}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tarBad, tarOf(t, ent{name: "a", data: []byte("fine")}, ent{name: "m", data: marker()}), 0o644); err != nil {
		t.Fatal(err)
	}
	run := func(t *testing.T, stub string, data []byte, mod func(*config.Worker)) (Result, *fixture) {
		f := archiveFixture(t, func(c *config.Worker) {
			c.RarCommand = stub + " {file}"
			if mod != nil {
				mod(c)
			}
		})
		return f.archive("/r", data), f
	}
	t.Run("clean", func(t *testing.T) {
		res, f := run(t, rarStub(t, "cat "+tarOK), rar, nil)
		wantPlainClean(t, res)
		if left := rarFiles(t, f.p.Cfg.WorkDir); len(left) != 0 {
			t.Fatalf("scratch files left: %v", left)
		}
	})
	t.Run("infected, with the path in the archive", func(t *testing.T) {
		res, _ := run(t, rarStub(t, "cat "+tarBad), rar, nil)
		wantInfected(t, res, "lodash!m")
	})
	t.Run("the status for a password rejects it", func(t *testing.T) {
		res, _ := run(t, rarStub(t, "exit 11"), rar, nil)
		wantRejected(t, res, "lodash")
	})
	t.Run("the status is the operator's to choose", func(t *testing.T) {
		res, _ := run(t, rarStub(t, "exit 42"), rar, func(c *config.Worker) { c.RarEncryptedExit = 42 })
		wantRejected(t, res, "lodash")
	})
	t.Run("any other failure ends it failed", func(t *testing.T) {
		if res, _ := run(t, rarStub(t, "exit 1"), rar, nil); res.Outcome != Failed {
			t.Fatalf("%s %s", res.Outcome, res.Body)
		}
	})
	t.Run("a command that cannot start ends it failed", func(t *testing.T) {
		if res, _ := run(t, "/nonexistent/unrar", rar, nil); res.Outcome != Failed {
			t.Fatalf("%s %s", res.Outcome, res.Body)
		}
	})
	t.Run("a timeout ends it failed, and the command is gone", func(t *testing.T) {
		t0 := time.Now()
		res, f := run(t, rarStub(t, "sleep 30"), rar, func(c *config.Worker) { c.RarTimeout = 300 * time.Millisecond })
		if res.Outcome != Failed || time.Since(t0) > 10*time.Second {
			t.Fatalf("%s %s after %v", res.Outcome, res.Body, time.Since(t0))
		}
		if left := rarFiles(t, f.p.Cfg.WorkDir); len(left) != 0 {
			t.Fatalf("scratch files left: %v", left)
		}
	})
	t.Run("a RAR inside an archive is opened too", func(t *testing.T) {
		f := archiveFixture(t, func(c *config.Worker) { c.RarCommand = rarStub(t, "cat "+tarBad) + " {file}" })
		res := f.archive("/n", tarOf(t, ent{name: "fill", data: filler(20 << 10)}, ent{name: "x.rar", data: []byte("Rar!\x1a\x07\x01\x00and more")}))
		wantInfected(t, res, "lodash!x.rar!m")
		if left := rarFiles(t, f.p.Cfg.WorkDir); len(left) != 0 {
			t.Fatalf("scratch files left: %v", left)
		}
	})
}

// The command is split into words without a shell: a quoted word stays whole, and nothing is interpreted.
func TestSplitCommand(t *testing.T) {
	for in, want := range map[string]string{
		`unrar p -inul {file}`:         "unrar|p|-inul|{file}",
		`sh -c 'echo "a b"; exit 1' x`: `sh|-c|echo "a b"; exit 1|x`,
		`  a   "b c"  d  `:             "a|b c|d",
		`a; rm -rf / $(x)`:             "a;|rm|-rf|/|$(x)",
		``:                             "",
	} {
		if got := strings.Join(splitCommand(in), "|"); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// An unpacker opens every format too: the entries go to bundles, and a detection names its path in the archive.
func TestUnpackerOpensEveryFormat(t *testing.T) {
	infected := tarOf(t, ent{name: "fill", data: filler(20 << 10)}, ent{name: "m", data: marker()})
	for name, tc := range map[string]struct {
		data []byte
		pkg  string
	}{
		"tar.zst": {zstdOf(t, infected), "lodash!m"},
		"tar.xz":  {xzOf(t, infected, 1<<20), "lodash!m"},
		"tar.gz":  {gz(infected), "lodash!m"},
		"tar.bz2": {testdata(t, "marker.tar.bz2"), "lodash!m.bin"},
		"7z":      {testdata(t, "marker.7z"), "lodash!m.bin"},
	} {
		t.Run(name, func(t *testing.T) {
			f, q := unpackFixture(t, nil)
			wantInfected(t, f.unpackJob("/u", tc.data, q), tc.pkg)
		})
	}
	t.Run("clean is plain", func(t *testing.T) {
		f, q := unpackFixture(t, nil)
		wantPlainClean(t, f.unpackJob("/c", zstdOf(t, tarOf(t, ent{name: "fill", data: filler(20 << 10)})), q))
	})
	t.Run("encrypted 7z is rejected", func(t *testing.T) {
		f, q := unpackFixture(t, nil)
		if res := f.unpackJob("/e", testdata(t, "encrypted.7z"), q); res.Outcome != Rejected {
			t.Fatalf("%s %s", res.Outcome, res.Body)
		}
	})
	t.Run("a decoder over its memory is a limit", func(t *testing.T) {
		f, q := unpackFixture(t, func(c *config.Worker) { c.DecoderMemory = 64 << 10 })
		wantLimit(t, f.unpackJob("/d", xzOf(t, infected, 1<<20), q), "decoder")
	})
}

// With a command set, an unpacker opens a RAR through it, from a copy in its scratch directory; with none, a RAR inside an archive
// is reported as not opened, naming rar, and nothing is cached.
func TestUnpackerAndRar(t *testing.T) {
	tarBad := filepath.Join(t.TempDir(), "bad.tar")
	if err := os.WriteFile(tarBad, tarOf(t, ent{name: "m", data: marker()}), 0o644); err != nil {
		t.Fatal(err)
	}
	rar := append([]byte("Rar!\x1a\x07\x01\x00"), filler(20<<10)...)
	f, q := unpackFixture(t, func(c *config.Worker) { c.RarCommand = rarStub(t, "cat "+tarBad) + " {file}" })
	wantInfected(t, f.unpackJob("/r", rar, q), "lodash!m")
	if left := rarFiles(t, f.p.Cfg.WorkDir); len(left) != 0 {
		t.Fatalf("scratch files left: %v", left)
	}

	f, q = unpackFixture(t, nil)
	res := f.unpackJob("/n", tarOf(t, ent{name: "fill", data: filler(20 << 10)}, ent{name: "x.rar", data: rar[:2<<10]}), q)
	if res.Outcome != Clean || !strings.Contains(res.Body, "The rar contents were not opened") || res.Verdict != nil {
		t.Fatalf("%s %s %v", res.Outcome, res.Body, res.Verdict)
	}
}
