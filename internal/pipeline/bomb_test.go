package pipeline

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/engine"
)

// Bomb cases (testing.md): a decompression bomb is stopped cheaply, inline and with a spool, with the same outcome in each.

func wantRejected(t *testing.T, res Result, pkg string) {
	t.Helper()
	want := `"vulnId":"ChitonScan.EncryptedArchive","severity":"critical","package":"` + pkg + `"`
	if res.Outcome != Rejected || !strings.Contains(res.Body, want) || !strings.Contains(res.Body, `"title":"Rejected: password-protected archive"`) {
		t.Fatalf("outcome %s, body %s\nwant rejected, naming %s", res.Outcome, res.Body, pkg)
	}
	if res.Verdict != nil {
		t.Fatal("a rejection is never cached")
	}
}

// entryZip writes an entry that is marked encrypted (its data is not, and is never read) or deflated.
func entryZip(zw *zip.Writer, name string, data []byte, encrypted bool) {
	if encrypted {
		// Compressed as the original is, so that the nesting stays small; the flag is what marks it.
		var c bytes.Buffer
		fw, _ := flate.NewWriter(&c, flate.DefaultCompression)
		_, _ = fw.Write(data)
		_ = fw.Close()
		w, _ := zw.CreateRaw(&zip.FileHeader{Name: name, Method: zip.Deflate, Flags: 1, CompressedSize64: uint64(c.Len()), UncompressedSize64: uint64(len(data)), CRC32: crc32.ChecksumIEEE(data)})
		_, _ = w.Write(c.Bytes())
		return
	}
	w, _ := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate})
	_, _ = w.Write(data)
}

// bombZip has the shape of 42.zip: a zip of fan zips of fan zips, levels deep, and at the bottom fan
// files of zeros. With encrypted set, every zip inside another is marked encrypted. pad is added to the
// top zip so that it is larger than the whole-file limit.
func bombZip(levels, fan, leaf int, encrypted bool, pad int) []byte {
	build := func(es func(zw *zip.Writer)) []byte {
		var b bytes.Buffer
		zw := zip.NewWriter(&b)
		es(zw)
		_ = zw.Close()
		return b.Bytes()
	}
	cur := build(func(zw *zip.Writer) {
		for i := 0; i < fan; i++ {
			entryZip(zw, fmt.Sprintf("f%d.bin", i), make([]byte, leaf), false)
		}
	})
	for l := 2; l <= levels; l++ {
		inner, top := cur, l == levels
		cur = build(func(zw *zip.Writer) {
			for i := 0; i < fan; i++ {
				entryZip(zw, fmt.Sprintf("%d.zip", i), inner, encrypted)
			}
			if top && pad > 0 {
				entryZip(zw, "pad.bin", filler(pad), false)
			}
		})
	}
	return cur
}

// overlapZip lists n entries over one compressed stream of zeros.
func overlapZip(t *testing.T, n, zeros, pad int) []byte {
	t.Helper()
	z := zipOf(t, ent{name: "a", data: make([]byte, zeros)}, ent{name: "p", data: filler(pad)})
	eocd := len(z) - 22
	if string(z[eocd:eocd+4]) != "PK\x05\x06" {
		t.Fatal("no end record")
	}
	cdOff := int(binary.LittleEndian.Uint32(z[eocd+16:]))
	recLen := func(at int) int {
		return 46 + int(binary.LittleEndian.Uint16(z[at+28:])) + int(binary.LittleEndian.Uint16(z[at+30:])) + int(binary.LittleEndian.Uint16(z[at+32:]))
	}
	rec0 := z[cdOff : cdOff+recLen(cdOff)]
	rec1 := z[cdOff+len(rec0) : eocd]
	var out bytes.Buffer
	out.Write(z[:cdOff])
	for i := 0; i < n; i++ {
		out.Write(rec0)
	}
	out.Write(rec1)
	end := append([]byte(nil), z[eocd:]...)
	binary.LittleEndian.PutUint16(end[8:], uint16(n+1))
	binary.LittleEndian.PutUint16(end[10:], uint16(n+1))
	binary.LittleEndian.PutUint32(end[12:], uint32(n*len(rec0)+len(rec1)))
	binary.LittleEndian.PutUint32(end[16:], uint32(cdOff))
	out.Write(end)
	return out.Bytes()
}

// A bomb's limits: roomy entry sizes, so that nested zips can be opened.
func bombCfg(c *config.Worker) {
	c.MaxFileBytes, c.StreamWholeMax, c.StreamChunk, c.ChunkOverlap = 256<<10, 128<<10, 32<<10, 1<<10
	c.ArchiveRatioAfter, c.ArchiveRatio = 64<<10, 50
	c.ArchiveEntries, c.ArchiveSize, c.ArchiveDepth = 100000, 1<<40, 6
	c.BundleBytes, c.BundleEntries = 128<<10, 50
	c.BombProbe = 16 << 20
}

// mode runs a case in inline mode and with a spool, where an archive above the largest file is fanned out.
type mode struct {
	name string
	run  func(t *testing.T, mod func(*config.Worker), data []byte) (Result, int)
}

var modes = []mode{
	{"inline", func(t *testing.T, mod func(*config.Worker), data []byte) (Result, int) {
		f := archiveFixture(t, func(c *config.Worker) {
			bombCfg(c)
			if mod != nil {
				mod(c)
			}
		})
		res := f.archive("/bomb", data)
		return res, int(counterValue(f.p.Metrics.ArchiveEntries))
	}},
	{"fanout", func(t *testing.T, mod func(*config.Worker), data []byte) (Result, int) {
		f, q := fanFixture(t, func(c *config.Worker) {
			bombCfg(c)
			if mod != nil {
				mod(c)
			}
		})
		f.serveSized("/bomb", data)
		job := f.fanJobOf("/bomb")
		res, err := f.p.Run(context.Background(), job)
		switch {
		case errors.Is(err, ErrFanned):
			return f.finish(job, q), q.count()
		case err != nil:
			t.Fatal(err)
		}
		// Within the largest file, or ended at once: scanned inline, as a worker with a spool does too.
		return res, int(counterValue(f.p.Metrics.ArchiveEntries))
	}},
}

func eachMode(t *testing.T, fn func(t *testing.T, m mode)) {
	for _, m := range modes {
		t.Run(m.name, func(t *testing.T) { fn(t, m) })
	}
}

// 42.zip, rebuilt small: every inner zip is marked encrypted, so the archive is rejected at its first
// entry, with nothing expanded and nothing queued.
func TestBomb42Encrypted(t *testing.T) {
	data := bombZip(5, 16, 1<<20, true, 300<<10)
	eachMode(t, func(t *testing.T, m mode) {
		res, units := m.run(t, nil, data)
		wantRejected(t, res, "lodash!0.zip")
		if units != 0 {
			t.Fatalf("%d entries were expanded or queued", units)
		}
	})
}

// The same without encryption is stopped by the first budget the walk reaches, depth first.
func TestBomb42Unencrypted(t *testing.T) {
	data := bombZip(5, 16, 1<<20, false, 300<<10)
	tiny := bombZip(5, 16, 1, false, 300<<10)
	t.Logf("the bomb is %d bytes", len(data))
	eachMode(t, func(t *testing.T, m mode) {
		res, _ := m.run(t, nil, data)
		wantLimit(t, res, limRatio)
		// With the real leaf size and a very high ratio it is the size budget that stops it.
		res, _ = m.run(t, func(c *config.Worker) { c.ArchiveRatio, c.ArchiveSize = 1<<30, 64<<20 }, data)
		wantLimit(t, res, limSize)
		// With tiny leaves and a very high ratio, the number of entries is what stops it ...
		res, _ = m.run(t, func(c *config.Worker) { c.ArchiveRatio, c.ArchiveEntries = 1<<30, 500 }, tiny)
		wantLimit(t, res, limEntries)
		// ... and with a depth budget of 3, the nesting.
		res, _ = m.run(t, func(c *config.Worker) { c.ArchiveRatio, c.ArchiveDepth = 1<<30, 3 }, tiny)
		wantLimit(t, res, limDepth)
	})
}

// Many entries over one compressed stream each count their own expanded bytes.
func TestBombOverlappingEntries(t *testing.T) {
	data := overlapZip(t, 200, 1<<20, 300<<10)
	eachMode(t, func(t *testing.T, m mode) {
		res, _ := m.run(t, nil, data)
		wantLimit(t, res, limRatio)
	})
}

// A tar holding an encrypted zip is rejected, naming the first encrypted entry, at any depth.
func TestBombEncryptedInsideATar(t *testing.T) {
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	entryZip(zw, "secret.txt", []byte("abcd"), true)
	_ = zw.Close()
	data := tarOf(t, ent{name: "fill.bin", data: filler(300 << 10)}, ent{name: "y.zip", data: b.Bytes()})
	eachMode(t, func(t *testing.T, m mode) {
		res, _ := m.run(t, nil, data)
		wantRejected(t, res, "lodash!y.zip!secret.txt")
	})
}

// An encrypted zip within the whole-file limit is reported by the engine, not opened by the extractor.
func TestEncryptedWithinTheLimitIsRejected(t *testing.T) {
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	entryZip(zw, "secret.txt", []byte("abcd"), true)
	_ = zw.Close()
	f := newFixture(t, nil)
	f.serve("/enc.zip", b.Bytes())
	res := f.run("/enc.zip")
	wantRejected(t, res, "lodash")
	// A signature whose name merely contains the word is an ordinary detection.
	if _, ok := enc("Win.Test.Encrypted-1"); ok {
		t.Fatal("a name that merely contains Encrypted is a rejection")
	}
}

// The real 42.zip, from a path the tester gives: never committed.
func TestBomb42Real(t *testing.T) {
	p := os.Getenv("CHITOND_TEST_42ZIP")
	if p == "" {
		t.Skip("CHITOND_TEST_42ZIP is not set")
	}
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	eachMode(t, func(t *testing.T, m mode) {
		res, _ := m.run(t, func(c *config.Worker) { c.MaxFileBytes = 1 << 10 }, data)
		if res.Outcome != Rejected && !(res.Outcome == Limit && res.Signature == limRatio) {
			t.Fatalf("outcome %s, body %s", res.Outcome, res.Body)
		}
	})
}

func enc(sig string) (string, bool) { return engine.Encrypted(sig) }

// lyingZip is a zip of the entries whose directory declares the entry named lie to be declared bytes long, whatever it holds.
func lyingZip(t *testing.T, es []ent, lie string, declared uint32) []byte {
	t.Helper()
	z := zipOf(t, es...)
	eocd := len(z) - 22
	at := int(binary.LittleEndian.Uint32(z[eocd+16:]))
	for at < eocd {
		nameLen := int(binary.LittleEndian.Uint16(z[at+28:]))
		if string(z[at+46:at+46+nameLen]) == lie {
			binary.LittleEndian.PutUint32(z[at+24:], declared)
			return z
		}
		at += 46 + nameLen + int(binary.LittleEndian.Uint16(z[at+30:])) + int(binary.LittleEndian.Uint16(z[at+32:]))
	}
	t.Fatalf("no entry %s", lie)
	return nil
}

// An entry that holds more than its zip declared ends the scan as a limit (ExtractFormat) once it passes the declared size: a file,
// and a zip inside the zip, which is copied aside no further than it declared and is never opened.
func TestBombEntryLargerThanDeclared(t *testing.T) {
	file := lyingZip(t, []ent{{name: "fill", data: filler(300 << 10)}, {name: "a.bin", data: filler(64 << 10)}}, "a.bin", 1<<10)
	inner := zipOf(t, ent{name: "x.bin", data: filler(64 << 10)})
	nested := lyingZip(t, []ent{{name: "fill", data: filler(300 << 10)}, {name: "in.zip", data: inner}}, "in.zip", 1<<10)
	for name, data := range map[string][]byte{"a file": file, "a nested zip": nested} {
		t.Run(name, func(t *testing.T) {
			eachMode(t, func(t *testing.T, m mode) {
				res, _ := m.run(t, nil, data)
				wantLimit(t, res, limFormat)
			})
		})
	}
}

// zeroBytes reads as an endless run of zero bytes.
type zeroBytes struct{}

func (zeroBytes) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// deflated is r deflated, with its CRC-32 and length.
func deflated(r io.Reader) rawEntry {
	var b bytes.Buffer
	fw, _ := flate.NewWriter(&b, flate.DefaultCompression)
	h := crc32.NewIEEE()
	n, _ := io.Copy(io.MultiWriter(fw, h), r)
	_ = fw.Close()
	return rawEntry{b.Bytes(), h.Sum32(), n}
}

// rawEntry is a zip entry's deflated bytes, CRC-32 and expanded size.
type rawEntry struct {
	comp []byte
	crc  uint32
	n    int64
}

// zipOfRaw is a zip of entries already deflated.
func zipOfRaw(names []string, es []rawEntry) []byte {
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for i, e := range es {
		w, _ := zw.CreateRaw(&zip.FileHeader{Name: names[i], Method: zip.Deflate, CRC32: e.crc,
			CompressedSize64: uint64(len(e.comp)), UncompressedSize64: uint64(e.n)})
		_, _ = w.Write(e.comp)
	}
	_ = zw.Close()
	return b.Bytes()
}

// rawBomb has the shape of 42.zip, levels deep with fan entries at each level and leaves of zeros of the given size, built the way
// 42.zip is: every entry of a level is the same deflated stream. With marked set, the first entry at every level differs, and its
// leaf starts with the test signature: a scan that reaches the bottom must find it.
func rawBomb(levels, fan int, leaf int64, marked bool) []byte {
	plain := deflated(io.LimitReader(zeroBytes{}, leaf))
	mark := plain
	if marked {
		mark = deflated(io.MultiReader(bytes.NewReader(marker()), io.LimitReader(zeroBytes{}, leaf-int64(len(marker())))))
	}
	var top []byte
	for l := 1; l <= levels; l++ {
		names := make([]string, fan)
		ps, ms := make([]rawEntry, fan), make([]rawEntry, fan)
		for i := range names {
			names[i] = fmt.Sprintf("%d.zip", i)
			if l == 1 {
				names[i] = fmt.Sprintf("f%d.bin", i)
			}
			ps[i], ms[i] = plain, plain
		}
		ms[0] = mark
		pz, mz := zipOfRaw(names, ps), zipOfRaw(names, ms)
		top = mz
		if l < levels {
			plain, mark = deflated(bytes.NewReader(pz)), deflated(bytes.NewReader(mz))
		}
	}
	return top
}

// distinctBomb is a zip of n leaves of zeros of the given size, each starting with its own number, so that no two are the same:
// an engine that scans identical files once must expand every one of them.
func distinctBomb(n int, leaf int64) []byte {
	names, es := make([]string, n), make([]rawEntry, n)
	for i := range names {
		names[i] = fmt.Sprintf("f%d.bin", i)
		es[i] = deflated(io.MultiReader(strings.NewReader(fmt.Sprintf("leaf %08d\n", i)), io.LimitReader(zeroBytes{}, leaf-14)))
	}
	return zipOfRaw(names, es)
}

// A bomb within the largest file is not walked by ChitonScan: it is staged and sent to the engine whole, and the engine opens it
// under its own limits (clamd.conf). This measures what the real engine does with one: the outcome and how long the engine took.
// It fails when a bomb is reported clean though the engine cannot have read all of it, when the engine misses a signature at the
// bottom of one, or when it is still working after 4 minutes. Run by scripts/check.sh against the real engine, with
// CHITOND_TEST_BOMB_ENGINE set.
func TestBombWholeToTheEngine(t *testing.T) {
	if _, _, ok := realEngine(); !ok || os.Getenv("CHITOND_TEST_BOMB_ENGINE") == "" {
		t.Skip("needs the real engine and CHITOND_TEST_BOMB_ENGINE")
	}
	for _, tc := range []struct {
		name     string
		data     func() []byte
		expands  int64
		infected bool // the test signature is at the bottom
		distinct bool // no two leaves are the same
	}{
		{"42.zip shape: 5 levels of 16, identical 1 MiB leaves", func() []byte { return rawBomb(5, 16, 1<<20, false) }, pow(16, 5) << 20, false, false},
		{"the same, with the signature at the bottom of one branch", func() []byte { return rawBomb(5, 16, 1<<20, true) }, pow(16, 5) << 20, true, false},
		{"2 levels of 100, identical 1 MiB leaves", func() []byte { return rawBomb(2, 100, 1<<20, false) }, 10000 << 20, false, false},
		{"40 different leaves of 128 MiB, 5 GiB in all", func() []byte { return distinctBomb(40, 128<<20) }, 40 * 128 << 20, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := tc.data()
			f := archiveFixture(t, func(c *config.Worker) {
				c.MaxFileBytes, c.ChunkSize, c.JobTimeout = 1<<30, 1<<30, 20*time.Minute
				// ChitonScan's own check (step 5a) would stop these first; it is best effort, so this measures what the engine
				// does with a bomb that gets past it.
				c.ArchiveSize, c.ArchiveRatio, c.ArchiveDepth, c.ArchiveEntries, c.BombProbe = 1<<50, 1<<40, 64, 1<<30, 0
			})
			f.serveSized("/bomb", data)
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
			defer cancel()
			t0 := time.Now()
			res, err := f.p.Run(ctx, Job{Key: "k1", ArtefactURL: f.srv.URL + "/bomb?token=secret-token", Name: "lodash", Version: "4.17.20"})
			took := time.Since(t0)
			t.Logf("bomb: %d bytes; expands to %d bytes; mode %s; outcome %s; signature %q; the engine took %s; err %v",
				len(data), tc.expands, res.Mode, res.Outcome, res.Signature, took.Round(time.Millisecond), err)
			switch {
			case res.Mode != ModeWhole:
				t.Fatalf("the bomb was not sent to the engine whole: mode %q", res.Mode)
			case ctx.Err() != nil:
				t.Fatalf("the engine was still working on a %d-byte file after %s", len(data), took.Round(time.Second))
			case tc.infected && res.Outcome != Infected:
				t.Fatalf("the engine did not reach the signature at the bottom: %s %s", res.Outcome, res.Body)
			case tc.distinct && res.Outcome == Clean:
				t.Fatalf("5 GiB of different content, beyond MaxScanSize, was reported clean: %s", res.Body)
			}
		})
	}
}

func pow(b, e int) int64 {
	n := int64(1)
	for ; e > 0; e-- {
		n *= int64(b)
	}
	return n
}

// Step 5a: a bomb small enough to go to the engine whole is stopped by ChitonScan's check first, naming the budget it passed, and the
// engine never sees it; what is not a bomb goes to the engine as before.
func TestBombCheckBeforeTheEngine(t *testing.T) {
	inner := zipOf(t, ent{name: "x.bin", data: filler(64 << 10)})
	for _, tc := range []struct {
		name string
		data []byte
		want string // the budget, or empty for an artefact that goes to the engine
		mod  func(*config.Worker)
	}{
		{"42.zip shape", rawBomb(5, 16, 1<<20, false), limRatio, nil},
		{"42.zip shape, ratio budget very high", rawBomb(5, 16, 1<<20, false), limSize, func(c *config.Worker) { c.ArchiveRatio, c.ArchiveSize = 1<<30, 64<<20 }},
		{"42.zip shape, depth budget 3", rawBomb(5, 16, 1<<20, false), limDepth, func(c *config.Worker) { c.ArchiveRatio, c.ArchiveDepth = 1<<30, 3 }},
		{"many different files", distinctBomb(40, 1<<20), limRatio, nil},
		{"overlapping entries", overlapZip(t, 200, 1<<20, 1<<10), limRatio, nil},
		{"a nested zip larger than it declared", lyingZip(t, []ent{{name: "in.zip", data: inner}}, "in.zip", 1<<10), limFormat, nil},
		{"a gzip of zeros", gz(make([]byte, 8<<20)), limRatio, nil},
		{"a tar.xz of zeros", xzOf(t, tarOf(t, ent{name: "z", data: make([]byte, 8<<20)}), 1<<20), limRatio, nil},
		{"a tar declaring more than the size budget", tarOf(t, ent{name: "a", data: filler(64 << 10)}), limSize, func(c *config.Worker) { c.ArchiveSize = 32 << 10 }},
		{"an ordinary zip", zipOf(t, smallEnts(20)...), "", nil},
		{"an ordinary tar.gz", gz(tarOf(t, smallEnts(20)...)), "", nil},
		{"a gzip of zeros, with the probe off", gz(make([]byte, 8<<20)), "", func(c *config.Worker) { c.BombProbe = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := archiveFixture(t, func(c *config.Worker) {
				bombCfg(c)
				c.MaxFileBytes = 1 << 20
				if tc.mod != nil {
					tc.mod(c)
				}
			})
			if len(tc.data) > int(f.p.Cfg.MaxFileBytes) {
				t.Fatalf("the bomb is %d bytes: it would be walked, not checked", len(tc.data))
			}
			res := f.archive("/b", tc.data)
			if res.Mode != ModeWhole {
				t.Fatalf("mode %q", res.Mode)
			}
			if tc.want == "" {
				if res.Outcome != Clean {
					t.Fatalf("outcome %s, body %s: it should have gone to the engine", res.Outcome, res.Body)
				}
				return
			}
			wantLimit(t, res, tc.want)
			if res.Verdict != nil {
				t.Fatal("a bomb's limit was cached")
			}
		})
	}
}
