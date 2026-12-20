package pipeline

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"

	"github.com/chitonscan/chitonscan/internal/config"
)

func zstdOf(t *testing.T, data []byte, options ...zstd.EOption) []byte {
	t.Helper()
	w, err := zstd.NewWriter(nil, options...)
	if err != nil {
		t.Fatal(err)
	}
	return w.EncodeAll(data, nil)
}

func xzOf(t *testing.T, data []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	w, err := xz.NewWriter(&b)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func skippableFrame(content string) []byte {
	b := binary.LittleEndian.AppendUint32([]byte{0x5a, 0x2a, 0x4d, 0x18}, uint32(len(content))) //nolint:gosec // short
	return append(b, content...)
}

// noise is n bytes that do not compress.
func noise(n int) []byte {
	b := make([]byte, n)
	rng := rand.New(rand.NewPCG(7, 8)) //nolint:gosec // the same noise every run
	for i := range b {
		b[i] = byte(rng.Uint32()) //nolint:gosec // any byte will do
	}
	return b
}

func TestWalkDecoders(t *testing.T) {
	evil := []byte("EVIL")
	inner := tarOf(t, file{"a", "harmless"}, file{"b", "EVIL"})
	for name, c := range map[string]struct {
		typ  string
		data []byte
		want string
	}{
		"Zstandard":           {"zstd", zstdOf(t, evil), " Win.Evil-1"},
		"XZ":                  {"xz", xzOf(t, evil), " Win.Evil-1"},
		"a TAR.ZST":           {"zstd", zstdOf(t, inner), "b Win.Evil-1"},
		"a TAR.XZ":            {"xz", xzOf(t, inner), "b Win.Evil-1"},
		"Zstandard in a ZIP":  {"zip", zipOf(t, file{"z", string(zstdOf(t, evil))}), "z Win.Evil-1"},
		"Zstandard in XZ":     {"tar", tarOf(t, file{"x", string(xzOf(t, zstdOf(t, evil)))}), "x Win.Evil-1"},
		"XZ in Zstandard":     {"zstd", zstdOf(t, xzOf(t, evil)), " Win.Evil-1"},
		"two frames, two XZs": {"tar", tarOf(t, file{"z", string(slices.Concat(zstdOf(t, []byte("EV")), zstdOf(t, []byte("IL"))))}), "z Win.Evil-1"},
	} {
		// A nested archive is scanned as a file too, where a stream this short holds its content as it is.
		w := walkOf(t, c.typ, c.data, setup{})
		if got := slices.Compact(w.findings(t)); !slices.Equal(got, []string{c.want}) || w.result.Rejected {
			t.Errorf("%s: findings %q, want %q (rejected %s %s)", name, got, c.want, w.result.Reason, w.result.Detail.Text)
		}
	}
}

// What the Zstandard decoder passes over is scanned: all of a stream's skippable frames, joined, as one entry.
func TestWalkSkippableFrames(t *testing.T) {
	const found = "skippable frames, outside any entry Win.Evil-1"
	// Blocks of every kind, and a checksum: noise is stored raw, a run as one byte, and text compressed.
	plain := slices.Concat(noise(200<<10), bytes.Repeat([]byte("a"), 300<<10), []byte(strings.Repeat("some text ", 40<<10)))
	frame := zstdOf(t, plain, zstd.WithEncoderCRC(true))
	split := slices.Concat(skippableFrame("EV"), frame, skippableFrame("IL"), zstdOf(t, []byte("more")))
	two := func(s *config.Settings) { s.ArchiveEntries = 2 }
	wantFindings(t, "split between frames", walkOf(t, "zstd", split, setup{change: two}), found)
	wantFindings(t, "after the last frame", walkOf(t, "zstd", slices.Concat(frame, skippableFrame("EVIL")), setup{}), found)
	wantFindings(t, "a TAR.ZST", walkOf(t, "zstd",
		slices.Concat(zstdOf(t, tarOf(t, file{"a", "x"})), skippableFrame("EVIL")), setup{}), found)
	// A block that is a run stores one byte of it. The encoder makes none here, so the frame is written out: no
	// declared size, a 1 KiB window, and one last block of 100 bytes.
	run := []byte{0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x00, 1 | 1<<1 | 100<<3&0xff, 100 >> 5, 0x00, 'a'}
	wantFindings(t, "after a run", walkOf(t, "zstd", slices.Concat(run, skippableFrame("EVIL")), setup{}), found)
	// A stream that starts with one is Zstandard all the same, and its place follows the stream's.
	nested := zipOf(t, file{"z", string(split)})
	wantFindings(t, "nested", walkOf(t, "zip", nested, setup{}), "z|"+found)
	wantFindings(t, "only zeros", walkOf(t, "zstd", slices.Concat(frame, skippableFrame("\x00\x00\x00\x00")),
		setup{change: func(s *config.Settings) { s.ArchiveEntries = 1 }}))
}

func TestWalkDecoderMemory(t *testing.T) {
	small := func(s *config.Settings) { s.ArchiveDecoderMemory = 1 << 20 }
	big := noise(4 << 20)
	for name, c := range map[string]struct {
		typ  string
		data []byte
	}{
		"Zstandard":              {"zstd", zstdOf(t, big, zstd.WithWindowSize(8<<20), zstd.WithSingleSegment(false))},
		"Zstandard, one segment": {"zstd", zstdOf(t, big, zstd.WithSingleSegment(true))},
		"XZ":                     {"xz", xzOf(t, []byte("x"))}, // the writer's dictionary is 8 MiB
		"XZ, nested":             {"tar", tarOf(t, file{"x", string(xzOf(t, []byte("x")))})},
	} {
		w := walkOf(t, c.typ, c.data, setup{change: small})
		if w.result.Reason != ReasonBombLimit || w.result.Detail.Text != limitDecoder {
			t.Errorf("%s: %+v", name, w.result)
		}
	}
}

// A nested archive that cannot be opened is scanned as a file and the result flagged; only the artefact itself is
// rejected for it.
func TestWalkNestedUnopenable(t *testing.T) {
	const broken = "PK\x03\x04 a test's broken archive EVIL"
	tree := tarOf(t, file{"src/main.go", "package main"}, file{"testdata/broken.zip", broken}, file{"z", "EVIL"})
	w := walkOf(t, "tar", tree, setup{})
	wantFindings(t, "a source tree", w, "testdata/broken.zip Win.Evil-1", "z Win.Evil-1")
	if !slices.Equal(w.result.Detail.Caution, []string{ReasonNestedUnopenable}) {
		t.Errorf("caution: %v", w.result.Detail.Caution)
	}
	if got := walkOf(t, "zip", []byte(broken), setup{}); got.result.Reason != ReasonUnopenable {
		t.Errorf("the artefact itself: %+v", got.result)
	}

	// Broken part way: what was read before is scanned as entries, and the walk goes on, however the entry that the
	// break is in was being written. The archive as a file is stored, not compressed, so EVIL shows there too.
	long := gzipOf(t, []byte("EVIL"+strings.Repeat("b", 3000)))
	cut := string(long[:len(long)-8]) // its checksum is gone
	// The break is past what is looked at first, so that the entry is already being written to where it goes.
	half := tarOf(t, file{"first", "EVIL"}, file{"second", strings.Repeat("c", 100<<10)})
	for name, bounds := range map[string]func(*Pipeline){
		"held":                  nil,
		"checked as it is read": func(p *Pipeline) { p.walkCheckMax = 8 },
		"in a part of its own":  func(p *Pipeline) { p.walkBuffer = 8 },
		"larger than a bundle":  func(p *Pipeline) { p.bundleBytes, p.walkCheckMax, p.walkBuffer = 50<<10, 8, 8 },
	} {
		for what, inner := range map[string]string{"a GZIP": cut, "a TAR": string(half[:1024+512+60<<10])} {
			data := tarOf(t, file{"inner", inner}, file{"after", "EVIL"})
			w := walkOf(t, "tar", data, setup{bounds: bounds})
			got := w.findings(t)
			if w.result.Rejected || !slices.Contains(got, "after Win.Evil-1") ||
				!slices.Equal(w.result.Detail.Caution, []string{ReasonNestedUnopenable}) {
				t.Errorf("%s, %s: %q %+v", what, name, got, w.result)
			}
			if what == "a TAR" && !slices.Contains(got, "inner|first Win.Evil-1") {
				t.Errorf("%s, %s: what was read before the break: %q", what, name, got)
			}
		}
	}
}

// A program above the file limit is chunked, and a ZIP appended to it is walked.
func TestWalkAppended(t *testing.T) {
	program := "MZ a program, EVIL "
	// The entry is compressed, so that only the walk can find what it holds.
	archive := zipOf(t, file{"setup.dat", strings.Repeat("padding ", 200) + "EVIL"})
	limit := func(s *config.Settings) {
		s.ScanMaxFileBytes, s.ScanChunkSize, s.ScanChunkOverlap = 8, 1<<20, 16
	}
	walk := func(data []byte) *walking {
		return walkOf(t, "pe", data, setup{change: limit})
	}
	// The program's own EVIL is the chunk's to find, once: the walk scans no bytes outside the entries.
	w := walk(slices.Concat([]byte(program), archive))
	wantFindings(t, "an installer", w, " Win.Evil-1", "setup.dat Win.Evil-1")
	// The walk's parts follow the chunk's.
	var numbers []int
	for _, p := range w.queued {
		numbers = append(numbers, p.N)
	}
	slices.Sort(numbers)
	if !slices.Equal(numbers, []int{0, 1}) {
		t.Errorf("part numbers %v", numbers)
	}
	for name, data := range map[string]string{
		"a program alone":         program,
		"an end mark and no more": program + "PK\x05\x06",
	} {
		w := walk([]byte(data))
		wantFindings(t, name, w, " Win.Evil-1")
		if len(w.result.Detail.Caution) != 0 || len(w.queued) != 1 {
			t.Errorf("%s: %v, %d parts", name, w.result.Detail.Caution, len(w.queued))
		}
	}
	// One whose directory is whole and whose local header is not.
	broken := slices.Clone(archive)
	broken[0] = 'X'
	w = walk(slices.Concat([]byte(program), broken))
	wantFindings(t, "a broken archive", w, " Win.Evil-1")
	if !slices.Equal(w.result.Detail.Caution, []string{ReasonNestedUnopenable}) {
		t.Errorf("a broken archive: %v", w.result.Detail.Caution)
	}

	// Inside another archive, a program too large for clamd is walked in the same way.
	installer := string(slices.Concat([]byte(program), archive))
	small := func(p *Pipeline) { p.bundleBytes, p.walkCheckMax, p.walkBuffer = 16, 4, 8 }
	nested := walkOf(t, "tar", tarOf(t, file{"bin/setup.exe", installer}), setup{change: limit, bounds: small,
		detect: &byContent{types: map[string]string{"MZ": "pe"}}})
	if got := nested.findings(t); !slices.Contains(got, "bin/setup.exe|setup.dat Win.Evil-1") || nested.result.Rejected {
		t.Errorf("nested: %q %+v", got, nested.result)
	}
}

// The follower keeps its place in whatever the usual tools write: many blocks, each check, streams one after another
// and padding between them, stored and compressed chunks, and many frames.
func TestFollowers(t *testing.T) {
	text := bytes.Repeat([]byte("some text that compresses "), 20<<10)
	mixed := slices.Concat(noise(200<<10), text)
	xzWith := func(c xz.WriterConfig) []byte {
		var b bytes.Buffer
		w, err := c.NewWriter(&b)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(mixed); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	type stream struct {
		kind string
		data []byte
		want []byte
	}
	cases := map[string]stream{
		"xz":                {sigXZ, xzWith(xz.WriterConfig{}), mixed},
		"xz, many blocks":   {sigXZ, xzWith(xz.WriterConfig{BlockSize: 4 << 10}), mixed},
		"xz, no check":      {sigXZ, xzWith(xz.WriterConfig{NoCheckSum: true}), mixed},
		"xz, CRC-32":        {sigXZ, xzWith(xz.WriterConfig{CheckSum: xz.CRC32}), mixed},
		"xz, SHA-256":       {sigXZ, xzWith(xz.WriterConfig{CheckSum: xz.SHA256}), mixed},
		"xz, two and zeros": {sigXZ, slices.Concat(xzOf(t, text), make([]byte, 8), xzOf(t, text), make([]byte, 4)), slices.Concat(text, text)},
		"zstd": {sigZstd, slices.Concat(zstdOf(t, mixed), skippableFrame("x"), zstdOf(t, text, zstd.WithEncoderCRC(false))),
			slices.Concat(mixed, text)},
	}
	// Written by xz 5.8 and zstd 1.5, whose block headers hold the sizes.
	for _, name := range []string{"threads.xz", "threads.zst"} {
		data, err := fs.ReadFile(os.DirFS("testdata"), name)
		if err != nil {
			t.Fatal(err)
		}
		kind := sigXZ
		if strings.HasSuffix(name, ".zst") {
			kind = sigZstd
		}
		cases[name] = stream{kind, data, []byte(strings.Repeat("written by the usual tools\n", 2000))}
	}
	for name, c := range cases {
		s := config.Defaults()
		l := newLimits(s, int64(len(c.data)))
		var got []byte
		err := streamMembers(t.Context(), c.kind, bytes.NewReader(c.data), &source{}, l, func(m member) (err error) {
			got, err = io.ReadAll(m.r)
			return err
		})
		if err != nil || !bytes.Equal(got, c.want) || l.held != 0 {
			t.Errorf("%s: %d bytes of %d, %d still held, %v", name, len(got), len(c.want), l.held, err)
		}
	}
}

// What the worker's decoders cannot read, by design and not by damage, is an unsupported format at any depth.
func TestWalkUnsupportedCompression(t *testing.T) {
	for name, text := range map[string]string{"filtered.xz": "xz filter", "dictionary.zst": "zstd dictionary"} {
		data, err := fs.ReadFile(os.DirFS("testdata"), name)
		if err != nil {
			t.Fatal(err)
		}
		typ := sigXZ
		if strings.HasSuffix(name, ".zst") {
			typ = sigZstd
		}
		for where, w := range map[string]*walking{
			"itself":   walkOf(t, typ, data, setup{}),
			"in a TAR": walkOf(t, "tar", tarOf(t, file{"a", string(data)}), setup{}),
			"deeper":   walkOf(t, "zip", zipOf(t, file{"t.tar", string(tarOf(t, file{"a", string(data)}))}), setup{}),
		} {
			if w.result.Reason != ReasonUnsupportedFormat || w.result.Detail.Text != text {
				t.Errorf("%s, %s: %+v", name, where, w.result)
			}
		}
	}
}

// The XZ library reads a stream that is cut off between blocks as a whole one. It is broken.
func TestWalkXZCutShort(t *testing.T) {
	whole := xzOf(t, []byte("some text"))
	for name, data := range map[string][]byte{"after the header": whole[:12], "before the index": whole[:len(whole)-24]} {
		if w := walkOf(t, sigXZ, data, setup{}); w.result.Reason != ReasonUnopenable {
			t.Errorf("%s: %+v", name, w.result)
		}
	}
}

// archive.decoder_memory is one budget for all the streams open at once.
func TestWalkDecoderBudget(t *testing.T) {
	budget := func(s *config.Settings) { s.ArchiveDecoderMemory = 12 << 20 }
	small := string(xzOf(t, []byte("x"))) // an 8 MiB dictionary
	window := zstd.WithWindowSize(8 << 20)
	filler := strings.Repeat("filler ", 10<<20/7) // past the window, so that all of it is declared
	big := string(zstdOf(t, []byte(filler), window, zstd.WithSingleSegment(false)))
	for name, c := range map[string]struct {
		typ   string
		data  []byte
		fails bool
	}{
		"one after another": {"tar", tarOf(t, file{"a", small}, file{"b", small}), false},
		"XZ in XZ":          {"xz", xzOf(t, tarOf(t, file{"a", small})), true},
		"XZ in Zstandard":   {"zstd", zstdOf(t, tarOf(t, file{"a", small}, file{"f", filler}), window), true},
		"XZ in a ZIP in XZ": {"xz", xzOf(t, tarOf(t, file{"z", string(zipOf(t, file{"a", small}))})), true},
		// A later frame declares more than the first did.
		"a growing stream": {"tar", tarOf(t, file{"g", string(zstdOf(t, []byte("x"))) + big},
			file{"x", small}), false},
		"a later frame past it": {"xz", xzOf(t, tarOf(t, file{"g", string(zstdOf(t, []byte("x"))) + big})), true},
	} {
		w := walkOf(t, c.typ, c.data, setup{change: budget})
		if ran := w.result.Reason == ReasonBombLimit && w.result.Detail.Text == limitDecoder; ran != c.fails {
			t.Errorf("%s: %+v", name, w.result)
		}
	}
	// The check before the walk shares it too, where it opens one stream within another.
	s := config.Defaults()
	budget(&s)
	p := New(&byContent{}, evil{}, &fakeHashes{}, nil, 1, config.Defaults)
	_, err := p.checkArchive(t.Context(), "xz", &memory{data: xzOf(t, tarOf(t, file{"a", small}))}, s, nil, false)
	if rej := rejected(err); rej == nil || rej.text != limitDecoder {
		t.Errorf("the check: %v", err)
	}
}

// Following a stream's structure changes nothing of what a decoder makes of it: what decodes without the follower
// decodes with it, to the same bytes, unless it is refused by name.
func FuzzFollowers(f *testing.F) {
	t := &testing.T{}
	text := []byte(strings.Repeat("follow me ", 100))
	for _, name := range []string{"threads.xz", "threads.zst", "filtered.xz", "dictionary.zst"} {
		data, err := fs.ReadFile(os.DirFS("testdata"), name)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(strings.HasSuffix(name, ".zst"), data)
	}
	f.Add(false, slices.Concat(xzOf(t, text), make([]byte, 4), xzOf(t, noise(1<<10))))
	f.Add(true, slices.Concat(skippableFrame("x"), zstdOf(t, text), zstdOf(t, noise(1<<10))))
	f.Fuzz(func(t *testing.T, isZstd bool, data []byte) {
		const most = 1 << 20
		decode := func(in io.Reader) ([]byte, error) {
			if isZstd {
				z, err := zstd.NewReader(in, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(8<<20))
				if err != nil {
					return nil, err
				}
				defer z.Close()
				return io.ReadAll(io.LimitReader(z, most))
			}
			z, err := xz.ReaderConfig{DictCap: 8 << 20}.NewReader(in)
			if err != nil {
				return nil, err
			}
			return io.ReadAll(io.LimitReader(z, most))
		}
		want, err := decode(bytes.NewReader(data))
		if err != nil {
			return
		}
		share := &stream{l: &limits{memory: 1 << 40}}
		follow := followXZ
		if isZstd {
			follow = followZstd
		}
		got, err := decode(follow(bytes.NewReader(data), share))
		if rej := new(rejection); errors.As(err, &rej) {
			return
		}
		// The XZ library takes a stream cut off between blocks for a whole one. The follower does not.
		if !isZstd && errors.Is(err, io.ErrUnexpectedEOF) {
			return
		}
		if len(want) < most && (err != nil || !bytes.Equal(got, want)) {
			t.Fatalf("zstd %v: %d bytes, %d with the follower, %v", isZstd, len(want), len(got), err)
		}
	})
}
