package pipeline

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/ulikunitz/xz/lzma"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/inspect"
	"github.com/chitonscan/chitonscan/internal/obs"
	"github.com/chitonscan/chitonscan/internal/queue"
)

func lzmaOf(t *testing.T, data []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	w, err := lzma.NewWriter(&b)
	if err == nil {
		_, err = w.Write(data)
	}
	if err == nil {
		err = w.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

var containerKinds = map[string]string{
	sigSevenZip: inspect.Format7z, sigCAB: inspect.FormatCAB, sigCPIO: inspect.FormatCPIO, sigDEB: inspect.FormatAr,
	sigSquashFS: inspect.FormatSquashFS, sigXAR: inspect.FormatXar, sigISO: inspect.FormatISO, sigUDF: inspect.FormatUDF,
	sigVMDK: inspect.FormatVMDK, sigVHD: inspect.FormatVHD, sigVHDX: inspect.FormatVHDX, sigGPT: inspect.FormatGPT,
	sigMBR: inspect.FormatMBR, sigFAT: inspect.FormatFAT, sigExt: inspect.FormatExt, sigNTFS: inspect.FormatNTFS,
	sigHFS: inspect.FormatHFS,
}

func holding(format string, entries ...packedEntry) []byte {
	return pack(format, packed{Entries: entries})
}

// Each container the inspector reads is walked, as the artefact and inside another archive.
func TestWalkContainers(t *testing.T) {
	for kind, format := range containerKinds {
		data := holding(format, packedEntry{Name: "d", Dir: true}, packedEntry{Name: "bad", Data: "EVIL"},
			packedEntry{Name: "z", Data: blob(zstdOf(t, []byte("EVIL")))})
		if got := sniff(data); got != kind {
			t.Fatalf("%s sniffed as %q", kind, got)
		}
		if got := walkKind(kind); got != kind {
			t.Errorf("%s: walked as %q", kind, got)
		}
		// The artefact is also given whole, where EVIL is in its own bytes.
		// The Zstandard entry holds EVIL as it is, so it is found in the stream and again in its content.
		wantFindings(t, kind, walkOf(t, kind, data, setup{}), "bad Win.Evil-1", "z Win.Evil-1", "z Win.Evil-1")
		nested := walkOf(t, "zip", zipOf(t, file{"in", string(data)}), setup{})
		if nested.result.Rejected || len(nested.result.Detail.Caution) > 0 {
			t.Errorf("%s nested: %+v", kind, nested.result)
		}
		if got := findings(t, nested); !slices.Contains(got, "in/bad Win.Evil-1") || !slices.Contains(got, "in/z Win.Evil-1") {
			t.Errorf("%s nested: %q", kind, got)
		}
	}
	text := []byte(strings.Repeat("EVIL text ", 100))
	wantFindings(t, "lzma", walkOf(t, sigLZMA, lzmaOf(t, text), setup{}), " Win.Evil-1")
	wantFindings(t, "a TAR in LZMA", walkOf(t, sigLZMA, lzmaOf(t, tarOf(t, file{"bad", string(text)})), setup{}),
		"bad Win.Evil-1")
	wantFindings(t, "LZMA in a ZIP", walkOf(t, "zip", zipOf(t, file{"l", string(lzmaOf(t, text))}), setup{}),
		"l Win.Evil-1")
}

// findings walks every part and gives what was found, each as its path and name.
func findings(t *testing.T, w *walking) []string {
	t.Helper()
	var got []string
	for _, p := range w.queued {
		r, err := w.p.Part(t.Context(), w.a, p)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range r.Detail.Findings {
			got = append(got, strings.Join(f.Location, "/")+" "+f.Signature)
		}
	}
	return got
}

// The bytes before and after a 7-Zip archive are of no entry, and are scanned; a CAB's are not looked for.
func TestWalkContainerGaps(t *testing.T) {
	inner := holding(inspect.Format7z, packedEntry{Name: "a", Data: "fine"})
	data := slices.Concat([]byte("EVIL before "), inner, []byte("EVIL after"))
	w := walkOf(t, sigSevenZip, data, setup{split: func(s *Split) { s.WalkAbove = 0 }})
	wantFindings(t, "7-Zip", w, gapName(0, 12)+" Win.Evil-1",
		gapName(int64(12+len(inner)), int64(len(data)))+" Win.Evil-1")
	cab := slices.Concat(holding(inspect.FormatCAB, packedEntry{Name: "a", Data: "fine"}), []byte("EVIL after"))
	wantFindings(t, "CAB", walkOf(t, sigCAB, cab, setup{split: func(s *Split) { s.WalkAbove = 0 }}))
}

// Of several passwords, the right one is tried when the first does not open it, and the scan is refused for the password
// only when none does.
func TestWalkSeveralPasswords(t *testing.T) {
	closed := pack(inspect.Format7z, packed{Closed: true, Entries: []packedEntry{{Name: "a", Data: "EVIL"}}})
	mixed := zipWith(t, plain{"open", "fine"}, locked{"secret", "EVIL"})
	for name, c := range map[string]struct {
		typ  string
		data []byte
	}{"closed 7-Zip": {sigSevenZip, closed}, "ZIP": {sigZIP, mixed}} {
		for what, s := range map[string]struct {
			setup
			reason string
		}{
			"the right one second": {setup{before: []obs.Secret{"wrong"}, password: fakePassword}, ""},
			"the right one third":  {setup{before: []obs.Secret{"wrong", "worse"}, password: fakePassword}, ""},
			"none of them":         {setup{before: []obs.Secret{"wrong", "worse"}}, ReasonEncryptedWrongPassword},
			"the right one only":   {setup{password: fakePassword}, ""},
		} {
			w := walkOf(t, c.typ, c.data, s.setup)
			if w.result.Reason != s.reason || w.result.Rejected != (s.reason != "") {
				t.Errorf("%s, %s: %+v", name, what, w.result)
			}
		}
	}
}

func TestWalkContainerPasswords(t *testing.T) {
	closed := pack(inspect.Format7z, packed{Closed: true, Entries: []packedEntry{{Name: "a", Data: "EVIL"}}})
	entry := holding(inspect.Format7z, packedEntry{Name: "a", Data: "EVIL", Encrypted: true})
	mixed := zipWith(t, plain{"open", "fine"}, locked{"secret", "EVIL"})
	for name, c := range map[string]struct {
		typ  string
		data []byte
		in   string // the encrypted entry's name
	}{"closed 7-Zip": {sigSevenZip, closed, "a"}, "7-Zip entry": {sigSevenZip, entry, "a"}, "ZIP": {sigZIP, mixed, "secret"}} {
		for password, reason := range map[obs.Secret]string{
			"": ReasonEncryptedNoPassword, "wrong": ReasonEncryptedWrongPassword, fakePassword: "",
		} {
			w := walkOf(t, c.typ, c.data, setup{password: password})
			if w.result.Reason != reason || w.result.Rejected != (reason != "") {
				t.Errorf("%s with %d bytes of password: %+v", name, len(string(password)), w.result)
			}
			if reason == "" {
				if got := findings(t, w); !slices.Contains(got, c.in+" Win.Evil-1") {
					t.Errorf("%s: %q", name, got)
				}
			}
		}
	}
}

// An entry listed as encrypted rejects a scan with no password, whatever reading it would give.
func TestWalkContainerListedEncrypted(t *testing.T) {
	detect := &byContent{}
	detect.change = func(_ int, e *inspect.Entry) bool { e.Encrypted = true; return true }
	w := walkOf(t, sigSevenZip, holding(inspect.Format7z, packedEntry{Name: "a", Data: "x"}), setup{detect: detect})
	if w.result.Reason != ReasonEncryptedNoPassword {
		t.Errorf("%+v", w.result)
	}
}

// Entries of a test ZIP: one the worker reads, one that claims to be encrypted and one of a method the worker does not
// implement. The fake reader gives the stored bytes of the last two as their content.
type plain struct{ name, data string }
type locked struct{ name, data string }
type other struct{ name, data string }

func zipWith(t *testing.T, entries ...any) []byte {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	raw := func(name, data string, method, flags uint16) {
		f, err := z.CreateRaw(&zip.FileHeader{Name: name, Method: method, Flags: flags, CRC32: crc32.ChecksumIEEE([]byte(data)),
			CompressedSize64: uint64(len(data)), UncompressedSize64: uint64(len(data))})
		if err == nil {
			_, err = io.WriteString(f, data)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, e := range entries {
		switch e := e.(type) {
		case plain:
			raw(e.name, e.data, zip.Store, 0)
		case locked:
			raw(e.name, e.data, zip.Store, 1)
		case other:
			raw(e.name, e.data, 14, 0)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// The worker and the reader take each entry in step, and must agree on it.
func TestWalkMixedZIP(t *testing.T) {
	data := zipWith(t, plain{"first", "EVIL"}, other{"caf\x82/second", "EVIL"}, plain{"third", "EVIL"})
	// A location is kept as JSON, which has no other way to hold such a name.
	want := []string{"caf\ufffd/second Win.Evil-1", "first Win.Evil-1", "third Win.Evil-1"}
	with := func(change func(int, *inspect.Entry) bool) *walking {
		detect := &byContent{}
		detect.change = change
		return walkOf(t, sigZIP, data, setup{detect: detect, split: func(s *Split) { s.WalkAbove = 0 }})
	}
	got := findings(t, with(nil))
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
	for name, change := range map[string]func(int, *inspect.Entry) bool{
		// As 7-Zip rewrites a name that is not UTF-8.
		"a rewritten name": func(n int, e *inspect.Entry) bool {
			if n == 1 {
				e.Name = "café/second"
			}
			return true
		},
		"no checksum": func(_ int, e *inspect.Entry) bool { e.CRC = 0; return true },
	} {
		if w := with(change); w.result.Rejected {
			t.Errorf("%s: %+v", name, w.result)
		}
	}
	for name, change := range map[string]func(int, *inspect.Entry) bool{
		"another name":     func(n int, e *inspect.Entry) bool { e.Name += "x"; return true },
		"another size":     func(n int, e *inspect.Entry) bool { e.Size++; return true },
		"no size":          func(n int, e *inspect.Entry) bool { e.Size = -1; return true },
		"another checksum": func(n int, e *inspect.Entry) bool { e.CRC ^= 1; return true },
		"one fewer":        func(n int, _ *inspect.Entry) bool { return n != 2 },
		"the first missed": func(n int, _ *inspect.Entry) bool { return n != 0 },
	} {
		if w := with(change); w.result.Reason != ReasonUnopenable {
			t.Errorf("%s: %+v", name, w.result)
		}
	}
}

// One entry that needs the reader does not stop the worker finding what a deflated entry's decompressor leaves unread.
func TestWalkMixedZIPHidden(t *testing.T) {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	add := func(h *zip.FileHeader, stored []byte) {
		f, err := z.CreateRaw(h)
		if err == nil {
			_, err = f.Write(stored)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	stored := append(deflated(t, "fine"), "EVIL"...)
	add(&zip.FileHeader{Name: "a", Method: zip.Deflate, CRC32: crc32.ChecksumIEEE([]byte("fine")),
		CompressedSize64: uint64(len(stored)), UncompressedSize64: 4}, stored)
	add(&zip.FileHeader{Name: "dummy", Flags: 1, CompressedSize64: 1, UncompressedSize64: 1,
		CRC32: crc32.ChecksumIEEE([]byte("x"))}, []byte("x"))
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	w := walkOf(t, sigZIP, b.Bytes(), setup{password: fakePassword, split: func(s *Split) { s.WalkAbove = 0 }})
	got := findings(t, w)
	if w.result.Rejected || len(got) != 1 || !strings.Contains(got[0], "outside any entry") {
		t.Errorf("%+v, %q", w.result, got)
	}
}

// The reader is given what is left of the limits, and the dictionaries of the containers open at once share one budget.
func TestWalkContainerLimits(t *testing.T) {
	two := holding(inspect.Format7z, packedEntry{Name: "a", Data: "12345"}, packedEntry{Name: "b", Data: "12345"})
	for name, c := range map[string]struct {
		change func(*config.Settings)
		limit  string
	}{
		"entries": {func(s *config.Settings) { s.ArchiveEntries = 1 }, limitEntries},
		"size":    {func(s *config.Settings) { s.ArchiveSize = 9 }, limitSize},
	} {
		if w := walkOf(t, sigSevenZip, two, setup{change: c.change}); w.result.Reason != ReasonBombLimit ||
			w.result.Detail.Text != c.limit {
			t.Errorf("%s: %+v", name, w.result)
		}
	}
	inner := pack(inspect.Format7z, packed{Dictionary: 600, Entries: []packedEntry{{Name: "a", Data: "x"}}})
	outer := pack(inspect.Format7z, packed{Dictionary: 500, Entries: []packedEntry{{Name: "i", Data: blob(inner)},
		{Name: "j", Data: blob(inner)}}})
	for memory, reason := range map[config.Size]string{1100: "", 1099: limitDecoder} {
		detect := &byContent{}
		w := walkOf(t, sigSevenZip, outer, setup{detect: detect,
			change: func(s *config.Settings) { s.ArchiveDecoderMemory = memory }})
		if w.result.Detail.Text != reason {
			t.Errorf("memory %d: %+v", memory, w.result)
		}
		if got := detect.jobs[1].Limits.Memory; got != int64(memory)-500 {
			t.Errorf("memory %d: the inner container was given %d", memory, got)
		}
	}
}

// What the reader says after the last entry, a checksum that fails for one, is the archive's fault.
func TestWalkContainerLateFault(t *testing.T) {
	for typ, data := range map[string][]byte{
		sigSevenZip: holding(inspect.Format7z, packedEntry{Name: "a", Data: "EVIL"}),
		sigZIP:      zipWith(t, plain{"a", "EVIL"}, other{"b", "x"}),
	} {
		detect := &byContent{fakeReader: fakeReader{after: corruptFault("a checksum")}}
		w := walkOf(t, typ, data, setup{detect: detect})
		if w.result.Reason != ReasonUnopenable || !slices.Contains(findings(t, w), "a Win.Evil-1") {
			t.Errorf("%s: %+v", typ, w.result)
		}
	}
}

// An inspector that fails says nothing of the archive: the step fails, and is tried again.
func TestContainerFailures(t *testing.T) {
	failed := errors.New("the inspector is gone")
	data := holding(inspect.Format7z, packedEntry{Name: "a", Data: "x"})
	nested := zipOf(t, file{"in", string(data)})
	for name, c := range map[string]struct {
		typ    string
		data   []byte
		reader fakeReader
	}{
		"opening":             {sigSevenZip, data, fakeReader{failure: failed}},
		"reading":             {sigSevenZip, data, fakeReader{midway: failed}},
		"nested":              {sigZIP, nested, fakeReader{failure: failed}},
		"a nested read":       {sigZIP, nested, fakeReader{midway: failed}},
		"a guess":             {sigZIP, zipOf(t, file{"l", string(lzmaOf(t, []byte("text")))}), fakeReader{failure: failed}},
		"a mixed ZIP's entry": {sigZIP, zipWith(t, other{"a", "x"}), fakeReader{midway: failed}},
	} {
		p := New(&byContent{fakeReader: c.reader}, evil{}, &fakeHashes{}, &memoryParts{}, 1, config.Defaults)
		a := Artefact{Reader: &memory{data: c.data}, Type: c.typ, Split: &Split{Stride: 1 << 20}}
		got, err := p.Scan(t.Context(), a, func(queue.Part) error { return nil })
		if !errors.Is(err, failed) {
			t.Errorf("%s: %+v, %v", name, got.Result, err)
		}
	}
	p := New(&byContent{fakeReader: fakeReader{failure: failed}}, evil{}, &fakeHashes{}, nil, 1, config.Defaults)
	if _, err := p.checkArchive(t.Context(), sigSevenZip, &memory{data: data}, config.Defaults(), nil, false); !errors.Is(err, failed) {
		t.Errorf("listing: %v", err)
	}
}

// A nested archive with a signature that cannot be read is flagged. What only looked like a zlib or LZMA stream is the
// file it is.
func TestWalkGuessed(t *testing.T) {
	broken := signature7z + "not packed EVIL"
	w := walkOf(t, sigZIP, zipOf(t, file{"s", broken}), setup{})
	if !slices.Contains(w.result.Detail.Caution, ReasonNestedUnopenable) {
		t.Errorf("a broken 7-Zip: %+v", w.result)
	}
	content := noise(64 << 10)
	for kind, stream := range map[string][]byte{sigLZMA: lzmaOf(t, content), sigZlib: zlibOf(t, content)} {
		// It starts as a stream, and past its beginning is something else.
		cut := append(slices.Clone(stream[:20<<10]), "EVIL"...)
		if got := sniff(cut[:19<<10]); got != kind {
			t.Fatalf("%s: passes the trial as %q", kind, got)
		}
		w := walkOf(t, sigZIP, zipOf(t, file{"g", string(cut)}), setup{})
		if w.result.Rejected || len(w.result.Detail.Caution) > 0 {
			t.Errorf("%s: %+v", kind, w.result)
		}
		if got := findings(t, w); !slices.Contains(got, "g Win.Evil-1") {
			t.Errorf("%s: %q", kind, got)
		}
	}
}

// Bytes outside any entry are rejected for a format clamd does not open only when a signature says they are one. What
// merely passes the zlib or LZMA trial is scanned as the file it is.
func TestWalkGapKinds(t *testing.T) {
	// A stream's start and then noise: it passes the trial.
	passing := func(stream []byte) []byte { return slices.Concat(stream[:8<<10], noise(8<<10), []byte("EVIL")) }
	for kind, gap := range map[string][]byte{
		sigLZMA: passing(lzmaOf(t, noise(64<<10))), sigZlib: passing(zlibOf(t, noise(64<<10))),
	} {
		if got := sniff(gap); got != kind {
			t.Fatalf("%s: passes the trial as %q", kind, got)
		}
		data := slices.Concat(zipOf(t, file{"a", "x"}), gap)
		w := walkOf(t, sigZIP, data, setup{split: func(s *Split) { s.WalkAbove = 0 }})
		if w.result.Rejected || len(w.result.Detail.Caution) > 0 {
			t.Errorf("%s: %+v", kind, w.result)
		}
		if got := findings(t, w); len(got) != 1 || !strings.Contains(got[0], "outside any entry") {
			t.Errorf("%s: %q", kind, got)
		}
	}
	for kind, gap := range map[string]string{
		sigZstd: "\x28\xb5\x2f\xfd", sigDEB: "!<arch>\ndebian-binary", sigSquashFS: "hsqs",
	} {
		w := walkOf(t, sigZIP, slices.Concat(zipOf(t, file{"a", "x"}), []byte(gap)), setup{})
		if w.result.Reason != ReasonUnsupportedFormat || w.result.Detail.Text != kind {
			t.Errorf("%s: %+v", kind, w.result)
		}
	}
}

func TestSniffLZMA(t *testing.T) {
	stream := lzmaOf(t, []byte(strings.Repeat("some text ", 100)))
	alter := func(at int, b byte) []byte {
		out := slices.Clone(stream)
		out[at] = b
		return out
	}
	for name, c := range map[string]struct {
		head []byte
		want bool
	}{
		"a stream":                {stream, true},
		"a long one, cut":         {lzmaOf(t, noise(100<<10))[:sniffSize], true},
		"properties out of range": {alter(0, 225), false},
		"an odd dictionary":       {alter(1, 1), false},
		// The part that is tried decodes: only the header's own check refuses it.
		"a huge size": {func() []byte {
			long := lzmaOf(t, noise(100<<10))[:sniffSize]
			binary.LittleEndian.PutUint64(long[5:], 1<<50)
			return long
		}(), false},
		"a first byte not zero": {alter(13, 1), false},
		"a header alone":        {stream[:13], false},
		"zeros":                 {make([]byte, 100), false},
		"text":                  {[]byte("just some words, long enough to be a header"), false},
	} {
		if got := isLZMA(c.head); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// A 7-Zip archive appended to a program above the file limit is walked, as a ZIP is.
func TestWalkAppendedSevenZip(t *testing.T) {
	inner := holding(inspect.Format7z, packedEntry{Name: "bad", Data: "EVIL"})
	program := func(padding int) []byte { return slices.Concat([]byte("MZ"), make([]byte, padding), inner) }
	// It may start as far in as 1 MiB.
	for padding, want := range map[int]bool{100: true, 1<<20 - 2: true, 1 << 20: false} {
		w := walkOf(t, "pe", program(padding), setup{change: func(s *config.Settings) { s.ScanMaxFileBytes = 64 },
			split: func(s *Split) { s.Stride, s.Overlap = 1<<20, 64 }})
		if got := slices.Contains(findings(t, w), "bad Win.Evil-1"); got != want {
			t.Errorf("after %d bytes: found %v", padding, got)
		}
	}
}

// The bomb check rejects in Prepare by what the listing declares, or for a password it needs.
func TestPrepareContainers(t *testing.T) {
	big := holding(inspect.Format7z, packedEntry{Name: "a", Data: "x", Size: 5000})
	for name, c := range map[string]struct {
		data   []byte
		change func(*config.Settings)
		reason string
		text   string
	}{
		"fine": {big, nil, "", ""},
		"ratio": {big, func(s *config.Settings) { s.ArchiveRatio, s.ArchiveRatioAfter = 1, 10 },
			ReasonBombLimit, limitRatio},
		"size":   {big, func(s *config.Settings) { s.ArchiveSize = 100 }, ReasonBombLimit, limitSize},
		"closed": {pack(inspect.Format7z, packed{Closed: true}), nil, ReasonEncryptedNoPassword, ""},
		"broken": {[]byte(signature7z + "no"), nil, ReasonUnopenable, "cannot be read"},
	} {
		s := config.Defaults()
		if c.change != nil {
			c.change(&s)
		}
		p := New(&fakeInspector{d: inspect.Detection{Type: sigSevenZip}}, &fakeEngine{}, &fakeHashes{}, nil, 1,
			func() config.Settings { return s })
		got, err := p.Prepare(t.Context(), Artefact{Reader: &memory{data: c.data}})
		if err != nil {
			t.Fatal(err)
		}
		if got.Found.Reason != c.reason || !strings.Contains(got.Found.Detail.Text, c.text) || got.Decided != (c.reason != "") ||
			(c.reason == "") != (got.Split != nil) {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// An interactive scan whose archive has encrypted headers is not rejected by Prepare for want of the password: it is
// told to wait, with none of the checks that follow the listing run. With the password every check runs, and a bomb is
// rejected then; any other scan is rejected as before.
func TestPrepareNeedsAPassword(t *testing.T) {
	closed := pack(inspect.Format7z, packed{Closed: true, Entries: []packedEntry{{Name: "a", Data: "x", Size: 5000}}})
	for name, c := range map[string]struct {
		interactive bool
		password    obs.Secret
		change      func(*config.Settings)
		needs       bool
		reason      string
	}{
		"interactive, none":     {true, "", nil, true, ""},
		"not interactive, none": {false, "", nil, false, ReasonEncryptedNoPassword},
		"interactive, wrong":    {true, "wrong", nil, false, ReasonEncryptedWrongPassword},
		"interactive, right":    {true, fakePassword, nil, false, ""},
		"a bomb, none":          {true, "", func(s *config.Settings) { s.ArchiveSize = 100 }, false, ReasonBombLimit},
		"a bomb, right": {true, fakePassword, func(s *config.Settings) { s.ArchiveSize = 100 }, false,
			ReasonBombLimit},
	} {
		s := config.Defaults()
		if c.change != nil {
			c.change(&s)
		}
		p := New(&fakeInspector{d: inspect.Detection{Type: sigSevenZip}}, &fakeEngine{}, &fakeHashes{}, nil, 1,
			func() config.Settings { return s })
		data := closed
		if name == "a bomb, none" {
			data = pack(inspect.Format7z, packed{Entries: []packedEntry{{Name: "a", Data: "x", Size: 5000}}})
		}
		got, err := p.Prepare(t.Context(), Artefact{Reader: &memory{data: data}, Interactive: c.interactive, Passwords: secrets(c.password)})
		if err != nil {
			t.Fatal(err)
		}
		if got.NeedsPassword != c.needs || got.Found.Reason != c.reason || got.Decided != (c.reason != "") {
			t.Errorf("%s: %+v", name, got)
		}
		if c.needs && (got.Split != nil || got.Found.Rejected || got.Found.Infected) {
			t.Errorf("%s: a wait carries what it did not finish: %+v", name, got)
		}
	}
}
