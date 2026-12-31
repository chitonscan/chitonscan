package pipeline

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/engine"
	"github.com/chitonscan/chitonscan/internal/inspect"
	"github.com/chitonscan/chitonscan/internal/obs"
	"github.com/chitonscan/chitonscan/internal/queue"
)

// bzip2 has no writer in the standard library.
var (
	bzip2Hi   = []byte("\x42\x5a\x68\x39\x31\x41\x59\x26\x53\x59\x9a\x89\xb4\x22\x00\x00\x00\x01\x00\x00\x60\x20\x00\x21\x00\x82\xb1\x77\x24\x53\x85\x09\x09\xa8\x9b\x42\x20")
	bzip2Evil = []byte("\x42\x5a\x68\x39\x31\x41\x59\x26\x53\x59\x05\x38\xc3\xe4\x00\x00\x02\x1f\x80\x40\x00\x10\x00\x02\x24\x01\x00\x16\x61\x40\x10\x20\x00\x31\x00\x00\x0a\x7a\x99\x1e\xa3\x4f\x27\xf6\x14\x92\x4a\xac\x69\x07\x2c\x3b\x17\x72\x45\x38\x50\x90\x05\x38\xc3\xe4") // "EVIL hidden in bzip2"
)

type file struct{ name, data string }

func zipOf(t *testing.T, files ...file) []byte {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for _, f := range files {
		w, err := z.Create(f.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, f.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func tarOf(t *testing.T, files ...file) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, f := range files {
		if err := w.WriteHeader(&tar.Header{Name: f.name, Mode: 0o600, Size: int64(len(f.data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, f.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func gzipOf(t *testing.T, data []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	w.Name = "a name that no path holds"
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// byContent names a type from how the content starts. It is safe to ask from several goroutines, as a walk does.
type byContent struct {
	fakeReader
	types map[string]string // prefix to type, which the marks name as well
	// detections are prefixes to the whole answer.
	detections map[string]inspect.Detection
	// guesses are prefixes to a type that only the model names.
	guesses map[string]string
	delay   bool // answer out of order
	err     error
}

func (f *byContent) Detect(_ context.Context, in inspect.DetectInput) (inspect.Detection, error) {
	if f.err != nil {
		return inspect.Detection{}, f.err
	}
	b, err := io.ReadAll(in.Stream)
	if err != nil {
		return inspect.Detection{}, fmt.Errorf("reading: %w", err)
	}
	if f.delay {
		time.Sleep(time.Duration(rand.IntN(300)) * time.Microsecond) //nolint:gosec // only a jitter
	}
	var d inspect.Detection
	for _, mark := range []string{"Rar!\x1a\x07\x01\x00", "Rar!\x1a\x07\x00"} {
		for at := 0; ; {
			i := bytes.Index(b[at:], []byte(mark))
			if i < 0 {
				break
			}
			if at+i > 0 {
				d.RAROffsets = append(d.RAROffsets, int64(at+i))
			}
			at += i + 1
		}
	}
	slices.Sort(d.RAROffsets)
	for prefix, typ := range f.types {
		if bytes.HasPrefix(b, []byte(prefix)) {
			d.Type, d.Magic = typ, typ
		}
	}
	for prefix, typ := range f.guesses {
		if bytes.HasPrefix(b, []byte(prefix)) {
			d.Type, d.Model = typ, typ
		}
	}
	if bytes.HasPrefix(b, []byte("BLOB")) {
		d.Unidentified = true
	}
	if bytes.HasPrefix(b, []byte("ODD")) {
		d.Reasons = []string{inspect.ReasonTypeDisagreement}
	}
	for prefix, answer := range f.detections {
		if bytes.HasPrefix(b, []byte(prefix)) {
			d = answer
		}
	}
	return d, nil
}

func (f *byContent) Versions() map[string]string { return nil }

// memoryParts is a working store in memory.
type memoryParts struct {
	mu    sync.Mutex
	parts map[int][]byte
	err   error
}

func (m *memoryParts) PutPart(_ context.Context, _ string, n int, r io.Reader) (string, error) {
	if m.err != nil {
		return "", m.err
	}
	b, err := io.ReadAll(r)
	if err != nil {
		return "", err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.parts == nil {
		m.parts = map[int][]byte{}
	}
	m.parts[n] = b
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

func (m *memoryParts) get(n int) []byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.parts[n]
}

func (m *memoryParts) OpenPart(_ context.Context, _ string, n int, _ string) (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(m.get(n))), nil
}

func (m *memoryParts) OpenPartRange(_ context.Context, _ string, n int, off, length int64) (io.ReadCloser, error) {
	return io.NopCloser(io.NewSectionReader(bytes.NewReader(m.get(n)), off, length)), nil
}

// evil is clamd finding the word EVIL in whatever it is given.
type evil struct{ signature string }

func (e evil) Scan(_ context.Context, r io.Reader) (engine.Reply, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return engine.Reply{}, err
	}
	if !bytes.Contains(b, []byte("EVIL")) {
		return engine.Reply{Clean: true}, nil
	}
	if e.signature != "" {
		return engine.Reply{Signature: e.signature}, nil
	}
	return engine.Reply{Signature: "Win.Evil-1"}, nil
}

// walking is a walk and everything it wrote.
type walking struct {
	p      *Pipeline
	a      Artefact
	parts  *memoryParts
	queued []queue.Part
	result PartResult
	// needs is a walk that stopped to wait for a password, with no result.
	needs bool
}

type setup struct {
	change   func(*config.Settings)
	bounds   func(*Pipeline)
	detect   *byContent
	hashes   *fakeHashes
	checks   int
	password obs.Secret
	// before are passwords given first, which open nothing: the password, when there is one, comes after them.
	before []obs.Secret
	split  func(*Split)
	// interactive is a scan the user started from the web interface.
	interactive bool
}

// walkOf walks data, as an artefact of type typ.
func walkOf(t *testing.T, typ string, data []byte, s setup) *walking {
	t.Helper()
	w := &walking{parts: &memoryParts{}}
	settings := config.Defaults()
	if s.change != nil {
		s.change(&settings)
	}
	if s.detect == nil {
		s.detect = &byContent{}
	}
	if s.hashes == nil {
		s.hashes = &fakeHashes{}
	}
	w.p = New(s.detect, evil{}, s.hashes, w.parts, max(s.checks, 2), func() config.Settings { return settings })
	if s.bounds != nil {
		s.bounds(w.p)
	}
	w.a = Artefact{ScanID: "s", Reader: &memory{data: data}, Type: typ, Passwords: append(slices.Clone(s.before), secrets(s.password)...), Interactive: s.interactive,
		Split: &Split{Stride: int64(settings.ScanChunkSize), Overlap: int64(settings.ScanChunkOverlap)}}
	if s.split != nil {
		s.split(w.a.Split)
	}
	got, err := w.p.Scan(t.Context(), w.a, func(p queue.Part) error { w.queued = append(w.queued, p); return nil })
	if err != nil {
		t.Fatal(err)
	}
	if got.NeedsPassword {
		w.needs = true
		return w
	}
	if got.Single || got.Walk != nil || !got.Result.Detail.Walked {
		t.Fatalf("not a walk: %+v", got)
	}
	w.result = got.Result
	return w
}

// findings are what the walk and its parts find, each as its path and signature.
func (w *walking) findings(t *testing.T) []string {
	t.Helper()
	var out []string
	add := func(r PartResult) {
		for _, f := range r.Detail.Findings {
			out = append(out, strings.Join(f.Location, "|")+" "+f.Signature)
		}
	}
	add(w.result)
	for _, part := range w.queued {
		r, err := w.p.Part(t.Context(), w.a, part)
		if err != nil {
			t.Fatal(err)
		}
		if !r.Detail.Walked && !isProgram(w.a.Type) { // a program's own chunks are not the walk's
			t.Errorf("part %d is not marked as a walk's", part.N)
		}
		add(r)
	}
	slices.Sort(out)
	return out
}

func wantFindings(t *testing.T, name string, w *walking, want ...string) {
	t.Helper()
	slices.Sort(want)
	if got := w.findings(t); !slices.Equal(got, want) || w.result.Rejected {
		t.Errorf("%s: findings %q, want %q (rejected %s %s)", name, got, want, w.result.Reason, w.result.Detail.Text)
	}
}

// Each format, nested in others, gives the paths of what is found. A compressed stream adds nothing to a path, and a
// compressed TAR is one archive.
func TestWalkPaths(t *testing.T) {
	tarGz := gzipOf(t, tarOf(t, file{"dir/bad.txt", "EVIL"}, file{"good.txt", "fine"}))
	inner := zipOf(t, file{"bad.dll", "EVIL"}, file{"ok", "fine"})
	for name, c := range map[string]struct {
		typ  string
		data []byte
		want []string
	}{
		"a ZIP":    {"zip", zipOf(t, file{"a.txt", "EVIL"}, file{"b.txt", "fine"}), []string{"a.txt Win.Evil-1"}},
		"a TAR":    {"tar", tarOf(t, file{"a.txt", "EVIL one"}, file{"b.txt", "EVIL two"}), []string{"a.txt Win.Evil-1", "b.txt Win.Evil-1"}},
		"a GZIP":   {"gzip", gzipOf(t, []byte("EVIL")), []string{" Win.Evil-1"}},
		"a BZIP2":  {"bzip2", bzip2Evil, []string{" Win.Evil-1"}},
		"a TAR.GZ": {"gzip", tarGz, []string{"dir/bad.txt Win.Evil-1"}},
		// The nested archive is scanned as a file too, so a signature that matches the whole of it applies: here the
		// fake engine sees the word in the stored ZIP, and no entry of the nested bundle but the archive itself.
		"a ZIP in a TAR.GZ": {"gzip", gzipOf(t, tarOf(t, file{"lib/plugin.zip", string(inner)})),
			[]string{"lib/plugin.zip Win.Evil-1", "lib/plugin.zip|bad.dll Win.Evil-1"}},
		"a GZIP in a ZIP": {"zip", zipOf(t, file{"notes.txt.gz", string(gzipOf(t, []byte("EVIL")))}),
			[]string{"notes.txt.gz Win.Evil-1"}},
		"a TAR.GZ in a ZIP": {"zip", zipOf(t, file{"x.tgz", string(tarGz)}), []string{"x.tgz|dir/bad.txt Win.Evil-1"}},
	} {
		w := walkOf(t, c.typ, c.data, setup{detect: &byContent{}})
		got := w.findings(t)
		// The compressed bytes of a stored archive may or may not hold the word; its own entry is what is checked.
		slices.Sort(c.want)
		for _, want := range c.want {
			// A stored ZIP's compressed bytes need not hold the word.
			optional := name == "a ZIP in a TAR.GZ" && want == "lib/plugin.zip Win.Evil-1"
			if !slices.Contains(got, want) && !optional {
				t.Errorf("%s: %q lacks %q (%+v)", name, got, want, w.result)
			}
		}
		for _, g := range got {
			if !slices.Contains(c.want, g) {
				t.Errorf("%s: unexpected %q", name, g)
			}
		}
		if w.result.Rejected {
			t.Errorf("%s: rejected %s %s", name, w.result.Reason, w.result.Detail.Text)
		}
	}
}

// The TAR of a compressed TAR is written to no part.
func TestWalkCompressedTARStoresNoTAR(t *testing.T) {
	data := tarOf(t, file{"a", "EVIL"})
	w := walkOf(t, "gzip", gzipOf(t, data), setup{})
	if len(w.queued) != 1 {
		t.Fatalf("%d parts, want one bundle of files", len(w.queued))
	}
	// The bundle holds the member, not the TAR it was in.
	r := tar.NewReader(bytes.NewReader(w.parts.get(0)))
	h, err := r.Next()
	if err != nil || h.PAXRecords[locationRecord] != `["a"]` {
		t.Fatalf("%+v, %v", h, err)
	}
	if got, err := io.ReadAll(r); err != nil || string(got) != "EVIL" {
		t.Errorf("the entry is %q, %v", got, err)
	}
	if _, err := r.Next(); !errors.Is(err, io.EOF) {
		t.Errorf("more than one entry: %v", err)
	}
}

// A link's target is never read. A TAR's link has no bytes; a ZIP's holds its target's path, checked like any entry's.
func TestWalkLinks(t *testing.T) {
	var tb bytes.Buffer
	tw := tar.NewWriter(&tb)
	for _, h := range []*tar.Header{
		{Name: "target", Mode: 0o600, Size: 4},
		{Name: "sym", Typeflag: tar.TypeSymlink, Linkname: "target"},
		{Name: "hard", Typeflag: tar.TypeLink, Linkname: "target"},
	} {
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Size > 0 {
			if _, err := tw.Write([]byte("EVIL")); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	wantFindings(t, "a TAR's links", walkOf(t, "tar", tb.Bytes(), setup{}), "target Win.Evil-1")
	// Each link counts as an entry.
	three := func(n int) setup {
		return setup{change: func(s *config.Settings) { s.ArchiveEntries = n }}
	}
	if w := walkOf(t, "tar", tb.Bytes(), three(3)); w.result.Rejected {
		t.Errorf("3 entries of 3: %+v", w.result)
	}
	if w := walkOf(t, "tar", tb.Bytes(), three(2)); w.result.Detail.Text != limitEntries {
		t.Errorf("3 entries of 2: %+v", w.result)
	}

	var zb bytes.Buffer
	zw := zip.NewWriter(&zb)
	h := &zip.FileHeader{Name: "link"}
	h.SetMode(0o777 | 1<<27) // fs.ModeSymlink
	w, err := zw.CreateHeader(h)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("EVIL")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	wantFindings(t, "a ZIP's link", walkOf(t, "zip", zb.Bytes(), setup{}), "link Win.Evil-1")
}

// Each limit holds at itself and rejects one past it, during the walk.
func TestWalkLimits(t *testing.T) {
	nested := zipOf(t, file{"inner", string(zipOf(t, file{"a", "x"}))})
	two := zipOf(t, file{"a", "12345"}, file{"b", "12345"})
	big := zipOf(t, file{"a", strings.Repeat("0", 4000)})
	for name, c := range map[string]struct {
		data   []byte
		change func(*config.Settings)
		past   func(*config.Settings)
		limit  string
	}{
		"depth":   {nested, func(s *config.Settings) { s.ArchiveDepth = 2 }, func(s *config.Settings) { s.ArchiveDepth = 1 }, limitDepth},
		"entries": {two, func(s *config.Settings) { s.ArchiveEntries = 2 }, func(s *config.Settings) { s.ArchiveEntries = 1 }, limitEntries},
		"size":    {two, func(s *config.Settings) { s.ArchiveSize = 10 }, func(s *config.Settings) { s.ArchiveSize = 9 }, limitSize},
		"ratio": {big,
			func(s *config.Settings) { s.ArchiveRatio, s.ArchiveRatioAfter = 4000/len(big)+1, 100 },
			func(s *config.Settings) { s.ArchiveRatio, s.ArchiveRatioAfter = 4000/len(big)-1, 100 }, limitRatio},
	} {
		if w := walkOf(t, "zip", c.data, setup{change: c.change}); w.result.Rejected {
			t.Errorf("%s at the limit: %+v", name, w.result)
		}
		w := walkOf(t, "zip", c.data, setup{change: c.past})
		if w.result.Reason != ReasonBombLimit || w.result.Detail.Text != c.limit {
			t.Errorf("%s past the limit: %+v", name, w.result)
		}
	}
}

// What the walk cannot open or does not walk rejects the scan, and what was read before it is still scanned.
func TestWalkRejections(t *testing.T) {
	encrypted := zipOf(t, file{"first", "EVIL"}, file{"secret", "x"})
	mark := func(b []byte, offset int, v uint16) []byte {
		b = slices.Clone(b)
		// The second central directory record: its flags or method.
		i := bytes.LastIndex(b, []byte("PK\x01\x02"))
		binary.LittleEndian.PutUint16(b[i+offset:], v)
		return b
	}
	cut := gzipOf(t, []byte(strings.Repeat("a long stream ", 100)))
	for name, c := range map[string]struct {
		typ    string
		data   []byte
		set    setup
		reason string
		text   string
	}{
		"encrypted":                     {"zip", mark(encrypted, 8, 1), setup{}, ReasonEncryptedNoPassword, ""},
		"encrypted, the wrong password": {"zip", mark(encrypted, 8, 1), setup{password: "wrong"}, ReasonEncryptedWrongPassword, ""},
		"a method the reader lacks":     {"zip", mark(encrypted, 10, 98), setup{}, ReasonUnsupportedFormat, "compression"},
		"cut short":                     {"gzip", cut[:len(cut)-12], setup{}, ReasonUnopenable, "cannot be read"},
		"not a ZIP":                     {"zip", []byte("PK\x03\x04 and no more"), setup{}, ReasonUnopenable, "cannot be read"},
		"an MSI, which the inspector names": {"zip", zipOf(t, file{"setup", "MSI"}),
			setup{detect: &byContent{types: map[string]string{"MSI": "msi"}}}, ReasonUnsupportedFormat, "msi"},
	} {
		w := walkOf(t, c.typ, c.data, c.set)
		if !w.result.Rejected || w.result.Reason != c.reason || !strings.Contains(w.result.Detail.Text, c.text) {
			t.Errorf("%s: %+v", name, w.result)
		}
		if strings.HasPrefix(name, "encrypted") || name == "another method" {
			if got := w.findings(t); !slices.Equal(got, []string{"first Win.Evil-1"}) {
				t.Errorf("%s: what was read before is not scanned: %q", name, got)
			}
		}
	}
}

// Entries that share their data are a bomb.
func TestWalkOverlap(t *testing.T) {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	z.RegisterCompressor(zip.Deflate, func(w io.Writer) (io.WriteCloser, error) { return flate.NewWriter(w, 1) })
	for _, name := range []string{"a", "b"} {
		w, err := z.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, "the same"); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	data := b.Bytes()
	// The second record now points at the first's local header.
	i := bytes.LastIndex(data, []byte("PK\x01\x02"))
	binary.LittleEndian.PutUint32(data[i+42:], 0)
	if w := walkOf(t, "zip", data, setup{}); w.result.Reason != ReasonBombLimit || w.result.Detail.Text != limitOverlap {
		t.Errorf("%+v", w.result)
	}
}

// Held in memory or streamed to a part of its own, at walk_buffer and one byte past it, gives the same findings.
func TestWalkBuffer(t *testing.T) {
	inner := zipOf(t, file{"bad", "EVIL"})
	content := []byte("EVIL" + strings.Repeat(".", 200))
	for name, c := range map[string]struct {
		typ    string
		data   []byte
		buffer int
		want   string
		own    bool
	}{
		"a ZIP at the buffer":    {"tar", tarOf(t, file{"in.zip", string(inner)}), len(inner), "in.zip|bad Win.Evil-1", false},
		"a ZIP past it":          {"tar", tarOf(t, file{"in.zip", string(inner)}), len(inner) - 1, "in.zip|bad Win.Evil-1", true},
		"a stream at the buffer": {"gzip", gzipOf(t, content), len(content), " Win.Evil-1", false},
		"a stream past it":       {"gzip", gzipOf(t, content), len(content) - 1, " Win.Evil-1", true},
		"a ZIP in a TAR.GZ at the buffer": {"gzip", gzipOf(t, tarOf(t, file{"in.zip", string(inner)})), len(inner),
			"in.zip|bad Win.Evil-1", false},
		"a ZIP in a TAR.GZ past it": {"gzip", gzipOf(t, tarOf(t, file{"in.zip", string(inner)})), len(inner) - 1,
			"in.zip|bad Win.Evil-1", true},
		"a GZIP in a ZIP at the buffer": {"zip", zipOf(t, file{"in.gz", string(gzipOf(t, content))}), len(content),
			"in.gz Win.Evil-1", false},
		"a GZIP in a ZIP past it": {"zip", zipOf(t, file{"in.gz", string(gzipOf(t, content))}), len(content) - 1,
			"in.gz Win.Evil-1", true},
	} {
		w := walkOf(t, c.typ, c.data, setup{bounds: func(p *Pipeline) { p.walkBuffer = int64(c.buffer); p.walkCheckMax = 8 }})
		if got := w.findings(t); !slices.Contains(got, c.want) {
			t.Errorf("%s: %q", name, got)
		}
		own := slices.ContainsFunc(w.queued, func(p queue.Part) bool { return bytes.Contains(p.Payload, []byte(`"of":`)) })
		if own != c.own {
			t.Errorf("%s: a part of its own is %v", name, own)
		}
	}
}

// An entry larger than a bundle is a part of its own, in chunks, and a bundle closes when it is full.
func TestWalkBundles(t *testing.T) {
	large := strings.Repeat("-", 100) + "EVIL" + strings.Repeat("-", 100)
	data := tarOf(t, file{"a", "1234"}, file{"b", "1234"}, file{"c", "1234"}, file{"large", large}, file{"d", "EVIL"})
	w := walkOf(t, "tar", data, setup{
		change: func(s *config.Settings) { s.ScanChunkSize, s.ScanChunkOverlap = 80, 8 },
		bounds: func(p *Pipeline) { p.bundleBytes, p.bundleEntries, p.walkCheckMax = 100, 2, 4 },
	})
	var payloads []string
	for i, p := range w.queued {
		payloads = append(payloads, string(p.Payload))
		if p.SHA256 == "" {
			t.Errorf("part %d has no hash: a retry could not tell that it changed", i)
		}
	}
	// a and b fill the first bundle; c starts the second, which stays open while the large entry is written.
	want := []int{0, 2, 3, 4, 1}
	var numbers []int
	for _, p := range w.queued {
		numbers = append(numbers, p.N)
	}
	if !slices.Equal(numbers, want) {
		t.Errorf("numbers %v, want %v: %v", numbers, want, payloads)
	}
	wantFindings(t, "a large entry", w, "d Win.Evil-1", "large|bytes=80-167 Win.Evil-1")
}

// The same archive gives the same bundles byte for byte under the same numbers, however many entries are checked at
// once and in whatever order they end.
func TestWalkDeterministic(t *testing.T) {
	var files []file
	for i := range 40 {
		text := fmt.Sprintf("entry %d", i)
		switch i % 7 {
		case 0:
			text = "EVIL " + text
		case 3:
			text = "ODD " + text
		}
		files = append(files, file{fmt.Sprintf("f%02d", i), text})
	}
	files = append(files, file{"in.zip", string(zipOf(t, file{"x", "EVIL"}))})
	data := tarOf(t, files...)
	run := func(checks int) (*walking, string) {
		w := walkOf(t, "tar", data, setup{checks: checks, detect: &byContent{delay: true},
			hashes: &fakeHashes{list: "l"}, bounds: func(p *Pipeline) { p.bundleEntries = 9 }})
		var all strings.Builder
		for _, part := range w.queued {
			fmt.Fprintf(&all, "%d %s %s %x\n", part.N, part.SHA256, part.Payload, w.parts.get(part.N))
		}
		fmt.Fprintf(&all, "%+v", w.result)
		return w, all.String()
	}
	_, one := run(1)
	w, four := run(4)
	if one != four {
		t.Error("walk_checks 1 and 4 differ")
	}
	if len(w.result.Detail.Findings) != 42 || !slices.Equal(w.result.Detail.Caution, []string{inspect.ReasonTypeDisagreement}) {
		t.Errorf("%d blocklist matches, caution %v", len(w.result.Detail.Findings), w.result.Detail.Caution)
	}
}

// Entries are held to the blocklists and the executable policy, with their paths.
func TestWalkPolicies(t *testing.T) {
	data := zipOf(t, file{"app", "MZ large enough"})
	detect := &byContent{types: map[string]string{"MZ": "pe"}}
	policy := func(p string) setup {
		return setup{detect: detect, change: func(s *config.Settings) { s.ScanExecMaxBytes, s.ScanExecPolicy = 4, p }}
	}
	wantFindings(t, "flagged", walkOf(t, "zip", data, policy(config.ExecFlag)), "app "+policySignature)
	if w := walkOf(t, "zip", data, policy(config.ExecReject)); w.result.Reason != ReasonExecutableTooLarge {
		t.Errorf("rejected: %+v", w.result)
	}
	w := walkOf(t, "zip", data, setup{hashes: &fakeHashes{list: "vendors"}})
	if !w.result.Infected {
		t.Errorf("a blocklisted entry: %+v", w.result)
	}
	wantFindings(t, "blocklisted", w, "app Blocklist.vendors")
}

// A failure of the inspector or of the store ends the walk as a failure, not as something the archive did.
func TestWalkFailures(t *testing.T) {
	down := errors.New("down")
	data := zipOf(t, file{"a", "x"}, file{"b", "y"})
	for name, c := range map[string]struct {
		detect *byContent
		parts  error
		emit   error
	}{
		"inspector": {detect: &byContent{err: down}}, "store": {detect: &byContent{}, parts: down},
		"queue": {detect: &byContent{}, emit: down},
	} {
		p := New(c.detect, evil{}, &fakeHashes{}, &memoryParts{err: c.parts}, 2, config.Defaults)
		a := Artefact{Reader: &memory{data: data}, Type: "zip", Split: &Split{Stride: 1 << 30}}
		got, err := p.Scan(t.Context(), a, func(queue.Part) error { return c.emit })
		if !errors.Is(err, down) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
}

// Which archives at or below the file limit are walked: those holding what clamd would not look into, and those that
// expand past archive.walk_above.
func TestWalkedOrWhole(t *testing.T) {
	nestedZIP := string(zipOf(t, file{"a", "x"}))
	for name, c := range map[string]struct {
		typ  string
		data []byte
		walk bool
	}{
		"nothing but files":            {"zip", zipOf(t, file{"a", "x"}), false},
		"a TAR.GZ of files":            {"gzip", gzipOf(t, tarOf(t, file{"a", "x"})), false},
		"a GZIP in a ZIP":              {"zip", zipOf(t, file{"a.gz", string(gzipOf(t, []byte("x")))}), false},
		"Zstandard":                    {"zip", zipOf(t, file{"z", "\x28\xb5\x2f\xfd"}), true},
		"Zstandard in a TAR.GZ":        {"gzip", gzipOf(t, tarOf(t, file{"z", "\x28\xb5\x2f\xfd"})), true},
		"Zstandard in a GZIP in a ZIP": {"zip", zipOf(t, file{"g", string(gzipOf(t, []byte("\x28\xb5\x2f\xfd")))}), true},
		"RPM":                          {"tar", tarOf(t, file{"r", "\xed\xab\xee\xdb"}), true},
		"XZ":                           {"tar", tarOf(t, file{"x", string(xzOf(t, []byte("x")))}), false},
		"Zstandard in XZ":              {"tar", tarOf(t, file{"x", string(xzOf(t, []byte("\x28\xb5\x2f\xfd")))}), true},
		"a broken GZIP":                {"tar", tarOf(t, file{"g", "\x1f\x8b\x08 broken"}), true},
		"a ZIP in a ZIP":               {"zip", zipOf(t, file{"in.zip", nestedZIP}), false},
		"Zstandard in a ZIP in a ZIP":  {"zip", zipOf(t, file{"in.zip", string(zipOf(t, file{"z", "\x28\xb5\x2f\xfd"}))}), true},
		"encrypted in a ZIP in a ZIP":  {"zip", zipOf(t, file{"in.zip", string(zipWith(t, locked{"a", "x"}))}), true},
		"a 7-Zip in a TAR":             {"tar", tarOf(t, file{"s", "7z\xbc\xaf\x27\x1c"}), true},
		"a fixed VHD":                  {"tar", tarOf(t, file{"disk", strings.Repeat("\x00", 100<<10) + "conectix" + strings.Repeat("\x00", 504)}), true},
		"an MSI":                       {"zip", zipOf(t, file{"m", "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1 MSI"}), true},
		"an office document":           {"zip", zipOf(t, file{"d", "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1 DOC"}), false},
	} {
		detect := &byContent{types: map[string]string{
			"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1 MSI": "msi", "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1 DOC": "doc",
		}}
		p := New(detect, evil{}, &fakeHashes{}, nil, 1, config.Defaults)
		got, err := p.checkArchive(t.Context(), c.typ, &memory{data: c.data}, config.Defaults(), nil, false)
		if err != nil || got != c.walk {
			t.Errorf("%s: walked %v, %v; want %v", name, got, err, c.walk)
		}
	}
	// At archive.walk_above it is scanned whole, and one byte past it walked. A TAR's headers are not counted.
	content := strings.Repeat("a", 100)
	for typ, data := range map[string][]byte{
		"zip":  zipOf(t, file{"a", content[:60]}, file{"b", content[:40]}),
		"tar":  tarOf(t, file{"a", content[:60]}, file{"b", content[:40]}),
		"gzip": gzipOf(t, []byte(content)),
	} {
		for above, want := range map[config.Size]bool{100: false, 99: true} {
			s := config.Defaults()
			s.ArchiveWalkAbove = above
			p := New(&byContent{}, evil{}, &fakeHashes{}, nil, 1, config.Defaults)
			got, err := p.checkArchive(t.Context(), typ, &memory{data: data}, s, nil, false)
			if err != nil || got != want {
				t.Errorf("%s of 100 bytes, walk_above %d: walked %v, %v", typ, above, got, err)
			}
		}
	}
}

// The bomb check rejects in Prepare: by a ZIP's directory, and for a stream by what its first bytes expand to.
func TestPrepareBombs(t *testing.T) {
	zeros := strings.Repeat("\x00", 1<<20)
	for name, c := range map[string]struct {
		typ    string
		data   []byte
		change func(*config.Settings)
		limit  string
	}{
		"a ZIP's declared size":                 {"zip", zipOf(t, file{"a", zeros}), func(s *config.Settings) { s.ArchiveSize = 1 << 19 }, limitSize},
		"a ZIP's entries":                       {"zip", zipOf(t, file{"a", "x"}, file{"b", "x"}), func(s *config.Settings) { s.ArchiveEntries = 1 }, limitEntries},
		"a stream's ratio, from the first byte": {"gzip", gzipOf(t, []byte(zeros)), func(s *config.Settings) { s.ArchiveRatio = 10 }, limitRatio},
		"nested streams":                        {"gzip", gzipOf(t, gzipOf(t, []byte("x"))), func(s *config.Settings) { s.ArchiveDepth = 1 }, limitDepth},
		"not an archive":                        {"zip", []byte("PK\x03\x04 and no more"), nil, ""},
	} {
		p := pipelineWith(&fakeInspector{d: inspect.Detection{Type: c.typ}}, &fakeEngine{}, &fakeHashes{}, c.change)
		got, err := p.Prepare(t.Context(), Artefact{Reader: &memory{data: c.data}})
		want := ReasonBombLimit
		if c.limit == "" {
			want, c.limit = ReasonUnopenable, "an archive cannot be read"
		}
		if err != nil || !got.Decided || got.Found.Reason != want || got.Found.Detail.Text != c.limit {
			t.Errorf("%s: %+v, %v", name, got.Found, err)
		}
	}
	// An archive to be walked is given its split.
	p := pipelineWith(&fakeInspector{d: inspect.Detection{Type: "zip"}}, &fakeEngine{}, &fakeHashes{}, nil)
	got, err := p.Prepare(t.Context(), Artefact{Reader: &memory{data: zipOf(t, file{"in.zip", string(zipOf(t, file{"z", "\x28\xb5\x2f\xfd"}))})}})
	if err != nil || got.Decided || got.Split == nil {
		t.Errorf("to be walked: %+v, %v", got, err)
	}
}

// A whole scan that clamd could not finish looking at walks what the worker can walk.
func TestScanWalksInstead(t *testing.T) {
	for signature, pua := range map[string]bool{
		"Heuristics.Encrypted.Zip": false, "Heuristics.Limits.Exceeded.MaxFiles": false, "PUA.Test": true,
	} {
		p := New(&byContent{}, evil{signature}, &fakeHashes{}, nil, 1, config.Defaults)
		got, err := p.Scan(t.Context(), Artefact{Reader: &memory{data: []byte("EVIL")}, Type: "docx"}, nil)
		if err != nil || got.Walk == nil || got.Single || got.Result.PUA != pua || got.Result.Rejected {
			t.Errorf("%s: %+v, %v", signature, got, err)
		}
		// What nothing walks is rejected as before.
		got, err = p.Scan(t.Context(), Artefact{Reader: &memory{data: []byte("EVIL")}, Type: "pdf"}, nil)
		if err != nil || got.Walk != nil || !got.Single || !got.Result.Rejected {
			t.Errorf("%s on a PDF: %+v, %v", signature, got, err)
		}
	}
}

// A bundle's reply: what is ignored for nested archives, and what a PUA match may hide.
func TestBundleReplies(t *testing.T) {
	part := func(signature, typ string, nested bool) PartResult {
		t.Helper()
		w := walkOf(t, "tar", tarOf(t, file{"in.gz", string(gzipOf(t, []byte("x")))}, file{"EVIL", "EVIL"}), setup{})
		w.p.engine = evil{signature}
		w.p.inspector = &byContent{types: map[string]string{"EVIL": typ}}
		i := slices.IndexFunc(w.queued, func(p queue.Part) bool { return bytes.Contains(p.Payload, []byte(`"nested"`)) == nested })
		if nested {
			w.parts.parts[w.queued[i].N] = tarOf(t, file{"EVIL", "EVIL"})
			sum := sha256.Sum256(w.parts.get(w.queued[i].N))
			w.queued[i].SHA256 = hex.EncodeToString(sum[:])
		}
		r, err := w.p.Part(t.Context(), w.a, w.queued[i])
		if err != nil && !strings.Contains(err.Error(), "entry") {
			t.Fatal(err)
		}
		return r
	}
	if r := part("Heuristics.Limits.Exceeded.MaxFiles", "text", false); r.Reason != ReasonEngineLimit {
		t.Errorf("a limit on files: %+v", r)
	}
	if r := part("Heuristics.Encrypted.Zip", "text", false); r.Reason != ReasonEncryptedNoPassword {
		t.Errorf("encrypted among files: %+v", r)
	}
	if r := part("PUA.Test", "pdf", false); !r.PUA || r.Reason != ReasonEngineLimit || r.Detail.Text != "pua" {
		t.Errorf("PUA on a PDF in a bundle: %+v", r)
	}
	if r := part("PUA.Test", "text", false); !r.PUA || r.Rejected {
		t.Errorf("PUA on text in a bundle: %+v", r)
	}
	for _, signature := range []string{"Heuristics.Limits.Exceeded.MaxFiles", "Heuristics.Encrypted.Zip"} {
		if r := part(signature, "text", true); r.Rejected || len(r.Detail.Findings) != 0 {
			t.Errorf("%s on nested archives: %+v", signature, r)
		}
	}
}

// failing is an artefact whose reads fail part way.
type failing struct {
	memory
	after int64
	err   error
}

func (f *failing) Open(context.Context) (io.ReadCloser, error) {
	return io.NopCloser(io.MultiReader(bytes.NewReader(f.data[:f.after]), errReader{f.err})), nil
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

// A store that fails while an archive is looked into, inside another one included, is a failure to be retried, not a
// corrupt archive.
func TestReadFailureIsNotCorruption(t *testing.T) {
	down := errors.New("the store is down")
	noise := make([]byte, 200<<10)
	rng := rand.New(rand.NewPCG(3, 4)) //nolint:gosec // the same noise every run
	for i := range noise {
		noise[i] = byte(rng.Uint32()) //nolint:gosec // any byte will do
	}
	data := tarOf(t, file{"in.gz", string(gzipOf(t, noise))})
	p := New(&byContent{}, evil{}, &fakeHashes{}, &memoryParts{}, 2, config.Defaults)
	r := &failing{memory: memory{data: data}, after: 100 << 10, err: down}
	_, err := p.checkArchive(t.Context(), sigTAR, r, config.Defaults(), nil, false)
	if !errors.Is(err, down) || rejected(err) != nil {
		t.Errorf("in the check: %v", err)
	}
	got, err := p.Scan(t.Context(), Artefact{Reader: r, Type: "tar", Split: &Split{Stride: 1 << 30}},
		func(queue.Part) error { return nil })
	if !errors.Is(err, down) {
		t.Errorf("in the walk: %+v, %v", got, err)
	}
}

// A rejection a parallel check finds leaves the bundles the same every time.
func TestWalkRejectionIsDeterministic(t *testing.T) {
	files := []file{{"app", "MZ program"}}
	for i := range 60 {
		files = append(files, file{fmt.Sprintf("f%02d", i), strings.Repeat("x", i)})
	}
	data := tarOf(t, files...)
	var first []byte
	for i := range 5 {
		w := walkOf(t, "tar", data, setup{checks: 4,
			detect: &byContent{delay: true, types: map[string]string{"MZ": "pe"}},
			change: func(s *config.Settings) { s.ScanExecMaxBytes, s.ScanExecPolicy = 4, config.ExecReject }})
		if w.result.Reason != ReasonExecutableTooLarge || len(w.queued) != 1 {
			t.Fatalf("%+v, %d parts", w.result, len(w.queued))
		}
		if i == 0 {
			first = w.parts.get(0)
		} else if !bytes.Equal(first, w.parts.get(0)) {
			t.Fatal("the bundle differs")
		}
	}
}

// No input makes a walk or the check panic, hang or fail as anything but a rejection.
func FuzzArchive(f *testing.F) {
	t := &testing.T{}
	for _, seed := range [][]byte{
		zipOf(t, file{"a", "x"}, file{"in.zip", string(zipOf(t, file{"b", "y"}))}),
		tarOf(t, file{"a", "x"}), gzipOf(t, tarOf(t, file{"a", "x"})), bzip2Hi,
		append([]byte("before"), zipOf(t, file{"a", "x"})...), commented(t), xzOf(t, tarOf(t, file{"a", "x"})),
		slices.Concat(skippableFrame("x"), zstdOf(t, tarOf(t, file{"a", "x"})), skippableFrame("y")),
		slices.Concat([]byte("MZ "), zipOf(t, file{"a", "x"})),
		slices.Concat(zlibOf(t, tarOf(t, file{"a", "x"})), []byte("after")),
	} {
		for kind := range byte(8) {
			f.Add(kind, seed)
		}
	}
	kinds := []string{sigZIP, sigTAR, sigGZIP, sigBZIP2, sigXZ, sigZstd, "pe", sigZlib, sigSevenZip, sigLZMA} // pe: appended
	f.Fuzz(func(t *testing.T, kind byte, data []byte) {
		settings := config.Defaults()
		settings.ArchiveSize, settings.ArchiveEntries = 1<<20, 100
		p := New(&byContent{}, evil{}, &fakeHashes{}, &memoryParts{}, 2, func() config.Settings { return settings })
		p.walkBuffer, p.walkCheckMax, p.bundleBytes, p.bundleEntries = 4<<10, 1<<10, 8<<10, 7
		typ := kinds[int(kind)%len(kinds)]
		if walkKind(typ) != "" {
			_, err := p.checkArchive(t.Context(), typ, &memory{data: data}, settings, nil, false)
			if err != nil && rejected(err) == nil {
				t.Fatalf("check: %v", err)
			}
		}
		a := Artefact{Reader: &memory{data: data}, Type: typ, Split: &Split{Stride: 1 << 10, Overlap: 16, WalkAbove: 1 << 10}}
		if _, err := p.Scan(t.Context(), a, func(queue.Part) error { return nil }); err != nil {
			t.Fatalf("walk: %v", err)
		}
	})
}

// asked counts the bytes asked of an artefact.
type asked struct {
	memory
	bytes int64
}

func (a *asked) OpenRange(ctx context.Context, off, n int64) (io.ReadCloser, error) {
	a.bytes += n
	return a.memory.OpenRange(ctx, off, n)
}

// A ZIP whose directory is far larger than the entries allowed could need is given up on before it is all read.
func TestZIPDirectoryBound(t *testing.T) {
	var files []file
	for i := range 4000 {
		files = append(files, file{fmt.Sprintf("%04d-%s", i, strings.Repeat("n", 1000)), ""})
	}
	r := &asked{memory: memory{data: zipOf(t, files...)}}
	s := config.Defaults()
	s.ArchiveEntries = 10
	_, err := openZIP(t.Context(), r, newLimits(s, r.Size()))
	var b *bomb
	if !errors.As(err, &b) || b.limit != limitEntries || r.bytes > 2<<20 {
		t.Errorf("%v, after %d bytes", err, r.bytes)
	}
}

// Bytes that belong to no entry are scanned too: before a ZIP's first entry, between entries, between the last and the
// directory, after its end record, and after a TAR's end marker.
func TestWalkGaps(t *testing.T) {
	plain := zipOf(t, file{"a", "one"}, file{"b", "two"})
	// insert puts hidden at offset, and moves the directory's offsets past it.
	insert := func(data []byte, at int, hidden string) []byte {
		out := slices.Concat(data[:at], []byte(hidden), data[at:])
		moved := func(field []byte) {
			if v := binary.LittleEndian.Uint32(field); int(v) >= at {
				binary.LittleEndian.PutUint32(field, v+uint32(len(hidden))) //nolint:gosec // small
			}
		}
		for i := 0; i+4 <= len(out); i++ {
			switch string(out[i : i+4]) {
			case sigCentral:
				moved(out[i+42:])
			case sigEnd:
				moved(out[i+16:])
			}
		}
		return out
	}
	second := bytes.LastIndex(plain, []byte(sigLocal))
	directory := bytes.Index(plain, []byte(sigCentral))
	end := bytes.Index(plain, []byte(sigEnd))
	for name, c := range map[string]struct {
		data []byte
		from int
	}{
		"before the first entry": {insert(plain, 0, "EVIL"), 0},
		"between entries":        {insert(plain, second, "EVIL"), second},
		"before the directory":   {insert(plain, directory, "EVIL"), directory},
		"before the end record":  {slices.Concat(plain[:end], []byte("EVIL"), plain[end:]), end},
		"after the end record":   {slices.Concat(plain, []byte("EVIL")), len(plain)},
	} {
		want := fmt.Sprintf("bytes %d-%d, outside any entry Win.Evil-1", c.from, c.from+3)
		wantFindings(t, name, walkOf(t, "zip", c.data, setup{}), want)
	}
	// Offsets that take the prefix into account, as some tools write them.
	wantFindings(t, "a prefix the offsets know of nothing", walkOf(t, "zip", append([]byte("EVIL"), plain...), setup{}),
		"bytes 0-3, outside any entry Win.Evil-1")

	tarred := tarOf(t, file{"a", "one"})
	trailing := slices.Concat(tarred, []byte("EVIL"))
	wantFindings(t, "after a TAR", walkOf(t, "tar", trailing, setup{}),
		fmt.Sprintf("bytes %d onwards, outside any entry Win.Evil-1", len(tarred)))
	wantFindings(t, "after a compressed TAR", walkOf(t, "gzip", gzipOf(t, trailing), setup{}),
		fmt.Sprintf("bytes %d onwards, outside any entry Win.Evil-1", len(tarred)))
	wantFindings(t, "in a nested TAR", walkOf(t, "zip", zipOf(t, file{"in.tar", string(trailing)}), setup{}),
		"in.tar Win.Evil-1", fmt.Sprintf("in.tar|bytes %d onwards, outside any entry Win.Evil-1", len(tarred)))

	// An archive with nothing hidden has no gap: not its data descriptors, nor the zeros a TAR is padded with.
	for name, c := range map[string]struct {
		typ  string
		data []byte
	}{
		"a ZIP":           {"zip", plain},
		"an empty ZIP":    {"zip", zipOf(t)},
		"a padded TAR":    {"tar", slices.Concat(tarred, make([]byte, 8<<10))},
		"a commented ZIP": {"zip", commented(t)},
	} {
		w := walkOf(t, c.typ, c.data, setup{})
		for _, p := range w.queued {
			r := tar.NewReader(bytes.NewReader(w.parts.get(p.N)))
			for h, err := r.Next(); err == nil; h, err = r.Next() {
				if strings.Contains(h.PAXRecords[locationRecord], "outside any entry") {
					t.Errorf("%s: %s", name, h.PAXRecords[locationRecord])
				}
			}
		}
		if w.result.Rejected {
			t.Errorf("%s: %+v", name, w.result)
		}
	}

	// A gap may start as an archive does without being one, such as an entry left behind: it is scanned, not walked.
	orphan := "PK\x03\x04 an entry left behind EVIL"
	wantFindings(t, "a leftover header", walkOf(t, "zip", slices.Concat([]byte(orphan), plain), setup{}),
		fmt.Sprintf("bytes 0-%d, outside any entry Win.Evil-1", len(orphan)-1))

	// A gap is an entry like any other: it counts, and what clamd cannot open rejects the scan.
	zstd := slices.Concat([]byte("\x28\xb5\x2f\xfd"), plain)
	if w := walkOf(t, "zip", zstd, setup{}); w.result.Reason != ReasonUnsupportedFormat {
		t.Errorf("Zstandard in a gap: %+v", w.result)
	}
	two := func(s *config.Settings) { s.ArchiveEntries = 2 }
	if w := walkOf(t, "zip", insert(plain, 0, "x"), setup{change: two}); w.result.Detail.Text != limitEntries {
		t.Errorf("a gap past archive.entries: %+v", w.result)
	}
}

// slackZIP is a ZIP of one entry, whose compressed range holds hidden after its stream.
func slackZIP(t *testing.T, method uint16, stream []byte, content, hidden string) []byte {
	t.Helper()
	raw := slices.Concat(stream, []byte(hidden))
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	w, err := z.CreateRaw(&zip.FileHeader{Name: "a", Method: method, CRC32: crc32.ChecksumIEEE([]byte(content)),
		CompressedSize64: uint64(len(raw)), UncompressedSize64: uint64(len(content))})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func deflated(t *testing.T, content string) []byte {
	t.Helper()
	var b bytes.Buffer
	w, err := flate.NewWriter(&b, flate.BestCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(w, content); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// Compressed bytes an entry's decompressor leaves unread are scanned, as a gap.
func TestWalkSlack(t *testing.T) {
	// A short stream, and one longer than any buffer the decompressor reads through.
	noise := make([]byte, 100<<10)
	rng := rand.New(rand.NewPCG(5, 6)) //nolint:gosec // the same noise every run
	for i := range noise {
		noise[i] = byte(rng.Uint32()) //nolint:gosec // any byte will do
	}
	for name, content := range map[string]string{"short": "harmless", "long": string(noise), "empty": ""} {
		stream := deflated(t, content)
		data := slackZIP(t, zip.Deflate, stream, content, "EVIL")
		from := 30 + len("a") + len(stream)
		want := fmt.Sprintf("bytes %d-%d, outside any entry Win.Evil-1", from, from+3)
		wantFindings(t, name, walkOf(t, "zip", data, setup{}), want)
		wantFindings(t, name+", nothing after the stream", walkOf(t, "zip",
			slackZIP(t, zip.Deflate, stream, content, ""), setup{}))
	}
	// compress/bzip2 refuses what follows its stream, so nothing of it goes unread.
	w := walkOf(t, "zip", slackZIP(t, methodBZIP2, bzip2Hi, "hi", "EVIL"), setup{})
	if w.result.Reason != ReasonUnopenable {
		t.Errorf("BZIP2 with bytes after its stream: %+v", w.result)
	}
}

func commented(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	if err := z.SetComment("a comment"); err != nil {
		t.Fatal(err)
	}
	w, err := z.CreateHeader(&zip.FileHeader{Name: "a", Comment: "of the entry", Method: zip.Store})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(w, "x"); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// An interactive scan with no password waits at the first encrypted entry, with the parts before it kept; one that
// was given a password, or is not interactive, does not. What the entries before it hold still decides the scan.
func TestWalkWaitsForAPassword(t *testing.T) {
	encrypted := zipOf(t, file{"first", "fine"}, file{"secret", "x"})
	i := bytes.LastIndex(encrypted, []byte("PK\x01\x02"))
	binary.LittleEndian.PutUint16(encrypted[i+8:], 1)
	closed := pack(inspect.Format7z, packed{Closed: true, Entries: []packedEntry{{Name: "a", Data: "fine"}}})
	entry := holding(inspect.Format7z, packedEntry{Name: "a", Data: "fine", Encrypted: true})
	plain := zipOf(t, file{"a", strings.Repeat("a", 5000)})
	infected := zipOf(t, file{"first", "EVIL"}, file{"secret", "x"})
	binary.LittleEndian.PutUint16(infected[bytes.LastIndex(infected, []byte("PK\x01\x02"))+8:], 1)
	for name, c := range map[string]struct {
		typ      string
		data     []byte
		set      setup
		waits    bool
		reason   string // when it does not wait and is rejected
		infected bool
	}{
		"a ZIP, interactive":           {"zip", encrypted, setup{interactive: true}, true, "", false},
		"a ZIP, not interactive":       {"zip", encrypted, setup{}, false, ReasonEncryptedNoPassword, false},
		"a ZIP, interactive, wrong":    {"zip", encrypted, setup{interactive: true, password: "wrong"}, false, ReasonEncryptedWrongPassword, false},
		"a ZIP, interactive, right":    {"zip", encrypted, setup{interactive: true, password: fakePassword}, false, "", false},
		"closed 7-Zip, interactive":    {sigSevenZip, closed, setup{interactive: true}, true, "", false},
		"7-Zip entry, interactive":     {sigSevenZip, entry, setup{interactive: true}, true, "", false},
		"7-Zip entry, not interactive": {sigSevenZip, entry, setup{}, false, ReasonEncryptedNoPassword, false},
		"7-Zip entry, interactive, wrong": {sigSevenZip, entry, setup{interactive: true, password: "wrong"}, false,
			ReasonEncryptedWrongPassword, false},
		"found before the entry": {"zip", infected, setup{interactive: true}, true, "", false},
		"listed before the entry": {"zip", encrypted, setup{interactive: true, hashes: &fakeHashes{list: "Blocklist.test"}}, false,
			ReasonEncryptedNoPassword, true},
		"a bomb, interactive": {"zip", plain, setup{interactive: true, change: func(s *config.Settings) { s.ArchiveSize = 100 }},
			false, ReasonBombLimit, false},
	} {
		w := walkOf(t, c.typ, c.data, c.set)
		switch {
		case w.needs != c.waits:
			t.Errorf("%s: waits %v, want %v (%+v)", name, w.needs, c.waits, w.result)
		case c.waits && (w.result.Rejected || w.result.Infected):
			t.Errorf("%s: a wait has a result: %+v", name, w.result)
		case !c.waits && w.result.Reason != c.reason:
			t.Errorf("%s: %+v", name, w.result)
		case !c.waits && w.result.Infected != c.infected:
			t.Errorf("%s: infected %v", name, w.result.Infected)
		}
	}
	// The parts emitted before the entry are kept and scanned while the scan waits: malware in them decides it.
	w := walkOf(t, "zip", infected, setup{interactive: true})
	if got := w.findings(t); !w.needs || !slices.Equal(got, []string{"first Win.Evil-1"}) {
		t.Errorf("waiting after an infected entry: waits %v, found %q", w.needs, got)
	}
}

// A large file that no method names is not flagged for being chunked, by itself or inside an archive: only what clamd
// cannot see into flags it.
func TestLargeUnrecognisedFile(t *testing.T) {
	plain := []byte("BLOB" + strings.Repeat("ordinary content ", 16<<10))
	sealed := slices.Concat(plain, noise(8<<10), plain)
	small := func(s *config.Settings) {
		s.ScanMaxFileBytes, s.ScanChunkSize, s.ScanChunkOverlap = 64<<10, 64<<10, 1<<10
	}
	for name, c := range map[string]struct {
		data []byte
		want []string
	}{
		"ordinary content":    {plain, nil},
		"an encrypted region": {sealed, []string{inspect.ReasonTypeUnknown}},
	} {
		settings := config.Defaults()
		small(&settings)
		p := New(&byContent{}, evil{}, &fakeHashes{}, &memoryParts{}, 2, func() config.Settings { return settings })
		alone, err := p.Prepare(t.Context(), Artefact{ScanID: "s", Reader: &memory{data: c.data}})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if alone.Decided || !slices.Equal(alone.Found.Detail.Caution, c.want) {
			t.Errorf("%s, by itself: caution %q, want %q (%+v)", name, alone.Found.Detail.Caution, c.want, alone.Found)
		}

		w := walkOf(t, "tar", tarOf(t, file{"blob", string(c.data)}), setup{change: small,
			bounds: func(p *Pipeline) { p.bundleBytes = 32 << 10 }})
		wantFindings(t, name, w)
		if len(w.queued) < 2 || !slices.Equal(w.result.Detail.Caution, c.want) {
			t.Errorf("%s, in an archive: %d parts, caution %q, want %q", name, len(w.queued), w.result.Detail.Caution,
				c.want)
		}
	}
}
