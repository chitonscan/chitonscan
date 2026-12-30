package pipeline

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/engine"
	"github.com/chitonscan/chitonscan/internal/inspect"
	"github.com/chitonscan/chitonscan/internal/queue"
)

// class is what a Java class file starts with, as a Mach-O universal binary does.
const classFile = "\xca\xfe\xba\xbe\x00\x00\x00\x3d"

const zstdHead = "\x28\xb5\x2f\xfd"

// opening is clamd opening the ZIPs it is given, at any depth: it finds EVIL, and LISTED as a blocklist does. A ZIP
// that holds a file named reply.txt gets that file's text as the reply.
type opening struct {
	mu    sync.Mutex
	given [][]byte
	fail  error
}

func (o *opening) Scan(_ context.Context, r io.Reader) (engine.Reply, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return engine.Reply{}, err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.given = append(o.given, b)
	if o.fail != nil {
		return engine.Reply{}, o.fail
	}
	if s := look(b); s != "" {
		return engine.Reply{Signature: s}, nil
	}
	return engine.Reply{Clean: true}, nil
}

func look(b []byte) string {
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil || !bytes.HasPrefix(b, []byte("PK")) {
		switch {
		case bytes.Contains(b, []byte("EVIL")):
			return "Win.Evil-1"
		case bytes.Contains(b, []byte("LISTED")):
			return "Blocklist.vendors.UNOFFICIAL"
		}
		return ""
	}
	for _, f := range z.File {
		in, err := f.Open()
		if err != nil {
			continue
		}
		data, _ := io.ReadAll(in)
		_ = in.Close()
		if f.Name == "reply.txt" {
			return string(data)
		}
		if s := look(data); s != "" {
			return s
		}
	}
	return ""
}

// times is how often clamd was given exactly b.
func (o *opening) times(b []byte) (n int) {
	for _, g := range o.given {
		if bytes.Equal(g, b) {
			n++
		}
	}
	return n
}

// seen records what the inspector was sent.
type seen struct {
	byContent
	mu   sync.Mutex
	sent []string
}

func (s *seen) Detect(ctx context.Context, in inspect.DetectInput) (inspect.Detection, error) {
	b, err := io.ReadAll(in.Stream)
	if err != nil {
		return inspect.Detection{}, err
	}
	s.mu.Lock()
	s.sent = append(s.sent, string(b))
	s.mu.Unlock()
	in.Stream = bytes.NewReader(b)
	return s.byContent.Detect(ctx, in)
}

func (s *seen) has(prefix string) bool {
	return slices.ContainsFunc(s.sent, func(x string) bool { return strings.HasPrefix(x, prefix) })
}

type nestedWalk struct {
	p       *Pipeline
	a       Artefact
	clamd   *opening
	sent    *seen
	parts   *memoryParts
	queued  []queue.Part
	scanned Scanned
}

// walkNested walks data, a ZIP, with the split a Prepare makes under the settings.
func walkNested(t *testing.T, data []byte, change func(*config.Settings), bounds func(*Pipeline)) (*nestedWalk, error) {
	t.Helper()
	s := config.Defaults()
	if change != nil {
		change(&s)
	}
	w := &nestedWalk{clamd: &opening{}, sent: &seen{}, parts: &memoryParts{}}
	w.p = New(w.sent, w.clamd, &fakeHashes{}, w.parts, 2, func() config.Settings { return s })
	if bounds != nil {
		bounds(w.p)
	}
	w.a = Artefact{ScanID: "s", Reader: &memory{data: data}, Type: "zip", Split: splitOf(s)}
	var err error
	w.scanned, err = w.p.Scan(t.Context(), w.a, func(p queue.Part) error { w.queued = append(w.queued, p); return nil })
	return w, err
}

// outcome is every finding and rejection of the walk and its parts.
func (w *nestedWalk) outcome(t *testing.T) []string {
	t.Helper()
	results := []PartResult{w.scanned.Result}
	for _, part := range w.queued {
		r, err := w.p.Part(t.Context(), w.a, part)
		if err != nil {
			t.Fatal(err)
		}
		results = append(results, r)
	}
	var out []string
	for _, r := range results {
		if r.Rejected {
			out = append(out, "rejected "+r.Reason+" "+r.Detail.Text)
		}
		for _, f := range r.Detail.Findings {
			out = append(out, strings.Join(f.Location, "|")+" "+f.Signature)
		}
	}
	slices.Sort(out)
	return out
}

// bundled reports that some part holds b.
func (w *nestedWalk) bundled(b string) bool {
	for _, p := range w.parts.parts {
		if bytes.Contains(p, []byte(b)) {
			return true
		}
	}
	return false
}

func walkPast(above config.Size) func(*config.Settings) {
	return func(s *config.Settings) { s.ArchiveWalkAbove = above }
}

// A layer that expands past archive.walk_above and holds many jars: each jar goes to clamd once, and none of its
// entries is type-checked.
func TestWalkLargeLayerOfJars(t *testing.T) {
	var jars [][]byte
	var files []file
	var total int
	for i := range 30 {
		text := classFile + "class " + strconv.Itoa(i) + strings.Repeat(" body", 100)
		jar := zipOf(t, file{"a/A.class", text}, file{"a/B.class", text + "B"})
		jars = append(jars, jar)
		files = append(files, file{"lib/" + strconv.Itoa(i) + ".jar", string(jar)})
		total += 2 * len(text)
	}
	above := config.Size(total / 2)
	layer := zipOf(t, files...)
	p := New(&byContent{}, &opening{}, &fakeHashes{}, nil, 1, config.Defaults)
	s := config.Defaults()
	s.ArchiveWalkAbove = above
	if walked, err := p.checkArchive(t.Context(), "zip", &memory{data: layer}, s, nil, false); err != nil || !walked {
		t.Fatalf("checked: walked %v, %v", walked, err)
	}
	w, err := walkNested(t, layer, walkPast(above), nil)
	if err != nil || w.scanned.Result.Rejected {
		t.Fatalf("%+v, %v", w.scanned, err)
	}
	for i, jar := range jars {
		if n := w.clamd.times(jar); n != 1 {
			t.Errorf("jar %d given to clamd %d times", i, n)
		}
	}
	if w.sent.has(classFile) || len(w.sent.sent) != len(jars) {
		t.Errorf("sent to the inspector: %d things, class files %v", len(w.sent.sent), w.sent.has(classFile))
	}
	if len(w.queued) != 0 {
		t.Errorf("%d parts for jars that were all scanned", len(w.queued))
	}
}

// In an archive walked for its size, and in one walked for a Zstandard file beside the ZIP, a nested ZIP holding only
// what clamd opens is scanned whole, and what clamd finds in it is at the ZIP's path.
func TestWalkGivesNestedZIPWhole(t *testing.T) {
	deeper := string(zipOf(t, file{"C.class", classFile + "in the inner one"}))
	clean := zipOf(t, file{"A.class", classFile + "clean"}, file{"in.jar", deeper})
	evil := zipOf(t, file{"x", "EVIL"})
	listed := zipOf(t, file{"x", "LISTED"})
	for name, c := range map[string]struct {
		extra  []file
		change func(*config.Settings)
	}{
		"walked for its size": {nil, walkPast(200)},
		"beside a Zstandard":  {[]file{{"z", zstdHead}}, nil},
	} {
		w, err := walkNested(t, zipOf(t, append([]file{{"clean.jar", string(clean)}, {"evil.jar", string(evil)},
			{"listed.jar", string(listed)}, {"pad", strings.Repeat("p", 300)}}, c.extra...)...), c.change, nil)
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"evil.jar Win.Evil-1", "listed.jar Blocklist.vendors"}
		if c.change == nil { // at or below archive.walk_above, the artefact is scanned as it is too
			want = append([]string{" Win.Evil-1"}, want...)
		}
		if got := w.outcome(t); !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
		if w.sent.has(classFile) || w.bundled("A.class") || w.bundled("in the inner one") {
			t.Errorf("%s: an entry of a nested ZIP was checked or bundled", name)
		}
	}
}

// A reply that says clamd could not look at all of a nested ZIP has it walked, and the reply decides nothing by itself;
// one that cannot be had ends the walk. A walk made again with another reply makes other parts, which the queue's
// retry check refuses.
func TestWalkNestedZIPReplies(t *testing.T) {
	for _, reply := range []string{"Heuristics.Encrypted.Zip", "Heuristics.Limits.Exceeded.MaxFiles", "PUA.Test"} {
		inner := zipOf(t, file{"reply.txt", reply}, file{"A.class", classFile + "inside"})
		w, err := walkNested(t, zipOf(t, file{"in.jar", string(inner)}, file{"z", zstdHead}), nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !w.sent.has(classFile) || !w.bundled("A.class") {
			t.Errorf("%s: not walked", reply)
		}
		same, err := walkNested(t, w.a.Reader.(*memory).data, nil, nil)
		if err != nil || !slices.EqualFunc(w.queued, same.queued, func(a, b queue.Part) bool { return a.N == b.N && a.SHA256 == b.SHA256 }) {
			t.Errorf("%s: the same replies gave other parts: %v", reply, err)
		}
	}
	down := errors.New("down")
	s := config.Defaults()
	p := New(&byContent{}, &opening{fail: down}, &fakeHashes{}, &memoryParts{}, 2, config.Defaults)
	a := Artefact{Reader: &memory{data: zipOf(t, file{"in.jar", string(zipOf(t, file{"a", "x"}))}, file{"z", zstdHead})},
		Type: "zip", Split: splitOf(s)}
	got, err := p.Scan(t.Context(), a, func(queue.Part) error { return nil })
	if !errors.Is(err, down) {
		t.Errorf("no reply: %+v, %v", got, err)
	}
}

// What is still walked, each beside a nested ZIP that is not.
func TestWalkNestedZIPStillWalked(t *testing.T) {
	beside := zipOf(t, file{"B.class", classFile + "beside"})
	mark := file{"m.txt", "marked for the walk"}
	big := zipOf(t, mark, file{"pad", strings.Repeat("p", 4000)})
	two := zipOf(t, mark, file{"one.zip", string(zipOf(t, file{"two.zip", string(zipOf(t, file{"z", zstdHead}))}))})
	for name, c := range map[string]struct {
		inner  []byte
		bounds func(*Pipeline)
		reject string
	}{
		"past walk_buffer":   {big, func(p *Pipeline) { p.walkBuffer = int64(len(big)) - 1 }, ""},
		"encrypted":          {zipWith(t, locked{"a", "x"}), nil, ReasonEncryptedNoPassword},
		"broken":             {[]byte("PK\x03\x04 and no more"), nil, ""},
		"an unread method":   {zipWith(t, other{"a", "x"}), nil, ""},
		"Zstandard two deep": {two, nil, ""},
	} {
		w, err := walkNested(t, zipOf(t, file{"in.zip", string(c.inner)}, file{"ok.jar", string(beside)},
			file{"z", zstdHead}), nil, c.bounds)
		if err != nil {
			t.Fatal(err)
		}
		if w.clamd.times(c.inner) != 0 {
			t.Errorf("%s: given to clamd whole", name)
		}
		switch {
		case c.reject != "":
			if w.scanned.Result.Reason != c.reject {
				t.Errorf("%s: %+v", name, w.scanned.Result)
			}
		case name == "broken" || name == "an unread method":
			if !slices.Contains(w.scanned.Result.Detail.Caution, ReasonNestedUnopenable) {
				t.Errorf("%s: %+v", name, w.scanned.Result)
			}
		default:
			if !w.sent.has(mark.data) || w.clamd.times(beside) != 1 {
				t.Errorf("%s: walked %v, the one beside it given %d times", name, w.sent.has(mark.data), w.clamd.times(beside))
			}
		}
	}
}

// What nested ZIPs that are not walked hold counts towards the limits, and is counted once in one walked after its
// scan.
func TestNestedZIPBombs(t *testing.T) {
	zeros := strings.Repeat("\x00", 1<<20)
	bombed := zipOf(t, file{"in.zip", string(zipOf(t, file{"a", zeros}))})
	p := New(&byContent{}, &opening{}, &fakeHashes{}, nil, 1, config.Defaults)
	s := config.Defaults()
	s.ArchiveSize = 1 << 19
	_, err := p.checkArchive(t.Context(), "zip", &memory{data: bombed}, s, nil, false)
	if rej := rejected(err); rej == nil || rej.reason != ReasonBombLimit || rej.text != limitSize {
		t.Errorf("in Prepare: %v", err)
	}
	for name, reply := range map[string]string{"scanned whole": "x", "walked after its scan": "PUA.Test"} {
		entry := "x.txt"
		if reply != "x" {
			entry = "reply.txt"
		}
		inner := zipOf(t, file{entry, reply}, file{"b", strings.Repeat("b", 100)})
		data := zipOf(t, file{"in.zip", string(inner)}, file{"z", zstdHead})
		exact := config.Size(len(inner) + len(reply) + 100 + len(zstdHead))
		for size, rejects := range map[config.Size]bool{exact: false, exact - 1: true} {
			w, err := walkNested(t, data, func(s *config.Settings) { s.ArchiveSize = size }, nil)
			if err != nil {
				t.Fatal(err)
			}
			if got := w.scanned.Result.Reason == ReasonBombLimit; got != rejects {
				t.Errorf("%s, archive.size %d: %+v", name, size, w.scanned.Result)
			}
		}
	}
}

// A program is sent to the inspector for an appended RAR only when it holds the bytes a RAR starts with, also across
// two reads.
func TestRARBytes(t *testing.T) {
	data := []byte("MZ program " + rarStart + " tail")
	for at := range data {
		for _, size := range []int{1, 3, len(data)} {
			var s rarSearch
			first := data[:at]
			_, _ = s.Write(first)
			for rest := data[at:]; len(rest) > 0; rest = rest[min(size, len(rest)):] {
				_, _ = s.Write(rest[:min(size, len(rest))])
			}
			if !s.found {
				t.Fatalf("not found, split at %d then in %ds", at, size)
			}
		}
	}
	for program, want := range map[string]bool{
		"MZ with one " + rarStart + "\x00": true, classFile + "none": false, "MZ Rar!\x1a\x00\x07": false,
	} {
		detect := &seen{}
		p := New(detect, &opening{}, &fakeHashes{}, nil, 1, config.Defaults)
		data := zipOf(t, file{"app", program})
		if _, err := p.checkArchive(t.Context(), "zip", &memory{data: data}, config.Defaults(), nil, false); err != nil {
			t.Fatal(err)
		}
		if detect.has(program) != want {
			t.Errorf("check, %q: sent %v", program, !want)
		}
		w, err := walkNested(t, zipOf(t, file{"app", program}, file{"z", zstdHead}), nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		// The walk type-checks every entry it takes apart; the search for a RAR is a second send.
		n := 0
		for _, sent := range w.sent.sent {
			if sent == program {
				n++
			}
		}
		if (n == 2) != want {
			t.Errorf("walk, %q: sent %d times", program, n)
		}
	}
	// One too large to be held is walked for holding the bytes, and not otherwise.
	for program, want := range map[string]bool{"MZ" + strings.Repeat("a", 90) + rarStart: true, "MZ" + strings.Repeat("a", 100): false} {
		p := New(&byContent{}, &opening{}, &fakeHashes{}, nil, 1, config.Defaults)
		p.walkBuffer = 64
		walked, err := p.checkArchive(t.Context(), "tar", &memory{data: tarOf(t, file{"app", program})}, config.Defaults(), nil, false)
		if err != nil || walked != want {
			t.Errorf("large, %q: walked %v, %v", program, walked, err)
		}
	}
}

// In the check before the walk, a nested ZIP is walked one byte past walk_buffer, and what it holds counts towards
// archive.walk_above; a walk takes apart one that alone expands past it.
func TestNestedZIPSizes(t *testing.T) {
	inner := zipOf(t, file{"A.class", classFile + strings.Repeat("a", 4000)})
	data := zipOf(t, file{"in.jar", string(inner)})
	held := int64(len(inner))
	expands := config.Size(held + int64(len(classFile)) + 4000)
	for name, c := range map[string]struct {
		buffer int64
		above  config.Size
		walk   bool
	}{
		"at walk_buffer":   {held, expands, false},
		"past walk_buffer": {held - 1, expands, true},
		"past walk_above":  {held, expands - 1, true},
	} {
		s := config.Defaults()
		s.ArchiveWalkAbove = c.above
		detect := &seen{}
		p := New(detect, &opening{}, &fakeHashes{}, nil, 1, config.Defaults)
		p.walkBuffer = c.buffer
		walked, err := p.checkArchive(t.Context(), "zip", &memory{data: data}, s, nil, false)
		if err != nil || walked != c.walk || detect.has(classFile) {
			t.Errorf("%s: walked %v, sent %v, %v", name, walked, detect.has(classFile), err)
		}
	}
	for above, whole := range map[config.Size]int{4100: 1, 4000: 0} {
		w, err := walkNested(t, zipOf(t, file{"in.jar", string(inner)}, file{"z", zstdHead}), walkPast(above), nil)
		if err != nil {
			t.Fatal(err)
		}
		if n := w.clamd.times(inner); n != whole {
			t.Errorf("walk_above %d: given to clamd %d times", above, n)
		}
	}
}
