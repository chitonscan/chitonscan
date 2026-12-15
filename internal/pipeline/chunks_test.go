package pipeline

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"slices"
	"testing"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/engine"
	"github.com/chitonscan/chitonscan/internal/inspect"
	"github.com/chitonscan/chitonscan/internal/queue"
)

// small are settings that chunk above 100 bytes, into strides of 40 with an overlap of 8.
func small(s *config.Settings) {
	s.ScanMaxFileBytes, s.ScanChunkSize, s.ScanChunkOverlap = 100, 40, 8
}

func TestChunks(t *testing.T) {
	for _, c := range []struct {
		size, stride, overlap int64
		want                  [][2]int64 // offset and length
	}{
		{1, 40, 8, [][2]int64{{0, 1}}},
		{48, 40, 8, [][2]int64{{0, 48}}},
		{49, 40, 8, [][2]int64{{0, 48}, {40, 9}}},
		{88, 40, 8, [][2]int64{{0, 48}, {40, 48}}},
		{89, 40, 8, [][2]int64{{0, 48}, {40, 48}, {80, 9}}},
		{80, 40, 0, [][2]int64{{0, 40}, {40, 40}}},
		{81, 40, 0, [][2]int64{{0, 40}, {40, 40}, {80, 1}}},
	} {
		got, err := chunks(c.size, Split{Stride: c.stride, Overlap: c.overlap})
		var ranges [][2]int64
		for _, g := range got {
			ranges = append(ranges, [2]int64{g.Offset, g.Length})
		}
		if err != nil || !reflect.DeepEqual(ranges, c.want) {
			t.Errorf("%d bytes by %d+%d: %v, %v; want %v", c.size, c.stride, c.overlap, ranges, err, c.want)
		}
	}
	if _, err := chunks(10, Split{}); err == nil {
		t.Error("a stride of 0")
	}
}

func TestSplit(t *testing.T) {
	p := pipelineWith(&fakeInspector{}, &fakeEngine{}, &fakeHashes{}, small)
	of := func(typ string, size int64) *Split {
		return p.Split(Artefact{Type: typ, Reader: &memory{size: size}})
	}
	if got := of("pe", 101); got == nil || !reflect.DeepEqual(*got, Split{Stride: 40, Overlap: 8, WalkAbove: int64(config.Defaults().ArchiveWalkAbove)}) {
		t.Errorf("above the limit: %+v", got)
	}
	if got := of("docx", 101); got == nil { // an archive above the limit is walked, its large entries in chunks
		t.Error("walked above the limit: no split")
	}
	for name, got := range map[string]*Split{
		"at the limit": of("pe", 100), "unchunkable": of("dmg", 101),
	} {
		if got != nil {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// An artefact with a split is cut as the split says, whatever the settings now are, and clamd is not asked.
func TestScanEmitsChunks(t *testing.T) {
	e := &fakeEngine{}
	p := pipelineWith(&fakeInspector{}, e, &fakeHashes{}, small)
	a := Artefact{Reader: &memory{data: make([]byte, 110)}, Type: "pe", Split: &Split{Stride: 100, Overlap: 5}}
	var parts []queue.Part
	got, err := p.Scan(t.Context(), a, func(part queue.Part) error { parts = append(parts, part); return nil })
	if err != nil || got.Single || got.Walk != nil || e.got != nil {
		t.Fatalf("%+v, %v, scanned %d bytes", got, err, len(e.got))
	}
	var covered []string
	for n, part := range parts {
		if part.N != n || part.SHA256 != "" {
			t.Errorf("part %d: %+v", n, part)
		}
		covered = append(covered, string(part.Payload))
	}
	if want := []string{`{"offset":0,"length":105}`, `{"offset":100,"length":10}`}; !slices.Equal(covered, want) {
		t.Errorf("parts %v, want %v", covered, want)
	}
	full := errors.New("the queue is down")
	if _, err := p.Scan(t.Context(), a, func(queue.Part) error { return full }); !errors.Is(err, full) {
		t.Errorf("a part that cannot be queued: %v", err)
	}
}

// short is a Reader whose ranges end early.
type short struct{ memory }

func (s *short) OpenRange(context.Context, int64, int64) (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader([]byte("abc"))), nil
}

func TestPart(t *testing.T) {
	data := make([]byte, 110)
	for i := range data {
		data[i] = byte(i)
	}
	part := func(off, length int64) queue.Part {
		b, err := json.Marshal(chunk{Offset: off, Length: length})
		if err != nil {
			t.Fatal(err)
		}
		return queue.Part{Payload: b}
	}
	run := func(reply engine.Reply, typ string, off int64) PartResult {
		e := &fakeEngine{reply: reply}
		p := pipelineWith(&fakeInspector{}, e, &fakeHashes{}, small)
		got, err := p.Part(t.Context(), Artefact{Reader: &memory{data: data}, Type: typ, SignatureVersion: "daily-4"},
			part(off, 10))
		if err != nil || !bytes.Equal(e.got, data[off:off+10]) || got.Detail.SignatureVersion != "daily-4" {
			t.Fatalf("%+v, %v, scanned %v", got, err, e.got)
		}
		return got
	}

	got := run(engine.Reply{Signature: "Win.Test-1"}, "pe", 40)
	if !got.Infected || len(got.Detail.Findings) != 1 || !slices.Equal(got.Detail.Findings[0].Location, []string{"bytes=40-49"}) {
		t.Errorf("malware: %+v", got)
	}
	if got := run(engine.Reply{Clean: true}, "pe", 40); !reflect.DeepEqual(got, PartResult{Detail: Detail{Chunk: true, SignatureVersion: "daily-4"}}) {
		t.Errorf("clean: %+v", got)
	}
	// Broken is discarded past the first chunk, which starts the file, and noted.
	broken := engine.Reply{Signature: "Heuristics.Broken.Executable"}
	if got := run(broken, "pe", 40); got.Infected || len(got.Detail.Findings) != 0 ||
		!slices.Equal(got.Detail.Discarded, []string{broken.Signature}) {
		t.Errorf("broken on a later chunk: %+v", got)
	}
	if got := run(broken, "pe", 0); !got.Infected || got.Detail.Discarded != nil {
		t.Errorf("broken on the first chunk: %+v", got)
	}
	// The artefact's type says what a reply means, as for a whole scan.
	if got := run(engine.Reply{Signature: "PUA.X"}, "pdf", 40); !got.PUA || got.Reason != ReasonEngineLimit {
		t.Errorf("PUA in a PDF: %+v", got)
	}
	if got := run(engine.Reply{Signature: "Heuristics.Limits.Exceeded.MaxScanTime"}, "text", 40); got.Reason != ReasonEngineLimit {
		t.Errorf("a limit: %+v", got)
	}

	p := pipelineWith(&fakeInspector{}, &fakeEngine{err: engine.ErrSizeLimit}, &fakeHashes{}, small)
	a := Artefact{Reader: &memory{data: data}, Type: "pe"}
	if got, err := p.Part(t.Context(), a, part(0, 10)); err != nil || got.Reason != ReasonEngineLimit {
		t.Errorf("too large for clamd: %+v, %v", got, err)
	}
	for name, bad := range map[string]queue.Part{
		"past the end": part(105, 10), "no length": part(0, 0), "no payload": {}, "a bundle": {SHA256: "ab"},
	} {
		if _, err := p.Part(t.Context(), a, bad); err == nil {
			t.Errorf("%s: scanned", name)
		}
	}
}

// A range that ends early has not been scanned: it is an error, not clean.
func TestPartShortRange(t *testing.T) {
	s := config.Defaults()
	small(&s)
	p := New(&fakeInspector{}, &readingEngine{}, &fakeHashes{}, nil, 1, func() config.Settings { return s })
	a := Artefact{Reader: &short{memory{size: 200}}, Type: "pe"}
	_, err := p.Part(t.Context(), a, queue.Part{Payload: []byte(`{"offset":0,"length":10}`)})
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("%v", err)
	}
}

// readingEngine finds nothing, and fails as engine does when what it is given cannot be read.
type readingEngine struct{}

func (readingEngine) Scan(_ context.Context, r io.Reader) (engine.Reply, error) {
	if _, err := io.ReadAll(r); err != nil {
		return engine.Reply{}, err
	}
	return engine.Reply{Clean: true}, nil
}

func TestChunkedResult(t *testing.T) {
	p := pipelineWith(&fakeInspector{d: inspect.Detection{}}, &fakeEngine{}, &fakeHashes{}, nil)
	kept := func(d Detail) queue.PartResult {
		q, err := PartResult{Detail: d}.Queue()
		if err != nil {
			t.Fatal(err)
		}
		return q
	}
	found := func(signature string) Detail {
		return Detail{Findings: []Finding{{Signature: signature}}}
	}
	job := &queue.Job{Outcome: queue.OutcomeInfected}
	got, err := p.Result(t.Context(), job, map[string]queue.PartResult{
		"10": kept(found("third")), "2": kept(found("second")), "0": kept(found("first")), "walk": {},
	})
	var order []string
	for _, f := range got.Findings {
		order = append(order, f.Signature)
	}
	if err != nil || got.Mode != ModeChunked || got.Coverage != CoverageChunked ||
		!slices.Equal(order, []string{"first", "second", "third"}) {
		t.Errorf("%+v, %v", got, err)
	}
	got, err = p.Result(t.Context(), job, map[string]queue.PartResult{
		"prepare": kept(Detail{EmbeddedSkipped: true}), "0": kept(Detail{}),
	})
	if err != nil || got.Coverage != CoverageChunkedEmbeddedSkipped {
		t.Errorf("%+v, %v", got, err)
	}
}
