package pipeline

import (
	"reflect"
	"slices"
	"strconv"
	"testing"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/inspect"
	"github.com/chitonscan/chitonscan/internal/queue"
)

// resultOf is the result of a scan whose steps kept these.
func resultOf(t *testing.T, steps ...PartResult) Result {
	t.Helper()
	kept := map[string]queue.PartResult{}
	for i, s := range steps {
		q, err := s.Queue()
		if err != nil {
			t.Fatal(err)
		}
		kept[strconv.Itoa(i)] = q
	}
	got, err := (&Pipeline{}).Result(t.Context(), &queue.Job{Outcome: queue.OutcomeClean}, kept)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// Each reason the methods give records what each of them said and what the reason rests on, for the artefact itself and
// for a file two archives deep.
func TestCautionsOfDetection(t *testing.T) {
	signature := &inspect.Signature{Offset: 41, Size: 9, Name: "zip"}
	for name, c := range map[string]struct {
		d    inspect.Detection
		want Caution
	}{
		"type_disagreement": {
			inspect.Detection{Magic: "png", Model: "pe", Embedded: "png",
				Reasons: []string{inspect.ReasonTypeDisagreement}},
			Caution{Magic: "png", Model: "pe", Embedded: "png"},
		},
		"embedded": {
			inspect.Detection{Magic: "png", Reasons: []string{inspect.ReasonEmbedded}, Hidden: signature},
			Caution{Magic: "png", Found: "zip", Offset: 41},
		},
		"polyglot": {
			inspect.Detection{Magic: "pdf", Reasons: []string{inspect.ReasonPolyglot}, Second: signature},
			Caution{Magic: "pdf", Found: "zip", Offset: 41},
		},
		"type_unknown": {
			inspect.Detection{Model: "text", Unidentified: true},
			Caution{Model: "text", Threshold: inspect.OpaqueThreshold},
		},
	} {
		data := slices.Concat([]byte("MARK"), noise(8<<10))
		var meter inspect.Meter
		_, _ = meter.Write(data)
		want := c.want
		want.Reason = name
		if name == inspect.ReasonTypeUnknown {
			want.Entropy = meter.Highest()
		}

		p := pipelineWith(&fakeInspector{d: c.d}, &fakeEngine{}, &fakeHashes{}, nil)
		top, err := p.Prepare(t.Context(), Artefact{Reader: &memory{data: data}, Entropy: meter.Highest()})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got := resultOf(t, top.Found).Cautions
		if got == nil || got.Total != 1 || !reflect.DeepEqual(got.Items, []Caution{want}) {
			t.Errorf("%s, by itself: %+v, want %+v", name, got, want)
		}

		tree := tarOf(t, file{"inner.tar", string(tarOf(t, file{"dir/file", string(data)}))})
		w := walkOf(t, "tar", tree, setup{detect: &byContent{detections: map[string]inspect.Detection{"MARK": c.d}}})
		want.Location = []string{"inner.tar", "dir/file"}
		got = resultOf(t, w.result).Cautions
		if got == nil || got.Total != 1 || !reflect.DeepEqual(got.Items, []Caution{want}) ||
			!slices.Equal(w.result.Detail.Caution, []string{name}) {
			t.Errorf("%s, two archives deep: %+v %v, want %+v", name, got, w.result.Detail.Caution, want)
		}
	}
}

// What cannot be opened is recorded at its own path, with what could not be read and what the methods said of the file.
func TestCautionsNestedUnopenable(t *testing.T) {
	const broken = "PK\x03\x04 a test's broken archive"
	detect := func() *byContent {
		return &byContent{types: map[string]string{"PK": "zip", "MZ": "pe"}}
	}
	tree := tarOf(t, file{"inner.tar", string(tarOf(t, file{"dir/broken.zip", broken}))})
	for name, bounds := range map[string]func(*Pipeline){
		"held":                 nil,
		"in a part of its own": func(p *Pipeline) { p.walkBuffer = 8 },
	} {
		w := walkOf(t, "tar", tree, setup{bounds: bounds, detect: detect()})
		want := []Caution{{Reason: ReasonNestedUnopenable, Location: []string{"inner.tar", "dir/broken.zip"},
			Magic: "zip", Format: "zip"}}
		if !reflect.DeepEqual(w.result.Detail.Cautions, want) {
			t.Errorf("%s: %+v, want %+v", name, w.result.Detail.Cautions, want)
		}
	}

	// The artefact itself: a program whose appended archive's directory is whole and whose local header is not.
	archive := zipOf(t, file{"setup.dat", "content"})
	archive[0] = 'X'
	installer := slices.Concat([]byte("MZ a program "), archive)
	limit := func(s *config.Settings) {
		s.ScanMaxFileBytes, s.ScanChunkSize, s.ScanChunkOverlap = 8, 1<<20, 16
	}
	w := walkOf(t, "pe", installer, setup{change: limit, detect: detect()})
	want := []Caution{{Reason: ReasonNestedUnopenable, Magic: "pe", Format: "zip"}}
	if !reflect.DeepEqual(w.result.Detail.Cautions, want) {
		t.Errorf("appended to the artefact: %+v, want %+v", w.result.Detail.Cautions, want)
	}

	// The same two archives deep.
	tree = tarOf(t, file{"inner.tar", string(tarOf(t, file{"setup.exe", string(installer)}))})
	w = walkOf(t, "tar", tree, setup{change: limit, detect: detect(),
		bounds: func(p *Pipeline) { p.bundleBytes, p.walkCheckMax = 64, 4 }})
	want[0].Location = []string{"inner.tar", "setup.exe"}
	if !reflect.DeepEqual(w.result.Detail.Cautions, want) {
		t.Errorf("appended two archives deep: %+v, want %+v", w.result.Detail.Cautions, want)
	}
}

// A scan keeps the first 100 cautions, of all its steps, and counts them all.
func TestCautionsCut(t *testing.T) {
	var files []file
	for i := range 130 {
		files = append(files, file{"f" + strconv.Itoa(i), "ODD"})
	}
	w := walkOf(t, "tar", tarOf(t, files...), setup{})
	if len(w.result.Detail.Cautions) != 100 || w.result.Detail.MoreCautions != 30 {
		t.Fatalf("the walk kept %d and counted %d more", len(w.result.Detail.Cautions), w.result.Detail.MoreCautions)
	}

	var first PartResult
	first.Detail.keep(cautionOf(inspect.ReasonPolyglot, inspect.Detection{}, nil))
	got := resultOf(t, first, w.result).Cautions
	if got.Total != 131 || len(got.Items) != 100 || got.Items[0].Reason != inspect.ReasonPolyglot ||
		!slices.Equal(got.Items[99].Location, []string{"f98"}) {
		t.Errorf("total %d, %d kept, first %+v, last %+v", got.Total, len(got.Items), got.Items[0], got.Items[99])
	}
}
