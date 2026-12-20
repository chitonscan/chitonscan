package pipeline

import (
	"slices"
	"testing"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/inspect"
	"github.com/chitonscan/chitonscan/internal/obs"
)

const rarCommand = "/opt/unrar"

// rarIn is a program of padding bytes, a RAR holding the file "bad", and bytes after it, and where the RAR starts.
func rarIn(padding int) (data []byte, at int64) {
	rar := holding(inspect.FormatRAR, packedEntry{Name: "bad", Data: "EVIL"}, packedEntry{Name: "ok", Data: "fine"})
	return slices.Concat([]byte("MZ"), make([]byte, padding), rar, []byte("trailer")), int64(2 + padding)
}

func withRAR(p *Pipeline) { p.WithRAR(rarCommand) }

// A RAR on its own is walked with the command, and is rejected without one.
func TestWalkRAR(t *testing.T) {
	data := holding(inspect.FormatRAR, packedEntry{Name: "d", Dir: true}, packedEntry{Name: "bad", Data: "EVIL"})
	if got := sniff(data); got != sigRAR || walkKind(sigRAR) != sigRAR {
		t.Fatalf("sniffed as %q", got)
	}
	w := walkOf(t, sigRAR, data, setup{bounds: withRAR})
	wantFindings(t, "a RAR", w, "bad Win.Evil-1")
	jobs := w.p.inspector.(*byContent).jobs
	if len(jobs) == 0 || jobs[0].Format != inspect.FormatRAR || jobs[0].Command != rarCommand ||
		jobs[0].RARTimeout != config.RARTimeout || jobs[0].RARScratch != config.RARScratch || jobs[0].Offsets != nil {
		t.Errorf("jobs %+v", jobs)
	}

	nested := walkOf(t, "zip", zipOf(t, file{"in", string(data)}), setup{bounds: withRAR})
	if got := findings(t, nested); !slices.Contains(got, "in/bad Win.Evil-1") || nested.result.Rejected {
		t.Errorf("nested: %q %+v", got, nested.result)
	}
	// With no command, a RAR in an archive is not opened.
	without := walkOf(t, "zip", zipOf(t, file{"in", string(data)}), setup{})
	if !without.result.Rejected || without.result.Reason != ReasonUnsupportedFormat {
		t.Errorf("without a command: %+v", without.result)
	}
}

// A RAR appended to a program is walked wherever it starts, and the program's own bytes are scanned as chunks.
func TestWalkAppendedRAR(t *testing.T) {
	// One mark that is no RAR comes first: the next is tried.
	for name, padding := range map[string]int{"near": 100, "past 1 MiB": 3 << 20} {
		data, at := rarIn(padding)
		w := walkOf(t, "pe", data, setup{bounds: withRAR, change: func(s *config.Settings) { s.ScanMaxFileBytes = 64 },
			split: func(s *Split) { s.Stride, s.Overlap, s.RAR = 1<<20, 64, []int64{1, at} }})
		wantFindings(t, name, w, "bad Win.Evil-1")
		jobs := w.p.inspector.(*byContent).jobs
		if len(jobs) == 0 || !slices.Equal(jobs[len(jobs)-1].Offsets, []int64{1, at}) {
			t.Errorf("%s: jobs %+v", name, jobs)
		}
	}
	// Without the command nothing is opened, and nothing is looked for; Prepare has rejected such a program.
	data, at := rarIn(100)
	w := walkOf(t, "pe", data, setup{change: func(s *config.Settings) { s.ScanMaxFileBytes = 64 },
		split: func(s *Split) { s.Stride, s.Overlap, s.RAR = 1<<20, 64, []int64{at} }})
	if len(w.p.inspector.(*byContent).jobs) != 0 {
		t.Error("a RAR opened with no command")
	}
	// No mark confirmed: only the program is scanned.
	w = walkOf(t, "pe", data, setup{bounds: withRAR, change: func(s *config.Settings) { s.ScanMaxFileBytes = 64 },
		split: func(s *Split) { s.Stride, s.Overlap, s.RAR = 1<<20, 64, []int64{5} }})
	if got := findings(t, w); len(got) != 0 {
		t.Errorf("unconfirmed mark: %q", got)
	}
}

func TestPrepareAppendedRAR(t *testing.T) {
	data, at := rarIn(100)
	prepare := func(command string, size int64, offsets ...int64) Prepared {
		t.Helper()
		s := config.Defaults()
		s.ScanMaxFileBytes = config.Size(size)
		hashes := &fakeHashes{}
		p := New(&fakeInspector{d: inspect.Detection{Type: "pe", RAROffsets: offsets}}, &fakeEngine{}, hashes, nil, 1,
			func() config.Settings { return s }).WithRAR(command)
		got, err := p.Prepare(t.Context(), Artefact{Reader: &memory{data: data}})
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	big := int64(1 << 20)
	for _, size := range []int64{big, 64} { // below the file limit, and above it
		got := prepare(rarCommand, size, 1, at)
		if got.Decided || got.Split == nil || !slices.Equal(got.Split.RAR, []int64{1, at}) {
			t.Errorf("%d: with the command %+v", size, got)
		}
		// Unconfirmed marks leave a program as it is.
		if got := prepare(rarCommand, size, 1); got.Decided || (got.Split != nil && got.Split.RAR != nil) {
			t.Errorf("%d: unconfirmed %+v", size, got)
		}
		// With no command, a confirmed RAR is Rejected; an unconfirmed one is not.
		got = prepare("", size, at)
		if !got.Decided || got.Found.Reason != ReasonUnsupportedFormat {
			t.Errorf("%d: without the command %+v", size, got)
		}
		if got := prepare("", size, 1); got.Decided && got.Found.Reason == ReasonUnsupportedFormat {
			t.Errorf("%d: an unconfirmed mark rejected %+v", size, got)
		}
	}
}

// A RAR alone, with no command, is not scanned.
func TestPrepareRARWithoutCommand(t *testing.T) {
	data := holding(inspect.FormatRAR, packedEntry{Name: "bad", Data: "EVIL"})
	for command, rejected := range map[string]bool{"": true, rarCommand: false} {
		s := config.Defaults()
		p := New(&fakeInspector{d: inspect.Detection{Type: "rar", Magic: "rar"}}, &fakeEngine{}, &fakeHashes{}, nil, 1,
			func() config.Settings { return s }).WithRAR(command)
		got, err := p.Prepare(t.Context(), Artefact{Reader: &memory{data: data}})
		if err != nil || got.Decided != rejected || (rejected && got.Found.Reason != ReasonUnsupportedFormat) {
			t.Errorf("command %q: %+v, %v", command, got, err)
		}
		if !rejected && got.Split == nil {
			t.Errorf("command %q: not walked: %+v", command, got)
		}
	}
}

// A program with a RAR appended, inside another archive, is handled as a top-level one is.
func TestWalkAppendedRARInAnArchive(t *testing.T) {
	data, _ := rarIn(100)
	zipped := zipOf(t, file{"in", string(data)}, file{"plain", "fine"})
	types := func() *byContent { return &byContent{types: map[string]string{"MZ": "pe"}} }

	w := walkOf(t, "zip", zipped, setup{bounds: withRAR, detect: types()})
	if got := findings(t, w); !slices.Contains(got, "in/bad Win.Evil-1") || w.result.Rejected {
		t.Errorf("with the command: %q %+v", got, w.result)
	}
	w = walkOf(t, "zip", zipped, setup{detect: types()})
	if !w.result.Rejected || w.result.Reason != ReasonUnsupportedFormat {
		t.Errorf("without the command: %+v", w.result)
	}
	// A program with nothing appended is only a file.
	plain := zipOf(t, file{"in", "MZ" + string(make([]byte, 50))})
	if w := walkOf(t, "zip", plain, setup{bounds: withRAR, detect: types()}); w.result.Rejected {
		t.Errorf("a program alone: %+v", w.result)
	}
	// A mark that no listing confirms is not a RAR: without a command too.
	mark := zipOf(t, file{"in", "MZ" + string(make([]byte, 50)) + "Rar!\x1a\x07\x01\x00 not an archive"})
	if w := walkOf(t, "zip", mark, setup{detect: types()}); w.result.Rejected {
		t.Errorf("an unconfirmed mark: %+v", w.result)
	}
}

// A small ZIP holding a program with a RAR appended is not given to clamd whole: it is walked.
func TestPrepareWalksAProgramWithARARInAZIP(t *testing.T) {
	data, _ := rarIn(100)
	for name, c := range map[string]struct {
		zipped []byte
		walked bool
	}{
		"a RAR appended":  {zipOf(t, file{"in", string(data)}), true},
		"a program alone": {zipOf(t, file{"in", "MZ" + string(make([]byte, 50))}), false},
		"text":            {zipOf(t, file{"in", "fine"}), false},
	} {
		s := config.Defaults()
		det := &byContent{types: map[string]string{"PK": "zip", "MZ": "pe"}}
		p := New(det, &fakeEngine{}, &fakeHashes{}, nil, 1, func() config.Settings { return s })
		got, err := p.Prepare(t.Context(), Artefact{Reader: &memory{data: c.zipped}})
		if err != nil || (got.Split != nil) != c.walked {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
}

// A RAR appended to a program, with its headers encrypted, cannot be confirmed without the password: an interactive
// scan waits for it, and any other is rejected.
func TestPrepareAppendedRARNeedsAPassword(t *testing.T) {
	rar := pack(inspect.FormatRAR, packed{Closed: true, Entries: []packedEntry{{Name: "a", Data: "fine"}}})
	data := slices.Concat([]byte("MZ"), make([]byte, 100), rar)
	for name, c := range map[string]struct {
		interactive bool
		password    obs.Secret
		needs       bool
		reason      string
	}{
		"interactive, none":     {true, "", true, ""},
		"not interactive, none": {false, "", false, ReasonEncryptedNoPassword},
		"interactive, wrong":    {true, "wrong", false, ReasonEncryptedWrongPassword},
	} {
		s := config.Defaults()
		p := New(&fakeInspector{d: inspect.Detection{Type: "pe", RAROffsets: []int64{102}}}, &fakeEngine{}, &fakeHashes{}, nil, 1,
			func() config.Settings { return s }).WithRAR(rarCommand)
		got, err := p.Prepare(t.Context(), Artefact{Reader: &memory{data: data}, Interactive: c.interactive, Passwords: secrets(c.password)})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got.NeedsPassword != c.needs || got.Found.Reason != c.reason || got.Decided != (c.reason != "") {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// A blocklisted program with a RAR appended is Infected at once: it is not asked for the RAR's password.
func TestPrepareAppendedRARBlocklistedFirst(t *testing.T) {
	rar := pack(inspect.FormatRAR, packed{Closed: true, Entries: []packedEntry{{Name: "a", Data: "fine"}}})
	data := slices.Concat([]byte("MZ"), make([]byte, 100), rar)
	s := config.Defaults()
	p := New(&fakeInspector{d: inspect.Detection{Type: "pe", RAROffsets: []int64{102}}}, &fakeEngine{},
		&fakeHashes{list: "vendors"}, nil, 1, func() config.Settings { return s }).WithRAR(rarCommand)
	got, err := p.Prepare(t.Context(), Artefact{Reader: &memory{data: data}, Interactive: true})
	if err != nil {
		t.Fatal(err)
	}
	if got.NeedsPassword || !got.Decided || !got.Found.Infected ||
		!slices.Equal(signatures(got.Found), []string{"malware critical Blocklist.vendors"}) {
		t.Errorf("%+v", got)
	}
}
