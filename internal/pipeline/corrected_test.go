package pipeline

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/inspect"
	"github.com/chitonscan/chitonscan/internal/queue"
)

// A layer whose corrected match is in one ZIP and new malware in another is Infected, and only the ZIP whose reply was
// the recorded signature is opened.
func TestCorrectedSignatureInALayer(t *testing.T) {
	jar := func(entry, data string) string { return string(zipOf(t, file{entry, data})) }
	layer := zipOf(t,
		file{"lib/clean.jar", jar("Clean.class", classFile+"clean")},
		file{"lib/accepted.jar", jar("Accepted.class", classFile+"EVIL")},
		file{"lib/new.jar", jar("New.class", classFile+"LISTED")},
	)
	accepted := Corrected{Signatures: []string{"Win.Evil-1"}}

	// Scanned whole, the reply names the recorded signature: the layer is walked.
	clamd, sent, parts := &opening{}, &seen{}, &memoryParts{}
	p := New(sent, clamd, &fakeHashes{}, parts, 2, config.Defaults)
	a := Artefact{ScanID: "s", Reader: &memory{data: zipOf(t, file{"in.jar", jar("x", "EVIL")})}, Type: "zip",
		Corrected: accepted}
	whole, err := p.Scan(t.Context(), a, nil)
	if err != nil || whole.Walk == nil || whole.Result.Infected {
		t.Fatalf("a corrected reply for an archive: %+v, %v", whole, err)
	}
	if f := whole.Result.Detail.Findings; len(f) != 1 || !f[0].Corrected {
		t.Errorf("kept beside the walk: %+v", f)
	}

	w := &nestedWalk{clamd: clamd, sent: sent, parts: parts, p: p}
	w.a = Artefact{ScanID: "s", Reader: &memory{data: layer}, Type: "zip", Split: splitOf(config.Defaults()),
		Corrected: accepted}
	if w.scanned, err = p.Scan(t.Context(), w.a, func(q queue.Part) error {
		w.queued = append(w.queued, q)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var findings []string
	infected := w.scanned.Result.Infected
	results := []PartResult{w.scanned.Result}
	for _, part := range w.queued {
		r, err := p.Part(t.Context(), w.a, part)
		if err != nil {
			t.Fatal(err)
		}
		infected = infected || r.Infected
		results = append(results, r)
	}
	for _, r := range results {
		for _, f := range r.Detail.Findings {
			mark := ""
			if f.Corrected {
				mark = " corrected"
			}
			findings = append(findings, strings.Join(f.Location, "|")+" "+f.Signature+mark)
		}
	}
	slices.Sort(findings)
	// The layer's own match and the matched ZIP's are kept, each at its path, as a walked archive's always are.
	want := []string{" Win.Evil-1 corrected", "lib/accepted.jar Win.Evil-1 corrected",
		"lib/accepted.jar|Accepted.class Win.Evil-1 corrected", "lib/new.jar Blocklist.vendors"}
	if !infected || !slices.Equal(findings, want) {
		t.Errorf("infected %v, findings %q, want %q", infected, findings, want)
	}
	if !w.bundled("Accepted.class") || w.bundled("Clean.class") || w.bundled("New.class") {
		t.Errorf("opened: accepted %v, clean %v, new %v", w.bundled("Accepted.class"), w.bundled("Clean.class"),
			w.bundled("New.class"))
	}

	// A recorded caution reason alone walks nothing.
	a.Corrected = Corrected{Reasons: []string{inspect.ReasonPolyglot}}
	whole, err = p.Scan(t.Context(), a, nil)
	if err != nil || whole.Walk != nil || !whole.Result.Infected {
		t.Errorf("a caution reason alone: %+v, %v", whole, err)
	}
}

// A blocklist or hash match that was corrected decides nothing before the scan, and one that was not still does.
func TestCorrectedHashMatch(t *testing.T) {
	for name, c := range map[string]struct {
		corrected []string
		decided   bool
	}{
		"corrected":     {[]string{"Blocklist.vendors"}, false},
		"not corrected": {[]string{"Win.Other"}, true},
	} {
		p := New(&byContent{}, evil{}, &fakeHashes{list: "vendors"}, &memoryParts{}, 1, config.Defaults)
		got, err := p.Prepare(t.Context(), Artefact{Reader: &memory{data: []byte("plain")},
			Corrected: Corrected{Signatures: c.corrected}})
		if err != nil || got.Decided != c.decided || got.Found.Infected != c.decided || len(got.Found.Detail.Findings) != 1 {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
}

// A caution reason that was not there at the correction still flags a later scan.
func TestCorrectedCautions(t *testing.T) {
	detail, err := json.Marshal(Detail{
		Caution:  []string{"polyglot", "embedded"},
		Cautions: []Caution{{Reason: "polyglot"}, {Reason: "embedded"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	p := New(nil, nil, nil, nil, 1, config.Defaults)
	for name, c := range map[string]struct {
		accepted string
		reasons  []string
		caution  bool
	}{
		"one new reason": {`{"reasons":["polyglot"]}`, []string{"embedded"}, true},
		"both accepted":  {`{"reasons":["embedded","polyglot"]}`, []string{}, false},
	} {
		r, err := p.Result(t.Context(), &queue.Job{Outcome: queue.OutcomeClean, Corrected: c.accepted},
			map[string]queue.PartResult{wholeKey: {Detail: detail}})
		if err != nil {
			t.Fatal(err)
		}
		if !r.Corrected || r.Caution != c.caution || !slices.Equal(r.CautionReasons, c.reasons) ||
			r.Cautions.Total != 2 || !r.Cautions.Items[0].Corrected {
			t.Errorf("%s: %+v, %+v", name, r, r.Cautions)
		}
	}
}
