package pipeline

import (
	"bytes"
	"compress/zlib"
	"slices"
	"strings"
	"testing"

	"github.com/chitonscan/chitonscan/internal/config"
)

func zlibOf(t *testing.T, data []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zlib.NewWriter(&b)
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// EVIL is only found by inflating: the compressed bytes do not hold it.
func TestWalkZlib(t *testing.T) {
	bad := zlibOf(t, []byte(strings.Repeat("EVIL", 100)))
	tarred := zlibOf(t, tarOf(t, file{"bad", strings.Repeat("EVIL", 100)}))
	wantFindings(t, "itself", walkOf(t, sigZlib, bad, setup{}), " Win.Evil-1")
	wantFindings(t, "a TAR", walkOf(t, sigZlib, tarred, setup{}), "bad Win.Evil-1")
	wantFindings(t, "in a ZIP", walkOf(t, "zip", zipOf(t, file{"z", string(bad)}), setup{}),
		"z Win.Evil-1")
	after := walkOf(t, sigZlib, slices.Concat(zlibOf(t, []byte("fine")), []byte("EVIL")), setup{})
	wantFindings(t, "after the stream", after, gapName(int64(len(zlibOf(t, []byte("fine")))), -1)+" Win.Evil-1")

	wrong := slices.Clone(bad)
	wrong[len(wrong)-1]++
	// Nothing but a guess says these are zlib, so one that cannot be read is not flagged.
	nested := walkOf(t, "tar", tarOf(t, file{"w", string(wrong)}, file{"c", string(bad[:len(bad)-6])}), setup{})
	if nested.result.Rejected || len(nested.result.Detail.Caution) > 0 {
		t.Errorf("a wrong checksum: %+v", nested.result)
	}
}

func TestSniffZlib(t *testing.T) {
	stream := zlibOf(t, []byte(strings.Repeat("some text ", 100)))
	for name, c := range map[string]struct {
		head []byte
		want bool
	}{
		"a stream":            {stream, true},
		"a long one, cut":     {zlibOf(t, noise(100<<10))[:sniffSize], true},
		"cut short":           {stream[:len(stream)-8], true},
		"text that passes":    {[]byte("x^2 + y^2 = z^2"), false},
		"a header and noise":  {append([]byte{0x78, 0x9c}, 0xff, 0xff, 0xff, 0xff), false},
		"a preset dictionary": {[]byte{0x78, 0xbb, 0, 0, 0, 1}, false},
		"not deflate":         {[]byte{0x77, 0x01}, false},
		"one byte":            {[]byte{0x78}, false},
	} {
		if got := sniff(c.head) == sigZlib; got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// An archive walked though it expands to no more than archive.walk_above is given to clamd whole too.
func TestWalkGivenWhole(t *testing.T) {
	// EVIL stands for a signature on the container's own bytes: a ZIP's comment is a gap, and is found as that too.
	data := zipOf(t, file{"z", string(zstdOf(t, []byte("fine")))})
	data = append(data, "EVIL"...)
	gapped := gapName(int64(len(data)-4), int64(len(data))) + " Win.Evil-1"
	whole := " Win.Evil-1"
	for name, c := range map[string]struct {
		above   int64
		scanned bool
		max     int64
		want    []string
	}{
		"below":               {above: 1 << 20, want: []string{whole, gapped}},
		"above":               {above: 1, want: []string{gapped}},
		"already scanned":     {above: 1 << 20, scanned: true, want: []string{gapped}},
		"past the file limit": {above: 1 << 20, max: 10, want: []string{gapped}},
	} {
		w := walkOf(t, "zip", data, setup{split: func(s *Split) { s.WalkAbove, s.Scanned = c.above, c.scanned },
			change: func(s *config.Settings) {
				if c.max > 0 {
					s.ScanMaxFileBytes = config.Size(c.max)
				}
			}})
		wantFindings(t, name, w, c.want...)
	}
	// What clamd says of encryption or a limit on the whole is ignored, and a rejected walk queues none.
	for _, signature := range []string{"Heuristics.Encrypted.Zip", "Heuristics.Limits.Exceeded.MaxFiles"} {
		w := walkOf(t, "zip", data, setup{split: func(s *Split) { s.WalkAbove = 1 << 20 }})
		last := w.queued[len(w.queued)-1]
		w.p.engine = evil{signature: signature}
		got, err := w.p.Part(t.Context(), w.a, last)
		if err != nil || got.Rejected || len(got.Detail.Findings) > 0 || !got.Detail.Walked || got.Detail.Chunk {
			t.Errorf("%s: %+v, %v", signature, got, err)
		}
	}
	whole1 := func(data []byte) int {
		w := walkOf(t, "zip", data, setup{split: func(s *Split) { s.WalkAbove = 1 << 20 }})
		return len(w.queued)
	}
	if ok, rejected := whole1(zipOf(t, file{"a", "x"})), whole1(zipOf(t, file{"a", "x"}, file{"r", "\xed\xab\xee\xdb"})); ok !=
		2 || rejected != 1 {
		t.Errorf("parts queued: %d, and %d for a rejected walk", ok, rejected)
	}
}
