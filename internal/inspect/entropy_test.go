package inspect

import (
	"bytes"
	"math"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// shannon is the entropy of b by its definition.
func shannon(b []byte) float64 {
	var counts [256]float64
	for _, c := range b {
		counts[c]++
	}
	var h float64
	for _, c := range counts {
		if c > 0 {
			h -= c / float64(len(b)) * math.Log2(c/float64(len(b)))
		}
	}
	return h
}

// highest is the highest entropy over the windows, by the definition: one at every multiple of Step, the last Window
// bytes, and all of a shorter content.
func highest(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	if len(b) < Window {
		return shannon(b)
	}
	best := shannon(b[len(b)-Window:])
	for off := 0; off+Window <= len(b); off += Step {
		best = max(best, shannon(b[off:off+Window]))
	}
	return best
}

func measure(b []byte, piece int) float64 {
	var m Meter
	for rest := b; len(rest) > 0; {
		n := min(piece, len(rest))
		_, _ = m.Write(rest[:n])
		rest = rest[n:]
	}
	return m.Highest()
}

// text is bytes of plain words, the same in every run.
func text(n int) []byte {
	return bytes.Repeat([]byte("a line of plain words, as a file of text holds them\n"), n/50+1)[:n]
}

// The meter gives what the definition gives, whatever the size of the pieces it is fed in.
func TestMeterIsTheDefinition(t *testing.T) {
	random := randomBytes(40000)
	for name, b := range map[string][]byte{
		"nothing":                  nil,
		"one byte":                 {7},
		"under a window":           random[:3000],
		"a window":                 random[:Window],
		"a window and a byte":      random[:Window+1],
		"a window and a step":      random[:Window+Step],
		"a window and most a step": random[:Window+Step-1],
		"random":                   random,
		"text":                     text(40000),
		"zeros":                    make([]byte, 20000),
		"text, then random":        slices.Concat(text(7000), random[:9000], text(5000)),
		"random at the end":        slices.Concat(text(5000), random[:Window]),
		"random not at a step":     slices.Concat(text(1000), random[:Window], text(20000)),
		"random first, then text":  slices.Concat(random[:Window], text(20000)),
		"random in the first step": slices.Concat(random[:Step], text(20000)),
		"two steps, then text":     slices.Concat(random[:2*Step], text(20000)),
		"random across the ring":   slices.Concat(text(Window+1500), random[:Window], text(Window)),
		"random at the ring end":   slices.Concat(text(2*Window-1000), random[:Step], text(3*Window)),
	} {
		want := highest(b)
		for _, piece := range []int{1, 7, 1000, Step - 1, Step, Step + 1, Window - 1, Window, Window + 1, 5000, 2*Window + 3,
			len(b) + 1} {
			if got := measure(b, piece); math.Abs(got-want) > 1e-9 {
				t.Errorf("%s in pieces of %d: %v, want %v", name, piece, got, want)
			}
		}
	}
	var m Meter
	if m.Highest() != 0 {
		t.Errorf("an empty artefact: %v", m.Highest())
	}
	_, _ = m.Write(random[:100])
	first := m.Highest()
	if m.Highest() != first {
		t.Error("Highest changes what it measures")
	}
}

// distinct is n bytes that are all different, so that its entropy is log2 n.
func distinct(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i)
	}
	return b
}

// spreadOver is n random bytes of the given number of values, whose entropy is near its logarithm: 7.3 for 162.
func spreadOver(n, values int) []byte {
	out := make([]byte, 0, n)
	for _, b := range randomBytes(3 * n) {
		if int(b) < values {
			out = append(out, b)
		}
		if len(out) == n {
			break
		}
	}
	return out
}

// spread is one window whose entropy is exactly 7.5 when shift is 0: 64 byte values 32 times each and 128 values 16
// times each. A shift of 1 moves one byte to a commoner value, which lowers it, and -1 to a rarer one, which raises it.
func spread(shift int) []byte {
	var counts [192]int
	for i := range counts {
		counts[i] = 16
		if i < 64 {
			counts[i] = 32
		}
	}
	counts[0] += shift
	counts[64] -= shift
	var out []byte
	for v, n := range counts {
		out = append(out, bytes.Repeat([]byte{byte(v)}, n)...)
	}
	return out
}

// Text and anything of a window or more are held to Threshold, a shorter unidentified artefact to ShortThreshold, and
// only magic's answer makes a file text.
func TestThresholds(t *testing.T) {
	unidentified := Detection{Unidentified: true}
	named := Detection{Type: textType, Magic: textType}
	mail := Detection{Type: "eml", Magic: textType, Model: "eml"}
	modelText := Detection{Type: textType, Model: textType, Unidentified: true}
	under75, under70 := math.Nextafter(7.5, 0), math.Nextafter(7.0, 0)
	for _, c := range []struct {
		name    string
		d       Detection
		size    int64
		entropy float64
		want    bool
	}{
		{"short unidentified, just under 7.0", unidentified, Window - 1, under70, false},
		{"short unidentified, at 7.0", unidentified, Window - 1, 7.0, true},
		{"unidentified of a window, at 7.0", unidentified, Window, 7.0, false},
		{"unidentified of a window, just under 7.5", unidentified, Window, under75, false},
		{"unidentified of a window, at 7.5", unidentified, Window, 7.5, true},
		{"large unidentified, just under 7.5", unidentified, 1 << 30, under75, false},
		{"the model calls it text, short, at 7.0", modelText, 300, 7.0, true},
		{"the model calls it text, at 7.0", modelText, Window, 7.0, false},
		{"short text, at 7.0", named, 300, 7.0, false},
		{"short text, just under 7.5", named, Window - 1, under75, false},
		{"short text, at 7.5", named, Window - 1, 7.5, true},
		{"text, just under 7.5", named, Window, under75, false},
		{"text, at 7.5", named, Window, 7.5, true},
		{"text the model calls mail, just under", mail, 300, under75, false},
		{"text the model calls mail, at 7.5", mail, 300, 7.5, true},
		{"only the agreed type is text", Detection{Type: textType, Embedded: textType}, Window, 8, false},
		{"a named zip", Detection{Type: "zip", Magic: "zip"}, Window, 8, false},
	} {
		got := c.d.WithEntropy(c.entropy, c.size)
		if flagged := slices.Contains(got.Reasons, ReasonTypeUnknown); flagged != c.want {
			t.Errorf("%s: flagged %v, want %v", c.name, flagged, c.want)
		}
		if got.Unidentified != c.d.Unidentified {
			t.Errorf("%s: unidentified became %v", c.name, got.Unidentified)
		}
		if threshold := ShortThreshold; c.want {
			if !c.d.Unidentified || c.size >= Window {
				threshold = Threshold
			}
			if got.Threshold != threshold {
				t.Errorf("%s: threshold %v, want %v", c.name, got.Threshold, threshold)
			}
		}
	}
	// The same edges as the meter measures them.
	for shift, want := range map[int]bool{1: false, 0: true, -1: true} {
		var m Meter
		_, _ = m.Write(spread(shift))
		if got := slices.Contains(named.WithEntropy(m.Highest(), Window).Reasons, ReasonTypeUnknown); got != want {
			t.Errorf("shift %d: entropy %v, flagged %v, want %v", shift, m.Highest(), got, want)
		}
	}
}

// What an unidentified artefact needs to be a caution, at the edges of the rule.
func TestOpaqueRule(t *testing.T) {
	random := randomBytes(40000)
	for _, c := range []struct {
		name string
		body []byte
		want bool
	}{
		{"127 different bytes, entropy 6.99", distinct(127), false},
		{"128 different bytes, entropy 7.0", distinct(128), true},
		{"nothing under 128 bytes can be flagged", random[:127], false},
		{"random bytes of 300", random[:300], true},
		{"random bytes of 3000, one window", random[:3000], true},
		{"a region of 4 KiB at a step", slices.Concat(text(Step*3), random[:Window], text(Step*3)), true},
		{"a region of 8 KiB", slices.Concat(text(3333), random[:2*Window], text(20000)), true},
		{"a region of 8 KiB at the end", slices.Concat(text(20000), random[:2*Window]), true},
		{"a region of 1 KiB", slices.Concat(text(20000), random[:1024], text(20000)), false},
		// The last 4 KiB is a window of its own, though it does not begin at a step.
		{"4 KiB at the end, not at a step", slices.Concat(text(Step+1000), random[:Window]), true},
		{"162 values, one byte short of a window", spreadOver(Window-1, 162), true},
		{"162 values, a window", spreadOver(Window, 162), false},
		{"text", text(100000), false},
		{"zeros", make([]byte, 100000), false},
	} {
		var m Meter
		_, _ = m.Write(c.body)
		d := Detection{Unidentified: true}.WithEntropy(m.Highest(), int64(len(c.body)))
		if got := slices.Contains(d.Reasons, ReasonTypeUnknown); got != c.want {
			t.Errorf("%s: entropy %.3f, flagged %v, want %v", c.name, m.Highest(), got, c.want)
		}
	}
	// What a method names is never flagged, however high its entropy.
	if d := (Detection{Magic: "zip"}).WithEntropy(8, Window); len(d.Reasons) != 0 {
		t.Errorf("a named artefact: %v", d.Reasons)
	}
	if d := (Detection{Unidentified: true}).WithEntropy(8, Window).WithEntropy(8, Window); !slices.Equal(d.Reasons, []string{ReasonTypeUnknown}) {
		t.Errorf("twice: %v", d.Reasons)
	}
}

// Real files that no method names, which clamd scans byte for byte, are below the threshold with room to spare.
func TestRealFilesAreNotOpaque(t *testing.T) {
	files, err := filepath.Glob("testdata/zoneinfo/*")
	if err != nil || len(files) < 4 {
		t.Fatalf("%d files: %v", len(files), err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f) //nolint:gosec // a fixture of the repository
		if err != nil {
			t.Fatal(err)
		}
		if h := measure(b, 4096); h >= 6.5 {
			t.Errorf("%s: %.2f", f, h)
		}
	}
}
