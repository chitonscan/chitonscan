package inspect

import "math"

// The windows over which the entropy of an artefact is measured, and the entropies from which it is a caution. A window
// is Window bytes long and begins at every multiple of Step; the last Window bytes are one too, and an artefact shorter
// than Window is one window.
const (
	Window = 4096
	Step   = 2048
	// Threshold, in bits per byte, is for a measured artefact: one of Window bytes or more, and text of any size.
	// Compressed and encrypted data comes near 8; fonts and other ordinary files that nothing names often pass 7.0, and so
	// can text such as Chinese in UTF-16.
	Threshold = 7.5
	// ShortThreshold is for an artefact shorter than Window that neither magic nor the embedded search names: so few bytes
	// cannot come so near 8. The highest entropy of n bytes is log2 n, so nothing under 128 bytes reaches it.
	ShortThreshold = 7.0
)

// nlog[k] is k*log2(k), so that the entropy of a window of n bytes is log2(n) - the sum of nlog over its byte counts
// divided by n.
var nlog = func() [Window + 1]float64 {
	var t [Window + 1]float64
	for k := 2; k <= Window; k++ {
		t[k] = float64(k) * math.Log2(float64(k))
	}
	return t
}()

// Meter measures the highest entropy of any window of what is written to it, in bits per byte. It is given the bytes in
// the pass that hashes them. It counts each block of Step bytes once, and a window is two neighbouring blocks. The zero
// value is ready.
type Meter struct {
	last      [Window]byte // the last Window bytes written, as a ring
	prev, cur [256]uint16  // the counts of the last whole block, and of the one being written
	n         int64        // bytes written
	best      float64
}

// Write counts p. It never fails.
func (m *Meter) Write(p []byte) (int, error) {
	total := len(p)
	for len(p) > 0 {
		block := p[:min(len(p), Step-int(m.n%Step))]
		copy(m.last[m.n%Window:], block) // never past the ring's end, as Step divides Window
		for _, b := range block {
			m.cur[b]++
		}
		m.n += int64(len(block))
		p = p[len(block):]
		if m.n%Step != 0 {
			continue
		}
		if m.n >= Window {
			m.best = max(m.best, entropy(&m.prev, &m.cur, Window))
		}
		m.prev, m.cur = m.cur, [256]uint16{}
	}
	return total, nil
}

// entropy is the entropy of n bytes, whose counts are the sums of a and b.
func entropy(a, b *[256]uint16, n int) float64 {
	var sum float64
	for i := range a {
		sum += nlog[a[i]+b[i]]
	}
	return math.Log2(float64(n)) - sum/float64(n)
}

// Highest is the highest entropy of any window so far: the last Window bytes are one, whether or not they begin at a
// multiple of Step, and so is all of a shorter artefact. It is 0 for none.
func (m *Meter) Highest() float64 {
	if m.n == 0 {
		return 0
	}
	n := int(min(m.n, Window))
	var counts, none [256]uint16
	for _, b := range m.last[:n] {
		counts[b]++
	}
	return max(m.best, entropy(&counts, &none, n))
}
