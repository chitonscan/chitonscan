package inspect

import (
	"bytes"
	"errors"
	"io"
	"math/rand/v2"
	"testing"
)

func TestSample(t *testing.T) {
	want := sample{1 << 40, []byte("head"), []byte("tail")}
	got, err := readSample(bytes.NewReader(want.encode()), 4)
	if err != nil || got.size != want.size || string(got.head) != "head" || string(got.tail) != "tail" {
		t.Errorf("read %+v, %v", got, err)
	}
	if _, err := readSample(bytes.NewReader(want.encode()), 3); err == nil {
		t.Error("a sample past the limit was read")
	}
	if _, err := readSample(bytes.NewReader(nil), 4); !errors.Is(err, io.EOF) {
		t.Errorf("at the end: %v, want EOF", err)
	}
	b := want.encode()
	for n := 1; n < len(b); n++ {
		if _, err := readSample(bytes.NewReader(b[:n]), 4); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("cut after %d bytes: %v, want an unexpected EOF", n, err)
		}
	}
}

func TestEnds(t *testing.T) {
	all := make([]byte, 3*EndsSize+17)
	for i := range all {
		all[i] = byte(i % 251)
	}
	r := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // test data
	for _, n := range []int{0, 1, EndsSize - 1, EndsSize, EndsSize + 1, len(all)} {
		for _, step := range []int{1000, EndsSize - 1, EndsSize, 2 * EndsSize} {
			var e ends
			for rest := all[:n]; len(rest) > 0; {
				m := min(1+r.IntN(step), len(rest))
				_, _ = e.Write(rest[:m])
				rest = rest[m:]
				// What is kept does not grow with what has passed.
				if cap(e.head) > 2*EndsSize || cap(e.tail) > 2*EndsSize {
					t.Fatalf("%d bytes in steps of up to %d: %d and %d held", n, step, cap(e.head), cap(e.tail))
				}
			}
			if e.n != int64(n) || !bytes.Equal(e.head, all[:min(n, EndsSize)]) || !bytes.Equal(e.tail, all[max(0, n-EndsSize):n]) {
				t.Fatalf("%d bytes in steps of up to %d: wrong ends", n, step)
			}
		}
	}
}
