package pipeline

// Chunk is one view onto a staged file: bytes [Start, End).
type Chunk struct{ Start, End int64 }

// Chunks returns the chunks of a file of size s, with chunk c and overlap o.
// There are ceil((s - o) / c) of them, at least 1. Chunk i covers the bytes
// from i*c up to the smaller of i*c + c + o and s, so a signature of at most
// o+1 bytes that crosses a boundary lies wholly inside one chunk. The last is
// the first whose end reaches s.
func Chunks(s, c, o int64) []Chunk {
	n := (s - o + c - 1) / c
	if n < 1 {
		n = 1
	}
	ws := make([]Chunk, 0, n)
	for i := int64(0); i < n; i++ {
		w := Chunk{Start: i * c, End: min(i*c+c+o, s)}
		ws = append(ws, w)
		if w.End >= s {
			break
		}
	}
	return ws
}
