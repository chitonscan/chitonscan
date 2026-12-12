package inspect

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// The framing of a sample, both in the body of /magic and /model and on a long-lived tool's standard input: the
// artefact's size as eight bytes, then the head and the tail, each after its length as four. All big endian.

type sample struct {
	size       int64
	head, tail []byte
}

func (s sample) encode() []byte {
	var b bytes.Buffer
	b.Grow(16 + len(s.head) + len(s.tail))
	_ = binary.Write(&b, binary.BigEndian, s.size)
	for _, p := range [][]byte{s.head, s.tail} {
		_ = binary.Write(&b, binary.BigEndian, uint32(len(p))) //nolint:gosec // at most EndsSize
		b.Write(p)
	}
	return b.Bytes()
}

// readSample reads one sample whose head and tail are each at most limit bytes. It returns io.EOF, and nothing else,
// when r ends before a sample begins.
func readSample(r io.Reader, limit int) (sample, error) {
	var s sample
	if err := binary.Read(r, binary.BigEndian, &s.size); err != nil {
		return sample{}, err
	}
	for _, p := range []*[]byte{&s.head, &s.tail} {
		var n uint32
		if err := binary.Read(r, binary.BigEndian, &n); err != nil {
			return sample{}, noEOF(err)
		}
		if int64(n) > int64(limit) {
			return sample{}, fmt.Errorf("inspect: a sample of %d bytes, past the %d allowed", n, limit)
		}
		*p = make([]byte, n)
		if _, err := io.ReadFull(r, *p); err != nil {
			return sample{}, noEOF(err)
		}
	}
	return s, nil
}

func noEOF(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

// ends collects the first and last EndsSize bytes of what is written to it.
type ends struct {
	n          int64
	head, tail []byte
}

func (e *ends) Write(p []byte) (int, error) {
	e.n += int64(len(p))
	if room := EndsSize - len(e.head); room > 0 {
		e.head = append(e.head, p[:min(room, len(p))]...)
	}
	switch {
	case len(p) >= EndsSize:
		e.tail = append(e.tail[:0], p[len(p)-EndsSize:]...)
	default:
		if over := len(e.tail) + len(p) - EndsSize; over > 0 {
			e.tail = e.tail[:copy(e.tail, e.tail[over:])]
		}
		e.tail = append(e.tail, p...)
	}
	return len(p), nil
}
