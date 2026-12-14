package pipeline

import (
	"bytes"
	"context"
	"errors"
	"io"
)

func newBytes(b []byte) *bytes.Reader { return bytes.NewReader(b) }

// memoryReader is a Reader over bytes held in memory.
type memoryReader []byte

func (m memoryReader) Size() int64 { return int64(len(m)) }

func (m memoryReader) Open(context.Context) (io.ReadCloser, error) {
	return io.NopCloser(newBytes(m)), nil
}

func (m memoryReader) OpenRange(_ context.Context, off, n int64) (io.ReadCloser, error) {
	return io.NopCloser(io.NewSectionReader(newBytes(m), off, n)), nil
}

// readUpTo reads at most n bytes, and fewer only at the end. The buffer grows with what is read.
func readUpTo(r io.Reader, n int64) ([]byte, error) {
	var b bytes.Buffer
	_, err := io.CopyN(&b, r, n)
	if errors.Is(err, io.EOF) {
		err = nil
	}
	return b.Bytes(), err
}

// lastBytes keeps the last n bytes written to it.
type lastBytes struct {
	n int
	b []byte
}

func (l *lastBytes) Write(p []byte) (int, error) {
	if len(p) >= l.n {
		l.b = append(l.b[:0], p[len(p)-l.n:]...)
		return len(p), nil
	}
	l.b = append(l.b, p...)
	if over := len(l.b) - l.n; over > 0 {
		l.b = append(l.b[:0], l.b[over:]...)
	}
	return len(p), nil
}
