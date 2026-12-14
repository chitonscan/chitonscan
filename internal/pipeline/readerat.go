package pipeline

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
)

// rangeSize is the least a readerAt asks of the store: the readers of an archive's directory make many small reads near
// each other.
const rangeSize = 64 << 10

// readerAt is a Reader as an io.ReaderAt, by ranged reads, so that archive/zip reads a ZIP's directory without the
// archive being downloaded. A read of less than rangeSize is rounded up to it, and that range is kept.
type readerAt struct {
	ctx  context.Context // io.ReaderAt takes none, and the reader lives no longer than the step that made it
	r    Reader
	mu   sync.Mutex
	off  int64
	kept []byte
}

func newReaderAt(ctx context.Context, r Reader) *readerAt { return &readerAt{ctx: ctx, r: r} }

// ReadAt reads len(p) bytes at off, or all there are.
func (a *readerAt) ReadAt(p []byte, off int64) (int, error) {
	size := a.r.Size()
	if off < 0 {
		// Only an archive's own offsets ask for this.
		return 0, &corrupt{fmt.Errorf("a read at %d", off)}
	}
	if off >= size {
		return 0, io.EOF
	}
	var short error
	if int64(len(p)) > size-off {
		p, short = p[:size-off], io.EOF
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if off >= a.off && off+int64(len(p)) <= a.off+int64(len(a.kept)) {
		return copy(p, a.kept[off-a.off:]), short
	}
	if len(p) >= rangeSize {
		if err := a.read(p, off); err != nil {
			return 0, err
		}
		return len(p), short
	}
	b := make([]byte, min(rangeSize, size-off))
	if err := a.read(b, off); err != nil {
		return 0, err
	}
	a.off, a.kept = off, b
	return copy(p, b), short
}

// read fills b from off.
func (a *readerAt) read(b []byte, off int64) error {
	body, err := a.r.OpenRange(a.ctx, off, int64(len(b)))
	if err != nil {
		return fmt.Errorf("pipeline: opening a range of the artefact: %w", err)
	}
	defer func() { _ = body.Close() }()
	if _, err := io.ReadFull(body, b); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF // the artefact is shorter than it was said to be
		}
		return fmt.Errorf("pipeline: reading a range of the artefact: %w", err)
	}
	return nil
}
