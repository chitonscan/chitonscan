package pipeline

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"cmp"
	"compress/bzip2"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"

	"github.com/chitonscan/chitonscan/internal/obs"
)

// The ZIP compression methods the worker reads.
const methodBZIP2 = 12

// directoryBytes bounds what is read of a ZIP for its directory, for each entry allowed: archive/zip keeps every record
// in memory, however many the archive holds.
const directoryBytes = 512

// member is one entry of an archive.
type member struct {
	name       string    // empty for a compressed stream's content, which adds nothing to a path
	size       int64     // -1 when it is not known until read
	r          io.Reader // nil for an entry with no content
	encrypted  bool
	unreadable bool // compressed by a method the worker does not implement
	// gap marks bytes of the archive that belong to no entry, which are scanned so that nothing can hide in them.
	gap bool
}

// corrupt is an archive whose structure cannot be read.
type corrupt struct{ err error }

func (c *corrupt) Error() string { return "pipeline: the archive cannot be read: " + c.err.Error() }
func (c *corrupt) Unwrap() error { return c.err }

// source remembers that reading what an archive is stored in failed, so that the failure is not taken for a fault in
// the archive.
type source struct {
	r   io.Reader
	at  io.ReaderAt
	err error
}

func (s *source) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	return n, s.keep(err)
}

func (s *source) ReadAt(p []byte, off int64) (int, error) {
	n, err := s.at.ReadAt(p, off)
	return n, s.keep(err)
}

func (s *source) keep(err error) error {
	if err != nil && !errors.Is(err, io.EOF) && s.err == nil {
		s.err = err
	}
	return err
}

// fault is what a failure to read an archive means: the source's own failure, or a corrupt archive.
func (s *source) fault(err error) error {
	switch {
	case s != nil && s.err != nil:
		return s.err
	case errors.As(err, new(*bomb)), errors.As(err, new(*corrupt)), errors.As(err, new(*rejection)):
		return err
	case overMemory(err):
		return &bomb{limitDecoder}
	}
	return &corrupt{err}
}

// content is an entry's bytes: a failure to read them is a fault in the archive.
type content struct {
	r io.Reader
	s *source
}

func (c content) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		err = c.s.fault(err)
	}
	return n, err
}

// members calls fn for each entry of the archive of kind held in r, in the archive's order. Each entry is to be read
// before fn returns.
func members(ctx context.Context, kind string, r Reader, l *limits, fn func(member) error) error {
	if kind == sigZIP {
		z, err := openZIP(ctx, r, l)
		if err != nil {
			return err
		}
		return z.members(ctx, fn)
	}
	body, err := r.Open(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = body.Close() }()
	s := &source{r: body}
	if err := streamMembers(ctx, kind, s, s, l, fn); err != nil || kind != sigZstd {
		return err
	}
	return skippedMember(ctx, r, fn)
}

// streamMembers is members for the formats read as a stream, from in; s is what in comes from.
func streamMembers(ctx context.Context, kind string, in io.Reader, s *source, l *limits,
	fn func(member) error) error {
	var out io.Reader
	after := func() error { return nil } // what is left to read once the stream has ended
	switch kind {
	case sigTAR:
		return tarMembers(ctx, in, s, fn)
	case sigGZIP:
		z, err := gzip.NewReader(in)
		if err != nil {
			return s.fault(err)
		}
		out = z
	case sigBZIP2:
		out = bzip2.NewReader(in)
	case sigZlib:
		// The decompressor reads bytes one at a time from a bufio.Reader, so it takes no more than its stream holds.
		// What follows it, which it says nothing of, is a gap.
		read := &tally{r: in}
		rest := bufio.NewReader(read)
		z, err := zlib.NewReader(rest)
		if err != nil {
			return s.fault(err)
		}
		out = z
		after = func() error {
			if _, err := io.Copy(io.Discard, content{z, s}); err != nil {
				return err
			}
			return unsized(content{rest, s}, gapName(read.n-int64(rest.Buffered()), -1), fn)
		}
	case sigXZ:
		share := &stream{l: l}
		defer share.close()
		dictCap := int(min(max(l.memory, lzma.MinDictCap), lzma.MaxDictCap))
		z, err := xz.ReaderConfig{DictCap: dictCap}.NewReader(followXZ(in, share))
		if err != nil {
			return s.fault(err)
		}
		out = z
	case sigZstd:
		share := &stream{l: l}
		defer share.close()
		z, err := zstd.NewReader(followZstd(in, share), zstd.WithDecoderConcurrency(1),
			zstd.WithDecoderMaxWindow(uint64(max(l.memory, zstd.MinWindowSize)))) //nolint:gosec // positive
		if err != nil {
			return s.fault(err)
		}
		defer z.Close()
		out = z
	}
	// A TAR inside a compressed stream is one archive with it.
	if err := tarOrOne(ctx, content{out, s}, s, fn); err != nil {
		return err
	}
	return after()
}

// tarMembers reads a TAR, and then what follows its end marker. A link is never followed: it has no bytes of its own.
func tarMembers(ctx context.Context, in io.Reader, s *source, fn func(member) error) error {
	read := &tally{r: in}
	t := tar.NewReader(read)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		h, err := t.Next()
		if errors.Is(err, io.EOF) {
			return unsized(content{in, s}, gapName(read.n, -1), fn)
		}
		if err != nil {
			return s.fault(err)
		}
		m := member{name: h.Name, size: h.Size}
		switch h.Typeflag {
		case tar.TypeLink, tar.TypeSymlink, tar.TypeChar, tar.TypeBlock, tar.TypeDir, tar.TypeFifo, tar.TypeXGlobalHeader:
			m.size = 0
		default:
			m.r = content{t, s}
		}
		if err := fn(m); err != nil {
			return err
		}
	}
}

// tally counts what is read through it.
type tally struct {
	r io.Reader
	n int64
}

func (t *tally) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	t.n += int64(n)
	return n, err
}

// gapName is what stands for a gap in a path.
func gapName(from, to int64) string {
	if to < 0 {
		return fmt.Sprintf("bytes %d onwards, outside any entry", from)
	}
	return fmt.Sprintf("bytes %d-%d, outside any entry", from, to-1)
}

// zeros reports that r holds nothing but zeros, as far as it was read, and how much that was.
func zeros(r io.Reader, most int64) (all bool, read []byte, err error) {
	held, err := readUpTo(r, most)
	if err != nil {
		return false, nil, err
	}
	return len(bytes.TrimLeft(held, "\x00")) == 0, held, nil
}

// unsized gives a gap whose size is not known, unless it is empty or only zeros, such as a TAR is padded with.
func unsized(rest io.Reader, name string, fn func(member) error) error {
	all, held, err := zeros(rest, walkBuffer+1)
	if err != nil || (all && len(held) <= walkBuffer) {
		return err
	}
	return fn(member{name: name, size: -1, gap: true, r: io.MultiReader(newBytes(held), rest)})
}

// zipArchive is an opened ZIP: its directory is read.
type zipArchive struct {
	z    *zip.Reader
	s    *source
	gaps []span // the bytes that are neither an entry's nor the directory's
	// deflated is the input of the entry last opened, if it is deflated.
	deflated *consumed
	// passwords and open are how the entries the worker cannot read are read: with no open, they are only marked.
	passwords []obs.Secret
	open      func() (*reading, error)
}

// consumed counts what a decompressor takes of its input. It reads bytes one at a time, so compress/flate takes no
// more than its stream holds, where it would otherwise buffer past the end.
type consumed struct {
	r *bufio.Reader
	n int64
}

func (c *consumed) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func (c *consumed) ReadByte() (byte, error) {
	b, err := c.r.ReadByte()
	if err == nil {
		c.n++
	}
	return b, err
}

// budget is a ReaderAt that gives up once left bytes have been read.
type budget struct {
	r    io.ReaderAt
	left int64
}

func (b *budget) ReadAt(p []byte, off int64) (int, error) {
	if b.left -= int64(len(p)); b.left < 0 {
		return 0, &bomb{limitEntries}
	}
	return b.r.ReadAt(p, off)
}

// openZIP reads a ZIP's directory, and rejects one whose entries share their data.
func openZIP(ctx context.Context, r Reader, l *limits) (*zipArchive, error) {
	s := &source{at: newReaderAt(ctx, r)}
	b := &budget{r: s, left: int64(l.entries)*directoryBytes + 1<<20}
	z, err := zip.NewReader(b, r.Size())
	if err != nil {
		return nil, s.fault(err)
	}
	if len(z.File) > l.entries {
		return nil, &bomb{limitEntries}
	}
	b.left = 1<<63 - 1
	z.RegisterDecompressor(methodBZIP2, func(r io.Reader) io.ReadCloser { return io.NopCloser(bzip2.NewReader(r)) })

	headers, directory, err := zipDirectory(s, r.Size(), len(z.File))
	if err != nil {
		return nil, s.fault(err)
	}
	spans := make([]span, len(z.File))
	for i, f := range z.File {
		if spans[i], err = entrySpan(s, r.Size(), headers[i], f); err != nil {
			return nil, s.fault(err)
		}
	}
	slices.SortFunc(spans, byStart)
	for i := 1; i < len(spans); i++ {
		if spans[i].from < spans[i-1].to {
			return nil, &bomb{limitOverlap}
		}
	}
	a := &zipArchive{z: z, s: s, gaps: between(append(spans, directory...), r.Size())}
	z.RegisterDecompressor(zip.Deflate, func(in io.Reader) io.ReadCloser {
		a.deflated = &consumed{r: bufio.NewReader(in)}
		return flate.NewReader(a.deflated)
	})
	return a, nil
}

func byStart(a, b span) int { return cmp.Compare(a.from, b.from) }

// between are the spans of the first size bytes that none of taken covers.
func between(taken []span, size int64) []span {
	slices.SortFunc(taken, byStart)
	var out []span
	var at int64
	for _, t := range append(taken, span{size, size}) {
		if to := min(t.from, size); to > at {
			out = append(out, span{at, to})
		}
		at = max(at, t.to)
	}
	return out
}

// gapMembers gives each of the gaps of s that holds anything.
func gapMembers(ctx context.Context, s *source, gaps []span, fn func(member) error) error {
	for _, g := range gaps {
		if err := ctx.Err(); err != nil {
			return err
		}
		section := func() io.Reader { return content{io.NewSectionReader(s, g.from, g.to-g.from), s} }
		empty := true
		for r := section(); empty; {
			all, held, err := zeros(r, rangeSize)
			if err != nil {
				return err
			}
			if len(held) == 0 {
				break
			}
			empty = all
		}
		if empty {
			continue
		}
		if err := fn(member{name: gapName(g.from, g.to), size: g.to - g.from, gap: true, r: section()}); err != nil {
			return err
		}
	}
	return nil
}

// readable reports that the worker reads entries of method itself.
func readable(method uint16) bool {
	return method == zip.Store || method == zip.Deflate || method == methodBZIP2
}

// members reads the ZIP's entries. A symbolic link's target is never read: its own bytes, which hold the target's
// path, are checked like any other entry's.
func (z *zipArchive) members(ctx context.Context, fn func(member) error) error {
	var other *reading
	if z.open != nil && z.needsReader(z.passwords) {
		var err error
		if other, err = z.open(); err != nil {
			return err
		}
		defer other.close()
	}
	gaps := slices.Clone(z.gaps)
	for _, f := range z.z.File {
		if err := ctx.Err(); err != nil {
			return err
		}
		m := member{name: f.Name, size: int64(min(f.UncompressedSize64, 1<<62))} //nolint:gosec // bounded
		var theirs io.Reader
		if other != nil {
			e, body, err := other.next()
			if errors.Is(err, io.EOF) {
				return &corrupt{errors.New("the reader gives fewer entries than the directory")}
			}
			if err != nil {
				return err
			}
			if err := agrees(f, e); err != nil {
				return err
			}
			theirs = body
		}
		z.deflated = nil
		switch {
		case theirs != nil && (f.Flags&1 != 0 || !readable(f.Method)):
			if m.size > 0 {
				m.r = theirs
			}
		case f.Flags&1 != 0:
			m.encrypted = true
		case !readable(f.Method):
			m.unreadable = true
		case m.size > 0 || f.CompressedSize64 > 0:
			// An entry that declares no bytes and holds some is read, so that the lie is found.
			body, err := f.Open()
			if err != nil {
				return z.s.fault(err)
			}
			defer func() { _ = body.Close() }() // closing only releases the decompressor
			m.r = content{body, z.s}
		}
		if err := fn(m); err != nil {
			return err
		}
		// What the decompressor left of the entry's compressed bytes was not read: it is a gap like any other. BZIP2
		// leaves none, since compress/bzip2 refuses what follows its stream.
		if m.r != nil && z.deflated != nil && z.deflated.n < int64(f.CompressedSize64) { //nolint:gosec // within the size
			data, err := f.DataOffset()
			if err != nil {
				return z.s.fault(err)
			}
			gaps = append(gaps, span{data + z.deflated.n, data + int64(f.CompressedSize64)}) //nolint:gosec // as above
		}
	}
	if other != nil {
		// What the reader says of the last entries comes after them.
		if _, _, err := other.next(); err == nil {
			return &corrupt{errors.New("the reader gives more entries than the directory")}
		} else if !errors.Is(err, io.EOF) {
			return err
		}
	}
	slices.SortFunc(gaps, byStart)
	return gapMembers(ctx, z.s, gaps, fn)
}
