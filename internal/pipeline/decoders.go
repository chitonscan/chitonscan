package pipeline

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz/lzma"
)

// overMemory reports that a decoder refused a stream for the memory it needs.
func overMemory(err error) bool {
	return errors.As(err, new(*lzma.ErrDictSize)) || errors.Is(err, zstd.ErrWindowSizeExceeded) ||
		errors.Is(err, zstd.ErrDecoderSizeExceeded)
}

// skippedName stands in a path for a Zstandard stream's skippable frames.
const skippedName = "skippable frames, outside any entry"

// skippedMember gives what the decoder passes over in the Zstandard stream in r: the content of its skippable frames,
// joined, as a gap. The stream is read again for it, once it is known to decode.
func skippedMember(ctx context.Context, r Reader, fn func(member) error) error {
	body, err := r.Open(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = body.Close() }()
	s := &source{r: body}
	return unsized(content{&skippable{r: bufio.NewReader(s)}, s}, skippedName, fn)
}

// errShape is a stream whose structure cannot be followed.
var errShape = errors.New("pipeline: not the structure expected")

// follower passes a compressed stream to its decoder one piece of its structure at a time, so that what each header
// declares is judged before the decoder sees it. next looks at the header at the front of r and says how many bytes,
// the header among them, are to be passed on as they are; io.EOF says there is nothing more to follow. A stream that
// cannot be followed is not passed on: what it declares after that could not be judged.
type follower struct {
	r    *bufio.Reader
	next func(*bufio.Reader) (int64, error)
	pass int64
}

func (f *follower) Read(p []byte) (int, error) {
	for f.pass == 0 {
		n, err := f.next(f.r)
		if errors.Is(err, io.EOF) {
			return f.r.Read(p) // the end, or a few bytes too many, which the decoder judges
		}
		if err != nil {
			return 0, err
		}
		f.pass = n
	}
	n, err := f.r.Read(p[:min(int64(len(p)), f.pass)])
	f.pass -= int64(n)
	return n, err
}

// The kinds of piece a Zstandard stream is made of.
const (
	zstdFrame = iota // a frame's header
	zstdBlock
	zstdSkippable
	zstdChecksum
)

// zstdPieces reads the structure of a Zstandard stream.
type zstdPieces struct {
	inFrame, checksum, last bool
	header                  zstd.Header
}

// next looks at the piece at the front of r and gives its kind and length, without taking it.
func (z *zstdPieces) next(r *bufio.Reader) (kind int, n int64, err error) {
	switch {
	case z.inFrame && z.last && z.checksum:
		z.inFrame = false
		return zstdChecksum, 4, nil
	case z.inFrame && z.last:
		z.inFrame = false
	}
	if z.inFrame {
		// Three bytes give a block's size, and say whether it is the last.
		b, err := r.Peek(3)
		if err != nil {
			return 0, 0, noEOF(err)
		}
		v := int64(b[0]) | int64(b[1])<<8 | int64(b[2])<<16
		z.last = v&1 != 0
		size := v >> 3
		if v>>1&3 == 1 { // a run of one byte, which is all that is stored of it
			size = 1
		}
		return zstdBlock, 3 + size, nil
	}
	head, err := r.Peek(zstd.HeaderMaxSize)
	if len(head) == 0 {
		return 0, 0, err
	}
	if err := z.header.Decode(head); err != nil {
		return 0, 0, fmt.Errorf("pipeline: a zstandard frame: %w", err)
	}
	if z.header.Skippable {
		return zstdSkippable, int64(z.header.HeaderSize) + int64(z.header.SkippableSize), nil
	}
	z.inFrame, z.last, z.checksum = true, false, z.header.HasCheckSum
	return zstdFrame, int64(z.header.HeaderSize), nil
}

// followZstd passes a Zstandard stream on, charging each frame's window, and rejects one that needs a dictionary.
func followZstd(in io.Reader, share *stream) io.Reader {
	z := &zstdPieces{}
	return &follower{r: bufio.NewReader(in), next: func(r *bufio.Reader) (int64, error) {
		kind, n, err := z.next(r)
		if err != nil || kind != zstdFrame {
			return n, err
		}
		h := z.header
		if h.DictionaryID != 0 {
			return 0, &rejection{ReasonUnsupportedFormat, "zstd dictionary"}
		}
		window := h.WindowSize
		if h.SingleSegment { // the whole content is the window
			window = h.FrameContentSize
		}
		return n, share.need(int64(min(window, 1<<62))) //nolint:gosec // bounded
	}}
}

// The XZ format: what surrounds the LZMA2 chunks of each block.
const (
	xzMagic  = "\xfd7zXZ\x00"
	xzHeader = 12
	xzFooter = 12
	xzLZMA2  = 0x21
)

// What comes next in an XZ stream.
const (
	xzStart   = iota // a stream's header, or the padding before one
	xzBlock          // a block's header, or the index
	xzChunk          // an LZMA2 chunk of a block
	xzRecords        // the index's records
)

type xzPieces struct {
	state   int
	check   int64 // bytes of each block's check
	data    int64 // bytes of the block's chunks, for its padding
	records int64 // numbers of the index still to pass
	index   int64 // bytes of the index, for its padding
}

// next gives the length of the piece at the front of r, charging share for the dictionary a block declares.
func (x *xzPieces) next(r *bufio.Reader, share *stream) (int64, error) {
	switch x.state {
	case xzStart:
		b, err := r.Peek(4)
		if err != nil {
			return 0, err
		}
		if string(b) == "\x00\x00\x00\x00" {
			return 4, nil // stream padding
		}
		h, err := r.Peek(xzHeader)
		if err != nil || string(h[:6]) != xzMagic {
			return 0, errShape
		}
		switch h[7] & 0x0f {
		case 0:
			x.check = 0
		case 1:
			x.check = 4
		case 4:
			x.check = 8
		case 10:
			x.check = 32
		default:
			return 0, errShape
		}
		x.state = xzBlock
		return xzHeader, nil
	case xzBlock:
		return x.block(r, share)
	case xzChunk:
		return x.chunk(r)
	}
	// The index: two numbers a block, then padding, a checksum and the stream's footer.
	if x.records == 0 {
		x.state = xzStart
		return (4-x.index%4)%4 + 4 + xzFooter, nil
	}
	x.records--
	n, _, err := uvarint(r, 0)
	x.index += int64(n)
	return int64(n), err
}

func (x *xzPieces) block(r *bufio.Reader, share *stream) (int64, error) {
	first, err := r.Peek(1)
	if err != nil {
		return 0, noEOF(err)
	}
	if first[0] == 0 { // the index, which starts with how many blocks there were
		n, count, err := uvarint(r, 1)
		if err != nil || count > 1<<40 {
			return 0, errShape
		}
		x.state, x.records, x.index = xzRecords, 2*int64(count), int64(1+n) //nolint:gosec // bounded
		return x.index, nil
	}
	size := (int(first[0]) + 1) * 4
	h, err := r.Peek(size)
	if err != nil {
		return 0, noEOF(err)
	}
	// Only a header that is whole is judged: a broken one is the decoder's to report.
	if crc32.ChecksumIEEE(h[:size-4]) != binary.LittleEndian.Uint32(h[size-4:]) {
		return 0, errShape
	}
	flags, rest := h[1], h[2:size-4]
	for _, present := range []byte{0x40, 0x80} { // the sizes, which are optional
		if flags&present != 0 {
			_, n := binary.Uvarint(rest)
			if n <= 0 {
				return 0, errShape
			}
			rest = rest[n:]
		}
	}
	id, n := binary.Uvarint(rest)
	if n <= 0 {
		return 0, errShape
	}
	if flags&3 != 0 || id != xzLZMA2 {
		return 0, &rejection{ReasonUnsupportedFormat, "xz filter"}
	}
	if len(rest) < n+2 || rest[n] != 1 || rest[n+1] > 40 {
		return 0, errShape
	}
	p := int(rest[n+1])
	dictionary := int64(1<<32 - 1)
	if p < 40 {
		dictionary = int64(2|p&1) << (p/2 + 11)
	}
	x.state, x.data = xzChunk, 0
	return int64(size), share.need(dictionary)
}

func (x *xzPieces) chunk(r *bufio.Reader) (int64, error) {
	c, err := r.Peek(1)
	if err != nil {
		return 0, noEOF(err)
	}
	var n int64
	switch {
	case c[0] == 0: // the end of the block: its padding and check follow
		x.data++
		x.state = xzBlock
		return 1 + (4-x.data%4)%4 + x.check, nil
	case c[0] == 1 || c[0] == 2: // stored as it is
		h, err := r.Peek(3)
		if err != nil {
			return 0, noEOF(err)
		}
		n = 3 + int64(binary.BigEndian.Uint16(h[1:])) + 1
	case c[0] >= 0x80:
		h, err := r.Peek(5)
		if err != nil {
			return 0, noEOF(err)
		}
		n = 5 + int64(binary.BigEndian.Uint16(h[3:])) + 1
		if c[0] >= 0xc0 {
			n++ // new properties
		}
	default:
		return 0, errShape
	}
	x.data += n
	return n, nil
}

// uvarint reads the number that follows skip bytes at the front of r, without taking it, and says how long it is.
func uvarint(r *bufio.Reader, skip int) (int, uint64, error) {
	b, err := r.Peek(skip + binary.MaxVarintLen64)
	if len(b) <= skip {
		return 0, 0, noEOF(err)
	}
	v, n := binary.Uvarint(b[skip:])
	if n <= 0 {
		return 0, 0, errShape
	}
	return n, v, nil
}

// followXZ passes an XZ stream on, charging each block's dictionary, and rejects one with filters that are not read.
func followXZ(in io.Reader, share *stream) io.Reader {
	x := &xzPieces{state: xzStart}
	return &follower{r: bufio.NewReader(in), next: func(r *bufio.Reader) (int64, error) { return x.next(r, share) }}
}

// skippable reads the content of the skippable frames of a Zstandard stream, stepping over the other frames.
type skippable struct {
	r      *bufio.Reader
	pieces zstdPieces
	left   int64 // of the skippable frame being read
}

func (s *skippable) Read(p []byte) (int, error) {
	for s.left == 0 {
		kind, n, err := s.pieces.next(s.r)
		if err != nil {
			return 0, err
		}
		if kind == zstdSkippable {
			// Past the frame's own header, its content is what is given.
			s.left = int64(s.pieces.header.SkippableSize)
			n -= s.left
		}
		if _, err := s.r.Discard(int(n)); err != nil {
			return 0, noEOF(err)
		}
	}
	n, err := s.r.Read(p[:min(int64(len(p)), s.left)])
	s.left -= int64(n)
	switch {
	case errors.Is(err, io.EOF) && s.left > 0:
		err = io.ErrUnexpectedEOF
	case errors.Is(err, io.EOF):
		err = nil
	}
	return n, err
}

// noEOF makes an end met inside a frame a failure, not the end of the stream.
func noEOF(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}
