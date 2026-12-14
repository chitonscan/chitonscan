package pipeline

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
)

// Where a ZIP's parts lie. archive/zip reads the directory but does not say where each entry's local header is, nor
// where the directory itself is, and both are needed to find the bytes that belong to neither.

// span is the bytes from from up to to.
type span struct{ from, to int64 }

const (
	sigLocal      = "PK\x03\x04"
	sigCentral    = "PK\x01\x02"
	sigEnd        = "PK\x05\x06"
	sigEnd64      = "PK\x06\x06"
	sigLocator    = "PK\x06\x07"
	sigDescriptor = "PK\x07\x08"
	endBytes      = 22
	centralBytes  = 46
	localBytes    = 30
	locatorBytes  = 20
	end64Bytes    = 56
	endSearch     = 65 << 10 // where archive/zip looks for the end record
)

var errLayout = errors.New("the directory is not where the end record says")

func bytesAt(r io.ReaderAt, off, n int64) ([]byte, error) {
	b := make([]byte, n)
	if _, err := r.ReadAt(b, off); err != nil && (!errors.Is(err, io.EOF) || n == 0) {
		return nil, err
	}
	return b, nil
}

// zipDirectory gives the offset of each of the entries' local headers, in the directory's order, and the spans the
// directory and its end records take. It finds them as archive/zip does, which has already read them.
func zipDirectory(r io.ReaderAt, size int64, entries int) (headers []int64, directory []span, err error) {
	le := binary.LittleEndian
	n := min(size, endSearch)
	if n < endBytes {
		return nil, nil, &corrupt{errLayout}
	}
	tail, err := bytesAt(r, size-n, n)
	if err != nil {
		return nil, nil, err
	}
	i := len(tail) - endBytes
	for ; i >= 0; i-- {
		if string(tail[i:i+4]) == sigEnd && i+endBytes+int(le.Uint16(tail[i+20:])) <= len(tail) {
			break
		}
	}
	if i < 0 {
		return nil, nil, &corrupt{errLayout}
	}
	end := size - n + int64(i)
	directory = []span{{end, end + endBytes + int64(le.Uint16(tail[i+20:]))}}
	records := le.Uint16(tail[i+10:])
	dirSize, dirOffset := int64(le.Uint32(tail[i+12:])), int64(le.Uint32(tail[i+16:]))

	dirEnd := end
	if records == 0xffff || dirSize == 0xffff || dirOffset == 0xffffffff { // as archive/zip decides
		if at := end - locatorBytes; at >= 0 {
			loc, err := bytesAt(r, at, locatorBytes)
			if err != nil {
				return nil, nil, err
			}
			if string(loc[:4]) == sigLocator {
				p := int64(le.Uint64(loc[8:])) //nolint:gosec // checked next
				if p < 0 || p > size-end64Bytes {
					return nil, nil, &corrupt{errLayout}
				}
				rec, err := bytesAt(r, p, end64Bytes)
				if err != nil {
					return nil, nil, err
				}
				if string(rec[:4]) != sigEnd64 {
					return nil, nil, &corrupt{errLayout}
				}
				length := 12 + int64(le.Uint64(rec[4:]))                                    //nolint:gosec // bounded next
				dirSize, dirOffset = int64(le.Uint64(rec[40:])), int64(le.Uint64(rec[48:])) //nolint:gosec // checked below
				dirEnd = p
				directory = append(directory, span{p, p + min(max(length, end64Bytes), at-p)}, span{at, end})
			}
		}
	}

	base := dirEnd - dirSize - dirOffset
	if base > 0 && dirOffset >= 0 && dirOffset <= size-centralBytes {
		// archive/zip takes the directory to be at its stated offset when a record is there.
		b, err := bytesAt(r, dirOffset, 4)
		if err != nil {
			return nil, nil, err
		}
		if string(b) == sigCentral {
			base = 0
		}
	}
	start := base + dirOffset
	at := start
	for range entries {
		if at < 0 || at > size-centralBytes {
			return nil, nil, &corrupt{errLayout}
		}
		rec, err := bytesAt(r, at, centralBytes)
		if err != nil {
			return nil, nil, err
		}
		if string(rec[:4]) != sigCentral {
			return nil, nil, &corrupt{errLayout}
		}
		name, extra, comment := int64(le.Uint16(rec[28:])), int64(le.Uint16(rec[30:])), int64(le.Uint16(rec[32:]))
		header := int64(le.Uint32(rec[42:]))
		if header == 0xffffffff {
			b, err := bytesAt(r, at+centralBytes+name, extra)
			if err != nil {
				return nil, nil, err
			}
			header = zip64Offset(b, le.Uint32(rec[24:]) == 0xffffffff, le.Uint32(rec[20:]) == 0xffffffff, header)
		}
		headers = append(headers, base+header)
		at += centralBytes + name + extra + comment
	}
	return headers, append(directory, span{start, at}), nil
}

// zip64Offset reads the header's offset from a record's ZIP64 extra field, which holds the values that did not fit, the
// sizes first.
func zip64Offset(extra []byte, size, compressed bool, otherwise int64) int64 {
	le := binary.LittleEndian
	for len(extra) >= 4 {
		id, n := le.Uint16(extra), int(le.Uint16(extra[2:]))
		extra = extra[4:]
		if n > len(extra) {
			break
		}
		if id == 1 {
			field := extra[:n]
			for _, taken := range []bool{size, compressed} {
				if taken && len(field) >= 8 {
					field = field[8:]
				}
			}
			if len(field) >= 8 {
				return int64(le.Uint64(field)) //nolint:gosec // checked against the size by the caller
			}
		}
		extra = extra[n:]
	}
	return otherwise
}

// entrySpan is what an entry takes: its local header, its compressed data and, where it has one, the data descriptor
// after it, which counts only when it says what the directory says, so that nothing else can lie in it.
func entrySpan(r io.ReaderAt, size, header int64, f *zip.File) (span, error) {
	le := binary.LittleEndian
	data, err := f.DataOffset()
	if err != nil {
		return span{}, err
	}
	if header < 0 || header > size-localBytes {
		return span{}, &corrupt{errLayout}
	}
	local, err := bytesAt(r, header, localBytes)
	if err != nil {
		return span{}, err
	}
	if string(local[:4]) != sigLocal ||
		header+localBytes+int64(le.Uint16(local[26:]))+int64(le.Uint16(local[28:])) != data {
		return span{}, &corrupt{errLayout}
	}
	if data < 0 || data > size || f.CompressedSize64 > uint64(size-data) { //nolint:gosec // not negative
		return span{}, &corrupt{errors.New("an entry runs past the end")}
	}
	s := span{header, data + int64(f.CompressedSize64)} //nolint:gosec // no more than the size
	if f.Flags&8 == 0 {
		return s, nil
	}
	after, err := bytesAt(r, s.to, min(24, size-s.to))
	if err != nil && s.to < size {
		return span{}, err
	}
	// With or without its signature, with sizes of four bytes or eight.
	for _, signed := range []bool{true, false} {
		for _, wide := range []bool{true, false} {
			var d []byte
			if signed {
				d = append(d, sigDescriptor...)
			}
			d = le.AppendUint32(d, f.CRC32)
			for _, n := range []uint64{f.CompressedSize64, f.UncompressedSize64} {
				if wide {
					d = le.AppendUint64(d, n)
				} else {
					d = le.AppendUint32(d, uint32(n)) //nolint:gosec // compared, not used
				}
			}
			if bytes.HasPrefix(after, d) {
				s.to += int64(len(d))
				return s, nil
			}
		}
	}
	return s, nil
}
