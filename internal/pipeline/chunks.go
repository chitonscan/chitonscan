package pipeline

import (
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/inspect"
	"github.com/chitonscan/chitonscan/internal/queue"
)

// ReasonChunkedUnidentified is the caution reason for a file scanned in chunks whose type no method names, or on which
// they disagree.
const ReasonChunkedUnidentified = "chunked_unidentified"

// walked are the types, and what is built on them, that are read by walking their entries and are not chunked.
var walked = []string{"zip", "sevenzip", "rar", "tar", "gzip", "bzip2", "xz", "zstd", "zlib", "cab", "cpio",
	"deb", "squashfs", "lzma", "xar", "iso", "udf", "vmdk", "vhd", "vhdx", "gpt", "mbr", "fat", "ext", "ntfs", "hfs",
	"msi"}

// unchunkable are the archive formats that nothing walks. Past the first chunk clamd would match only their compressed
// bytes, so above the limit they are not scanned.
var unchunkable = []string{"dmg"}

func isOneOf(typ string, kinds []string) bool {
	return slices.ContainsFunc(kinds, func(k string) bool { return inspect.IsA(typ, k) })
}

// chunkable reports that an artefact of this type above the file limit is scanned in chunks.
func chunkable(typ string) bool { return !isOneOf(typ, walked) && !isOneOf(typ, unchunkable) }

// Split is how an artefact is cut into parts, as the job record keeps it, so that a retry makes the same parts.
type Split struct {
	Stride  int64 `json:"stride"`
	Overlap int64 `json:"overlap"`
	// WalkAbove is archive.walk_above: an archive whose walk expands to no more is also given to clamd whole.
	WalkAbove int64 `json:"walkAbove,omitempty"`
	// Scanned says that a whole scan has given clamd the artefact already.
	Scanned bool `json:"scanned,omitempty"`
	// RAR are the offsets of the Rar! marks of a program with a RAR appended, which the inspector finds the archive at.
	RAR []int64 `json:"rar,omitempty"`
}

// chunk is a range of the artefact, or of a part of a walk's own.
type chunk struct{ Offset, Length int64 }

// Split is the split to record for an artefact above the file limit, which is cut into chunks, or walked; nil for any
// other. Prepare gives the split of an archive at or below the limit that is to be walked.
func (p *Pipeline) Split(a Artefact) *Split {
	s := p.settings()
	if a.Reader.Size() <= int64(s.ScanMaxFileBytes) || (!chunkable(a.Type) && walkKind(a.Type) == "") {
		return nil
	}
	return splitOf(s)
}

func splitOf(s config.Settings) *Split {
	return &Split{Stride: int64(s.ScanChunkSize), Overlap: int64(s.ScanChunkOverlap),
		WalkAbove: int64(s.ArchiveWalkAbove)}
}

// chunks are the ranges a split cuts size bytes into: chunk i starts at i strides and runs for a stride and the
// overlap, and the last is the first that reaches the end.
func chunks(size int64, s Split) ([]chunk, error) {
	if s.Stride <= 0 || s.Overlap < 0 {
		return nil, fmt.Errorf("pipeline: a split of stride %d and overlap %d", s.Stride, s.Overlap)
	}
	var out []chunk
	for off := int64(0); ; off += s.Stride {
		end := min(size, off+s.Stride+s.Overlap)
		out = append(out, chunk{Offset: off, Length: end - off})
		if end == size {
			return out, nil
		}
	}
}

// emitChunks queues a part for each chunk of the artefact, in order, and says how many there are. disk marks the chunks
// of a disk image or installer package that is walked too.
func emitChunks(a Artefact, disk bool, emit func(queue.Part) error) (int, error) {
	all, err := chunks(a.Reader.Size(), *a.Split)
	if err != nil {
		return 0, err
	}
	for n, c := range all {
		part := partPayload{Offset: c.Offset, Length: c.Length, Disk: disk, Nested: disk}
		if err := emitPart(emit, n, "", part); err != nil {
			return 0, err
		}
	}
	return len(all), nil
}

// exact is a range that must give all of its bytes: one that ends early has not been scanned, whatever clamd says of
// what it was sent.
type exact struct {
	r    io.Reader
	left int64
}

func (e *exact) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	e.left -= int64(n)
	if errors.Is(err, io.EOF) && e.left != 0 {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}
