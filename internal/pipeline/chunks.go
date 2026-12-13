package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/chitonscan/chitonscan/internal/engine"
	"github.com/chitonscan/chitonscan/internal/inspect"
	"github.com/chitonscan/chitonscan/internal/queue"
)

// ReasonChunkedUnidentified is the caution reason for a file scanned in chunks whose type no method names, or on which
// they disagree.
const ReasonChunkedUnidentified = "chunked_unidentified"

// walked are the types, and what is built on them, that are read by walking their entries and are not chunked.
var walked = []string{"zip", "sevenzip", "rar", "tar", "gzip", "bzip2", "xz", "zstd", "iso", "udf", "vmdk", "vhd",
	"vhdx", "msi"}

// unchunkable are the archive formats that nothing walks. Past the first chunk clamd would match only their compressed
// bytes, so above the limit they are not scanned.
var unchunkable = []string{"cab", "cpio", "xar", "dmg", "squashfs", "lzma", "zlib"}

func isOneOf(typ string, kinds []string) bool {
	return slices.ContainsFunc(kinds, func(k string) bool { return inspect.IsA(typ, k) })
}

// chunkable reports that an artefact of this type above the file limit is scanned in chunks.
func chunkable(typ string) bool { return !isOneOf(typ, walked) && !isOneOf(typ, unchunkable) }

// Split is how an artefact is cut into chunks, as the job record keeps it, so that a retry cuts the same bytes.
type Split struct {
	Stride  int64 `json:"stride"`
	Overlap int64 `json:"overlap"`
}

// chunk is what a part that is a chunk covers: a range of the artefact.
type chunk struct {
	Offset int64 `json:"offset"`
	Length int64 `json:"length"`
}

// Split is the split to record for an artefact that will be chunked, from the settings in force; nil for one scanned
// whole or walked.
func (p *Pipeline) Split(a Artefact) *Split {
	s := p.settings()
	if a.Reader.Size() <= int64(s.ScanMaxFileBytes) || !chunkable(a.Type) {
		return nil
	}
	return &Split{Stride: int64(s.ScanChunkSize), Overlap: int64(s.ScanChunkOverlap)}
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

// emitChunks queues a part for each chunk of the artefact, in order.
func emitChunks(a Artefact, emit func(queue.Part) error) error {
	all, err := chunks(a.Reader.Size(), *a.Split)
	if err != nil {
		return err
	}
	for n, c := range all {
		payload, err := json.Marshal(c)
		if err != nil {
			return fmt.Errorf("pipeline: chunk: %w", err)
		}
		if err := emit(queue.Part{N: n, Payload: payload}); err != nil {
			return fmt.Errorf("pipeline: queueing chunk %d: %w", n, err)
		}
	}
	return nil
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

// Part scans one part of a chunked scan. Walked scans, whose parts are bundles, are not built yet.
func (p *Pipeline) Part(ctx context.Context, a Artefact, part queue.Part) (PartResult, error) {
	if part.SHA256 != "" {
		return PartResult{}, errors.New("pipeline: bundles come with walked scans")
	}
	var c chunk
	if err := json.Unmarshal(part.Payload, &c); err != nil {
		return PartResult{}, fmt.Errorf("pipeline: part %d: %w", part.N, err)
	}
	if c.Offset < 0 || c.Length <= 0 || c.Offset > a.Reader.Size()-c.Length {
		return PartResult{}, fmt.Errorf("pipeline: part %d covers %d bytes at %d of %d", part.N, c.Length, c.Offset,
			a.Reader.Size())
	}
	body, err := a.Reader.OpenRange(ctx, c.Offset, c.Length)
	if err != nil {
		return PartResult{}, fmt.Errorf("pipeline: opening a chunk of the artefact: %w", err)
	}
	defer func() { _ = body.Close() }()
	reply, err := p.engine.Scan(ctx, &exact{r: body, left: c.Length})
	var r PartResult
	switch {
	case errors.Is(err, engine.ErrSizeLimit):
		r.reject(ReasonEngineLimit, "larger than clamd accepts")
	case err != nil:
		return PartResult{}, fmt.Errorf("pipeline: scan: %w", err)
	case c.Offset > 0 && classify(reply) == classBroken:
		// A later chunk starts in the middle of the file, so clamd finding it broken says nothing.
		r.Detail.Discarded = []string{reply.Signature}
	default:
		r = whole(reply, a.Type, a.HasPassword)
	}
	for i := range r.Detail.Findings {
		r.Detail.Findings[i].Location = []string{fmt.Sprintf("bytes=%d-%d", c.Offset, c.Offset+c.Length-1)}
	}
	r.Detail.SignatureVersion = a.SignatureVersion
	return r, nil
}
