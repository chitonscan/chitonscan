package pipeline

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/inspect"
)

// policySignature is the finding for an executable above scan.exec_max_bytes under the flag policy.
const policySignature = "ChitonScan.Policy.LargeExecutable"

// blocklistPrefix starts the name of a finding from an administrators' list.
const blocklistPrefix = "Blocklist."

// executables are the executable and installer types that scan.exec_policy applies to.
var executables = []string{"pe", "elf", "macho", "msi", "deb", "rpm", "dmg", "apk"}

// unscannable are the types that clamd does not open and nothing walks, so that a scan of one would not look inside
// it.
var unscannable = []string{"rpm", "rar", inspect.DiskAPFS, inspect.DiskXFS, inspect.DiskBtrfs, inspect.DiskLUKS,
	inspect.DiskBitLocker, inspect.DiskLVM, inspect.DiskVMDKZ}

// walkedOnly are the types that only the walker looks inside: an entry of one that was not walked is rejected.
var walkedOnly = []string{"iso", "udf", "vmdk", "vhd", "vhdx", "gpt", "mbr", "fat", "ext", "ntfs", "hfs", "msi"}

// Prepared is what the checks before a scan found.
type Prepared struct {
	// Type is the agreed type, empty when no method names one; Magic, Model and Embedded are each method's answer.
	Type, Magic, Model, Embedded string
	// Found is to be kept whether or not the scan is decided.
	Found PartResult
	// Decided says that Found decides the scan, and nothing is to be scanned.
	Decided bool
	// Split is to be recorded for an archive at or below the file limit that is to be walked.
	Split *Split
}

// Prepare runs the checks that come before a scan: the type, the whole-file hashes, the archive bomb check, the
// executable policy, whether the artefact can be scanned at all, and whether an archive is to be walked.
func (p *Pipeline) Prepare(ctx context.Context, a Artefact) (Prepared, error) {
	s := p.settings()
	size := a.Reader.Size()

	d, err := p.detect(ctx, a.Reader, int64(s.ScanEmbeddedMaxBytes))
	if err != nil {
		return Prepared{}, err
	}
	out := Prepared{Type: d.Type, Magic: d.Magic, Model: d.Model, Embedded: d.Embedded}
	found := &out.Found
	found.Detail = Detail{Caution: d.Reasons, EmbeddedSkipped: d.EmbeddedSkipped, SignatureVersion: a.SignatureVersion}

	// Btrfs's mark lies past what the inspector is given to name the type by.
	if size >= inspect.DiskMarksSize {
		head, err := readRange(ctx, a.Reader, 0, inspect.DiskMarksSize)
		if err != nil {
			return Prepared{}, err
		}
		if inspect.Disk(head) == inspect.DiskBtrfs {
			d.Type, out.Type = inspect.DiskBtrfs, inspect.DiskBtrfs
		}
	}

	reason, text := route(d.Type, size, int64(s.ScanMaxFileBytes))

	large := size > int64(s.ScanMaxFileBytes)
	chunked := reason == "" && large && chunkable(d.Type)
	if chunked && (d.Type == "" || slices.Contains(d.Reasons, inspect.ReasonTypeDisagreement)) {
		found.Detail.Caution = append(slices.Clone(d.Reasons), ReasonChunkedUnidentified)
	}

	kind, walked := walkKind(d.Type), false
	if reason != "" {
		kind = ""
	}
	// clamd checks the hashes of what it is given whole; for anything else they are checked here. Whether an archive at
	// or below the limit is walked is not known until it has been looked into, after this.
	if reason != "" || chunked || (kind != "" && large) {
		p.engineHash(found, size, a.Hashes)
	}
	if list, ok := p.hashes.Blocklist(size, a.Hashes.SHA256); ok {
		found.add(blocklistPrefix+list, KindMalware)
	}
	if found.Infected {
		out.Decided = true
		return out, nil
	}

	if kind != "" {
		walked, err = p.checkArchive(ctx, kind, a.Reader, s, a.Password, large)
		if rej := rejected(err); rej != nil {
			found.reject(rej.reason, rej.text)
			out.Decided = true
			return out, nil
		}
		if err != nil {
			return Prepared{}, fmt.Errorf("pipeline: checking the archive: %w", err)
		}
		if walked && !large {
			out.Split = splitOf(s)
			p.engineHash(found, size, a.Hashes)
			if found.Infected {
				out.Decided = true
				return out, nil
			}
		}
	}

	if size > int64(s.ScanExecMaxBytes) && slices.Contains(executables, d.Type) {
		switch s.ScanExecPolicy {
		case config.ExecFlag:
			found.add(policySignature, KindPolicy)
		case config.ExecReject:
			found.reject(ReasonExecutableTooLarge, "")
			out.Decided = true
			return out, nil
		}
	}

	if reason != "" {
		found.reject(reason, text)
		out.Decided = true
	}
	return out, nil
}

// engineHash records a match of the artefact in the engine's hash signatures.
func (p *Pipeline) engineHash(found *PartResult, size int64, h Hashes) {
	signature, pua, ok := p.hashes.Engine(size, h)
	switch {
	case !ok:
	case pua:
		found.add(signature, KindPUA)
	default:
		found.add(signature, KindMalware)
	}
}

// route says why an artefact of this type and size cannot be scanned; "" when it can be, whole or in chunks.
func route(typ string, size, maxFile int64) (reason, text string) {
	switch {
	case slices.Contains(unscannable, typ):
		return ReasonUnsupportedFormat, typ
	case size > maxFile && isOneOf(typ, unchunkable):
		return ReasonEngineLimit, "above scan.max_file_bytes, and cannot be scanned in chunks"
	case size > maxFile && !chunkable(typ) && walkKind(typ) == "":
		return ReasonEngineLimit, "above scan.max_file_bytes, which needs walking it"
	}
	return "", ""
}

// detect asks the inspector for the type, giving it the two ends of the artefact and, for one small enough to be
// searched, all of it.
func (p *Pipeline) detect(ctx context.Context, r Reader, embeddedMax int64) (inspect.Detection, error) {
	size := r.Size()
	in := inspect.DetectInput{Size: size, EmbeddedMax: embeddedMax}
	var err error
	if in.Head, err = readRange(ctx, r, 0, min(size, inspect.EndsSize)); err != nil {
		return inspect.Detection{}, err
	}
	in.Tail = in.Head
	if size > inspect.EndsSize {
		if in.Tail, err = readRange(ctx, r, size-inspect.EndsSize, inspect.EndsSize); err != nil {
			return inspect.Detection{}, err
		}
	}
	if size <= embeddedMax {
		stream, err := r.Open(ctx)
		if err != nil {
			return inspect.Detection{}, fmt.Errorf("pipeline: opening the artefact: %w", err)
		}
		defer func() { _ = stream.Close() }()
		in.Stream = stream
	}
	d, err := p.inspector.Detect(ctx, in)
	if err != nil {
		return inspect.Detection{}, fmt.Errorf("pipeline: type detection: %w", err)
	}
	return d, nil
}

// readRange reads the n bytes at off. The result is not nil, even when n is 0.
func readRange(ctx context.Context, r Reader, off, n int64) ([]byte, error) {
	b := make([]byte, n)
	if n == 0 {
		return b, nil
	}
	body, err := r.OpenRange(ctx, off, n)
	if err != nil {
		return nil, fmt.Errorf("pipeline: opening a range of the artefact: %w", err)
	}
	defer func() { _ = body.Close() }()
	if _, err := io.ReadFull(body, b); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF // the artefact is shorter than it was said to be
		}
		return nil, fmt.Errorf("pipeline: reading a range of the artefact: %w", err)
	}
	return b, nil
}
