package pipeline

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/chitonscan/chitonscan/internal/engine"
	"github.com/chitonscan/chitonscan/internal/inspect"
	"github.com/chitonscan/chitonscan/internal/queue"
)

// class is what a reply from clamd means.
type class int

const (
	classClean class = iota
	classMarker
	classBlocklist
	classEncrypted
	classLimit
	classBroken
	classPUA
	classMalware
)

// classify reads a reply.
func classify(r engine.Reply) class {
	s := r.Signature
	switch {
	case r.Clean:
		return classClean
	case strings.HasPrefix(s, "ChitonScan.BlocklistVersion."):
		return classMarker
	case strings.HasPrefix(s, blocklistPrefix) && strings.HasSuffix(s, ".UNOFFICIAL"):
		return classBlocklist
	case strings.HasPrefix(s, "Heuristics.Encrypted."):
		return classEncrypted
	case strings.HasPrefix(s, "Heuristics.Limits.Exceeded"):
		return classLimit
	case strings.HasPrefix(s, "Heuristics.Broken."):
		return classBroken
	case strings.HasPrefix(s, "PUA."):
		return classPUA
	}
	return classMalware
}

// containers are the types, and what is built on them, that may hold content clamd could not look at. A PUA match can
// hide that it could not, so on one of these it is not enough.
var containers = []string{
	"zip", "sevenzip", "rar", "tar", "gzip", "bzip2", "xz", "zstd", "lzma", "zlib", "cab", "cpio", "deb", "rpm", "xar",
	"iso", "udf", "vmdk", "vhd", "vhdx", "squashfs", "dmg", "ole", "msi", "doc", "xls", "ppt", "outlook", "eml", "mht",
	"pdf", "pe", "elf", "macho", "chm", "one", "crx",
}

// isContainer reports that typ may hold other content. A type nothing names may.
func isContainer(typ string) bool {
	return typ == "" || slices.ContainsFunc(containers, func(c string) bool { return inspect.IsA(typ, c) })
}

// whole decides a scan of an artefact of type typ that clamd was given in one piece. No type can be walked yet.
func whole(reply engine.Reply, typ string, hasPassword bool) PartResult {
	var r PartResult
	switch classify(reply) {
	case classClean, classMarker:
	case classBlocklist:
		r.add(strings.TrimSuffix(reply.Signature, ".UNOFFICIAL"), KindMalware)
	case classEncrypted:
		if hasPassword {
			r.reject(ReasonUnopenable, "encrypted, and cannot be opened with the password")
		} else {
			r.reject(ReasonEncryptedNoPassword, "")
		}
	case classLimit:
		r.reject(ReasonEngineLimit, reply.Signature)
	case classPUA:
		r.add(reply.Signature, KindPUA)
		if isContainer(typ) {
			r.reject(ReasonEngineLimit, "pua")
		}
	case classBroken, classMalware:
		// clamd is not set to report broken files, and only a later chunk's report of one is discarded.
		r.add(reply.Signature, KindMalware)
	}
	return r
}

// Scan gives the artefact to clamd and says what its reply means: the single part result of a whole scan. emit is for
// the parts of chunked and walked scans, which are not built yet.
func (p *Pipeline) Scan(ctx context.Context, a Artefact, _ func(queue.Part) error) (*PartResult, error) {
	body, err := a.Reader.Open(ctx)
	if err != nil {
		return nil, fmt.Errorf("pipeline: opening the artefact: %w", err)
	}
	defer func() { _ = body.Close() }()
	reply, err := p.engine.Scan(ctx, body)
	var r PartResult
	switch {
	case errors.Is(err, engine.ErrSizeLimit):
		r.reject(ReasonEngineLimit, "larger than clamd accepts")
	case err != nil:
		return nil, fmt.Errorf("pipeline: scan: %w", err)
	default:
		r = whole(reply, a.Type, a.HasPassword)
	}
	r.Detail.SignatureVersion = a.SignatureVersion
	return &r, nil
}

// errNoParts is Part's error until chunked and walked scans are built: nothing emits a part before then.
var errNoParts = errors.New("pipeline: parts come with chunked and walked scans")

// Part scans one part of a chunked or walked scan. Nothing makes parts yet.
func (p *Pipeline) Part(_ context.Context, _ Artefact, _ queue.Part) (PartResult, error) {
	return PartResult{}, errNoParts
}
