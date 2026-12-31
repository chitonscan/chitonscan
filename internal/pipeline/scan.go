package pipeline

import (
	"context"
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
	"iso", "udf", "vmdk", "vhd", "vhdx", "gpt", "mbr", "fat", "ext", "ntfs", "hfs", "apfs", "xfs", "btrfs", "luks",
	"bitlocker", "lvm", "vmdkz", "squashfs", "dmg", "ole", "msi", "doc", "xls", "ppt", "outlook", "eml", "mht",
	"pdf", "pe", "elf", "macho", "chm", "one", "crx",
}

// isContainer reports that typ may hold other content. A type nothing names may.
func isContainer(typ string) bool {
	return typ == "" || slices.ContainsFunc(containers, func(c string) bool { return inspect.IsA(typ, c) })
}

// whole decides what clamd's reply means where the worker has nothing more to try: an artefact of type typ, or a chunk
// or bundle.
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

// Scanned is what Scan did.
type Scanned struct {
	// Single is a whole scan's, which decides the scan by itself. Otherwise parts were emitted, and the walk is over.
	Single bool
	// Walk is set when a whole scan's reply says clamd could not look at all of an archive the worker can walk: it is to
	// be recorded as the split, and Scan called again with it. Result then holds only what is kept beside the walk.
	Walk *Split
	// NeedsPassword is set when a walk of an interactive scan with no password met an encrypted entry: it stopped, with
	// the parts it had emitted. The scan waits, and Scan is called again, walking from the start, once there is a
	// password. Result is then empty.
	NeedsPassword bool
	// Result is the whole scan's, or what the walk itself found.
	Result PartResult
}

// ended is what a walk ended with, as Scan gives it. A walk that stopped at an encrypted entry, in an artefact that may
// wait for a password, is not a rejection: malware found before the entry still decides the scan, as it does over a
// rejection.
func ended(a Artefact, r PartResult, err error) (Scanned, error) {
	a.Corrected.mark(&r)
	if err == nil && a.mayWait() && r.Rejected && r.Reason == ReasonEncryptedNoPassword && !r.Infected {
		return Scanned{NeedsPassword: true}, nil
	}
	return Scanned{Result: r}, err
}

// Scan scans the artefact. One with no split is given to clamd whole. One with a split is walked, when its type is
// walked, and otherwise cut into chunks; the parts go to emit.
func (p *Pipeline) Scan(ctx context.Context, a Artefact, emit func(queue.Part) error) (Scanned, error) {
	if a.Split != nil {
		kind := walkKind(a.Type)
		switch {
		case isDisk(kind):
			// Scanned in chunks as well as walked, since what no partition or file covers cannot be told apart.
			n, err := emitChunks(a, true, emit)
			if err != nil {
				return Scanned{}, err
			}
			r, err := p.walkAfter(ctx, a, kind, n, emit)
			return ended(a, r, err)
		case kind != "":
			r, err := p.walk(ctx, a, kind, emit)
			return ended(a, r, err)
		}
		n, err := emitChunks(a, false, emit)
		if err != nil || !isProgram(a.Type) {
			return Scanned{}, err
		}
		r, err := p.walkAppended(ctx, a, n, emit)
		return ended(a, r, err)
	}
	body, err := a.Reader.Open(ctx)
	if err != nil {
		return Scanned{}, fmt.Errorf("pipeline: opening the artefact: %w", err)
	}
	defer func() { _ = body.Close() }()
	reply, refused, err := p.scan(ctx, body)
	if err != nil {
		return Scanned{}, err
	}
	out := Scanned{Single: true}
	switch k := classify(reply); {
	case refused != nil:
		out.Result = *refused
	// A corrected match may hide another file, so the archive is walked, as after a reply that says clamd could not
	// look at all of it.
	case walkKind(a.Type) != "" && (k == classEncrypted || k == classLimit || k == classPUA || a.Corrected.names(reply)):
		out = Scanned{Walk: splitOf(p.settings())}
		out.Walk.Scanned = true
		switch {
		case k == classPUA:
			out.Result.add(reply.Signature, KindPUA)
		case a.Corrected.names(reply):
			out.Result.Detail.Findings = whole(reply, "", false).Detail.Findings
		}
	default:
		out.Result = whole(reply, a.Type, len(a.Passwords) > 0)
	}
	a.Corrected.mark(&out.Result)
	out.Result.Detail.SignatureVersion = a.SignatureVersion
	return out, nil
}
