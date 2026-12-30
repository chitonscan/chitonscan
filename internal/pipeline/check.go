package pipeline

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/inspect"
	"github.com/chitonscan/chitonscan/internal/obs"
)

// The check before an archive is queued: the bomb check and, for an archive clamd could be given whole, whether it
// holds anything that means a walk, in one pass.

// walkKind is how an artefact or entry of this type is walked; empty for one that is not.
func walkKind(typ string) string {
	for _, k := range []string{sigZIP, sigTAR, sigGZIP, sigBZIP2, sigXZ, sigZstd, sigZlib, sigSevenZip, sigCAB, sigCPIO,
		sigDEB, sigSquashFS, sigLZMA, sigXAR, sigMSI, sigISO, sigUDF, sigVMDK, sigVHD, sigVHDX, sigGPT, sigMBR, sigFAT,
		sigExt, sigNTFS, sigHFS, sigRAR} {
		if inspect.IsA(typ, k) {
			return k
		}
	}
	return ""
}

// errWalk ends the check: the archive is to be walked.
var errWalk = errors.New("pipeline: to be walked")

type checker struct {
	p     *Pipeline
	l     *limits
	above int64 // archive.walk_above
}

// checkArchive reports whether the archive of kind in r is to be walked. The error is a bomb, a corrupt archive or a
// failure. For one too large to be given whole (large), only the bomb check runs. A kind that only the walker opens,
// whether clamd does not or its entries could be looked at only by extracting them, is treated as one.
func (p *Pipeline) checkArchive(ctx context.Context, kind string, r Reader, s config.Settings, passwords []obs.Secret,
	large bool) (bool, error) {
	large = large || kind == sigZstd || kind == sigZlib || containerFormats[kind] != ""
	l := newLimits(s, r.Size())
	c := &checker{p: p, l: l, above: int64(s.ArchiveWalkAbove)}
	var err error
	switch {
	case kind == sigZIP:
		err = c.zip(ctx, r, large)
	case containerFormats[kind] != "" && kind != sigLZMA:
		err = c.listing(ctx, containerFormats[kind], r, passwords)
	default:
		// What a stream expands to is judged against the ratio from the first byte, as far as the probe.
		l.probe = int64(s.ArchiveBombProbe)
		if large {
			c.above = l.probe
		}
		each := func(m member) error { return c.member(ctx, m, 1) }
		if kind == sigLZMA {
			err = p.containerMembers(ctx, kind, r, l, passwords, false, each)
		} else {
			err = members(ctx, kind, r, l, each)
		}
	}
	switch {
	case errors.Is(err, errWalk):
		return true, nil
	case err != nil:
		return false, err
	}
	return large, nil
}

// listing judges a container by what the inspector's reader lists in it, extracting nothing.
func (c *checker) listing(ctx context.Context, format string, r Reader, passwords []obs.Secret) error {
	body, err := r.Open(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = body.Close() }()
	s := &source{r: body}
	listing, err := c.p.inspector.ListContainer(ctx, s, c.p.containerJob(ctx, format, c.l, passwords))
	if err != nil {
		return containerFault(err, passwords, s)
	}
	for _, e := range listing.Entries {
		if err := c.l.entry(); err != nil {
			return err
		}
		if err := c.l.add(max(e.Size, 0)); err != nil {
			return err
		}
	}
	return nil
}

// zip judges a ZIP by what its directory declares, and then looks at its entries.
func (c *checker) zip(ctx context.Context, r Reader, large bool) error {
	z, err := openZIP(ctx, r, c.l)
	if err != nil {
		return err
	}
	declared, err := c.declared(z)
	if err != nil {
		return err
	}
	switch {
	case large:
		return nil
	case declared > c.above:
		return errWalk
	}
	// The declared sizes are counted: reading the entries counts them again, so the count starts over.
	c.l.expanded = 0
	return z.members(ctx, func(m member) error { return c.member(ctx, m, 1) })
}

// declared counts what a ZIP's directory says its entries hold, and gives the sum, which is within archive.size.
func (c *checker) declared(z *zipArchive) (int64, error) {
	var sum int64
	for _, f := range z.z.File {
		n := int64(min(f.UncompressedSize64, 1<<62)) //nolint:gosec // bounded
		if err := c.l.add(n); err != nil {
			return 0, err
		}
		sum += n
	}
	return sum, nil
}

// nestedZIP looks at a ZIP held in r inside an archive, at depth, as zip does at the artefact's own: its directory is
// judged by the bomb limits, and its entries are read. It is errWalk when something in it means a walk, or it cannot
// be read.
func (c *checker) nestedZIP(ctx context.Context, r Reader, depth int) error {
	if err := c.l.open(depth); err != nil {
		return err
	}
	z, err := openZIP(ctx, r, c.l)
	if err == nil {
		before := c.l.expanded
		if _, err := c.declared(z); err != nil {
			return err
		}
		// Reading the entries counts them again.
		c.l.expanded = before
		err = z.members(ctx, func(m member) error { return c.member(ctx, m, depth) })
	}
	if errors.As(err, new(*corrupt)) {
		return errWalk // the walk flags what it cannot open
	}
	return err
}

// member looks at one entry of an archive at depth. What lies between entries says nothing of whether to walk.
func (c *checker) member(ctx context.Context, m member, depth int) error {
	if m.gap {
		return nil
	}
	if err := c.l.entry(); err != nil {
		return err
	}
	if m.encrypted || m.unreadable {
		return errWalk
	}
	if m.r == nil {
		return nil
	}
	in := c.l.count(&above{r: m.r, c: c})
	head, err := readUpTo(in, sniffSize)
	if err != nil {
		return err
	}
	kind := sniff(head)
	tail := &lastBytes{n: vhdFooter}
	body := io.TeeReader(io.MultiReader(newBytes(head), in), tail)
	switch kind {
	default: // what clamd does not open, and what cannot be read as a stream
		return errWalk
	case sigNone:
		if looksLikeProgram(head) {
			if err := c.program(ctx, body); err != nil {
				return err
			}
		}
	case sigZIP:
		held, err := readUpTo(body, c.p.walkBuffer+1)
		if err != nil {
			return err
		}
		if int64(len(held)) > c.p.walkBuffer {
			return errWalk
		}
		if err := c.nestedZIP(ctx, memoryReader(held), depth+1); err != nil {
			return err
		}
	case sigTAR, sigGZIP, sigBZIP2, sigXZ:
		if err := c.l.open(depth + 1); err != nil {
			return err
		}
		// What fails to be read from the entry is not this stream's fault.
		s := &source{r: body}
		err := streamMembers(ctx, kind, s, s, c.l, func(m member) error { return c.member(ctx, m, depth+1) })
		switch {
		case s.err != nil:
			return s.err
		case errors.As(err, new(*corrupt)):
			return errWalk // the walk flags what it cannot open
		case err != nil:
			return err
		}
	case sigCompound:
		// Only the inspector's magic method tells an MSI from an office document. Nothing is searched.
		d, err := c.p.inspector.Detect(ctx, inspect.DetectInput{Size: m.size, Stream: body, EmbeddedMax: -2})
		if err != nil {
			return fmt.Errorf("pipeline: type detection: %w", err)
		}
		if inspect.IsA(d.Type, "msi") {
			return errWalk
		}
	}
	if _, err := io.Copy(io.Discard, body); err != nil {
		return err
	}
	if isFixedVHD(tail.b) {
		return errWalk
	}
	return nil
}

// program looks in an entry that starts as a program for a RAR appended to it, which is not clamd's to open: one with
// it is walked, which confirms the RAR or not. Only a program that holds the bytes a RAR starts with is put to the
// inspector, which a Java class file, that starts as a Mach-O program does, mostly is not. One too large to be held
// that holds them is walked.
func (c *checker) program(ctx context.Context, body io.Reader) error {
	var rar rarSearch
	in := io.TeeReader(body, &rar)
	held, err := readUpTo(in, c.p.walkBuffer+1)
	if err != nil {
		return err
	}
	if int64(len(held)) > c.p.walkBuffer {
		if _, err := io.Copy(io.Discard, in); err != nil {
			return err
		}
		if rar.found {
			return errWalk
		}
		return nil
	}
	if !rar.found {
		return nil
	}
	d, err := c.p.inspector.Detect(ctx, inspect.DetectInput{Size: int64(len(held)), Stream: newBytes(held),
		EmbeddedMax: int64(c.p.settings().ScanEmbeddedMaxBytes)})
	if err != nil {
		return fmt.Errorf("pipeline: type detection: %w", err)
	}
	if isProgram(d.Type) && len(d.RAROffsets) > 0 {
		return errWalk
	}
	return nil
}

// rarStart is what every RAR starts with.
const rarStart = "Rar!\x1a\x07"

// rarSearch finds rarStart in what is written to it, also across two writes.
type rarSearch struct {
	last  []byte // the end of what came before, which a match may begin in
	found bool
}

func (s *rarSearch) Write(p []byte) (int, error) {
	const keep = len(rarStart) - 1
	seam := slices.Concat(s.last, p[:min(len(p), keep)])
	s.found = s.found || bytes.Contains(seam, []byte(rarStart)) || bytes.Contains(p, []byte(rarStart))
	if len(p) >= keep {
		s.last = slices.Clone(p[len(p)-keep:])
	} else {
		s.last = seam[max(0, len(seam)-keep):]
	}
	return len(p), nil
}

// above ends the check once the entries have given more than archive.walk_above.
type above struct {
	r io.Reader
	c *checker
}

func (a *above) Read(p []byte) (int, error) {
	n, err := a.r.Read(p)
	// Counted by the limits after this returns, so what they hold is what came before.
	if a.c.l.expanded+int64(n) > a.c.above {
		return n, errWalk
	}
	return n, err
}
