package pipeline

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/inspect"
	"github.com/chitonscan/chitonscan/internal/queue"
)

// Parts is where a walk writes what clamd is to scan, in the working store.
type Parts interface {
	PutPart(ctx context.Context, scanID string, n int, r io.Reader) (sha256 string, err error)
	// OpenPart fails at its end when the part is not what sha256 says it is.
	OpenPart(ctx context.Context, scanID string, n int, sha256 string) (io.ReadCloser, error)
	OpenPartRange(ctx context.Context, scanID string, n int, off, length int64) (io.ReadCloser, error)
}

// ReasonBombLimit is the rejection of an archive past a limit.
const ReasonBombLimit = queue.ReasonBombLimit

// rejection is content that rejects the scan, met while walking.
type rejection struct{ reason, text string }

func (r *rejection) Error() string { return "pipeline: " + r.reason + " " + r.text }

// rejected is the rejection an error of a walk or of the check stands for; nil for a failure.
func rejected(err error) *rejection {
	var r *rejection
	var b *bomb
	var c *corrupt
	switch {
	case errors.As(err, &r):
		return r
	case errors.As(err, &b):
		return &rejection{ReasonBombLimit, b.limit}
	case errors.As(err, &c):
		return &rejection{ReasonUnopenable, "an archive cannot be read"}
	}
	return nil
}

// checked is what the checks of one entry found.
type checked struct {
	found []Finding
	seen  inspect.Detection // what the methods answered
	Detail
	err error
}

// ReasonNestedUnopenable is the caution reason for an artefact holding an archive that cannot be opened, which is
// then scanned only as a file.
const ReasonNestedUnopenable = "nested_unopenable"

// unopened is an archive inside the artefact, or a disc's partition table, that could not be read.
type unopened struct {
	format   string
	location []string
	seen     *inspect.Detection // of the file that holds it; nil for the artefact itself, which the walk has not detected
}

// walker reads an archive's entries once, depth first, in the archive's order.
type walker struct {
	p    *Pipeline
	ctx  context.Context
	a    Artefact
	s    config.Settings
	l    *limits
	emit func(queue.Part) error
	next int // the number the next part takes

	files, archives bundle

	// One result for each entry checked, in the walk's order, so that what the walk finds does not depend on which
	// check ends first.
	checks []*checked
	slots  chan struct{} // one for each check running beside the walk
	wait   sync.WaitGroup
	failed atomic.Bool

	unopened []unopened // what could not be opened
	complete bool       // all of the artefact's own archive has been read
}

// walk reads the artefact's entries into bundles and parts of their own, and gives what the walk itself found.
func (p *Pipeline) walk(ctx context.Context, a Artefact, kind string, emit func(queue.Part) error) (PartResult, error) {
	return p.walkFrom(ctx, a, 0, emit, func(w *walker) error {
		if err := w.archive(kind, a.Reader, 1, nil, nil); err != nil {
			return err
		}
		w.complete = true
		return nil
	})
}

// walkAfter walks a disk image or installer package, which is also cut into chunks. The walk's parts are numbered
// from next, after the chunks, and the artefact is not queued again as a whole.
func (p *Pipeline) walkAfter(ctx context.Context, a Artefact, kind string, next int,
	emit func(queue.Part) error) (PartResult, error) {
	return p.walkFrom(ctx, a, next, emit, func(w *walker) error { return w.archive(kind, a.Reader, 1, nil, nil) })
}

// walkAppended walks the ZIP appended to a program that is also cut into chunks, if there is one. The walk's parts
// are numbered from next, after the chunks.
func (p *Pipeline) walkAppended(ctx context.Context, a Artefact, next int,
	emit func(queue.Part) error) (PartResult, error) {
	return p.walkFrom(ctx, a, next, emit, func(w *walker) error { return w.appended(a.Reader, 1, nil, a.Split.RAR, nil) })
}

// walkFrom runs a walk, whose parts are numbered from next.
func (p *Pipeline) walkFrom(ctx context.Context, a Artefact, next int, emit func(queue.Part) error,
	read func(*walker) error) (PartResult, error) {
	s := p.settings()
	w := &walker{p: p, ctx: ctx, a: a, s: s, l: newLimits(s, a.Reader.Size()), emit: emit, next: next,
		archives: bundle{nested: true}, slots: make(chan struct{}, max(p.walkChecks, 1))}
	defer func() { // whatever is still open when the walk fails is given up
		w.wait.Wait()
		for _, b := range []*bundle{&w.files, &w.archives} {
			if b.part != nil {
				b.part.abort()
			}
		}
	}()

	err := read(w)
	w.wait.Wait()

	// A check that could not be made fails the walk, whatever else was found.
	for _, c := range w.checks {
		if c.err != nil && rejected(c.err) == nil {
			return PartResult{}, c.err
		}
	}

	// What the checks found comes first: theirs are the earlier entries.
	var r PartResult
	r.Detail.Walked, r.Detail.SignatureVersion = true, a.SignatureVersion
	for _, c := range w.checks {
		for _, f := range c.found {
			r.Infected = r.Infected || f.Kind == KindMalware
			r.Detail.Findings = append(r.Detail.Findings, f)
		}
		for _, reason := range c.Caution {
			if !slices.Contains(r.Detail.Caution, reason) {
				r.Detail.Caution = append(r.Detail.Caution, reason)
			}
		}
		r.Detail.keep(c.Cautions...)
		r.Detail.EmbeddedSkipped = r.Detail.EmbeddedSkipped || c.EmbeddedSkipped
		if c.err != nil {
			err = c.err // the earliest rejection
			break
		}
	}
	if len(w.unopened) > 0 && !slices.Contains(r.Detail.Caution, ReasonNestedUnopenable) {
		r.Detail.Caution = append(r.Detail.Caution, ReasonNestedUnopenable)
	}
	for _, u := range w.unopened {
		if u.seen == nil {
			d, derr := p.detect(ctx, a.Reader, int64(s.ScanEmbeddedMaxBytes))
			if derr != nil {
				return PartResult{}, derr
			}
			u.seen = &d
		}
		c := cautionOf(ReasonNestedUnopenable, *u.seen, u.location)
		c.Format = u.format
		r.Detail.keep(c)
	}
	if err != nil {
		rej := rejected(err)
		if rej == nil {
			return PartResult{}, err
		}
		r.reject(rej.reason, rej.text)
	}
	// What was read before a rejection is still scanned: malware in it decides over the rejection.
	for _, b := range []*bundle{&w.files, &w.archives} {
		if err := w.close(b); err != nil {
			return PartResult{}, err
		}
	}
	if w.complete && !r.Rejected {
		if err := w.whole(); err != nil {
			return PartResult{}, err
		}
	}
	return r, nil
}

// whole queues the artefact itself as one more part, so that signatures on the container's own bytes apply: one
// walked for another reason than that it expands to too much to be given to clamd at once. As for a nested archive
// stored whole, what clamd then says of encryption or its limits is ignored.
func (w *walker) whole() error {
	split, size := w.a.Split, w.a.Reader.Size()
	if split.Scanned || size <= 0 || size > int64(w.s.ScanMaxFileBytes) || w.l.expanded > split.WalkAbove {
		return nil
	}
	n := w.next
	w.next++
	return emitPart(w.emit, n, "", partPayload{Length: size, Nested: true})
}

// errStop ends the walk for a check that could not be made; the check's own error is what is reported.
var errStop = errors.New("pipeline: a check failed")

// archive walks the archive of kind held in r, which is at depth, at location.
func (w *walker) archive(kind string, r Reader, depth int, location []string, seen *inspect.Detection) error {
	fn := func(m member) error {
		at := location
		if m.name != "" {
			at = append(slices.Clip(location), m.name)
		}
		return w.entry(m, kind, depth, at)
	}
	switch {
	case kind == sigISO || kind == sigUDF:
		extent, err := w.p.viewsMembers(w.ctx, kind, r, w.l, w.a.Passwords, false, fn)
		if err != nil {
			return err
		}
		return w.partitions(r, extent, depth, location, seen)
	case containerFormats[kind] != "":
		return w.p.containerMembers(w.ctx, kind, r, w.l, w.a.Passwords, true, fn)
	case kind == sigZIP:
		z, err := w.openZIP(r)
		if err != nil {
			return err
		}
		return z.members(w.ctx, fn)
	}
	return members(w.ctx, kind, r, w.l, fn)
}

// partitions walks what the partition table of the disc image in r names beside the disc. A filesystem there is no
// deeper than the disc's own files, as it is under any partition table.
func (w *walker) partitions(r Reader, extent int64, depth int, location []string, seen *inspect.Detection) error {
	// A table that cannot be read leaves the disc's own trees as walked, and is flagged.
	return w.opened(discPartitions(w.ctx, r, extent, func(m member) error {
		return w.entry(m, sigMBR, depth, append(slices.Clip(location), m.name))
	}), unopened{formatPartitionTable, location, seen})
}

// openZIP opens a ZIP to be walked: what the worker cannot read of it, the inspector's reader does.
func (w *walker) openZIP(r Reader) (*zipArchive, error) {
	z, err := openZIP(w.ctx, r, w.l)
	if err != nil {
		return nil, err
	}
	z.passwords = w.a.Passwords
	z.open = func() (*reading, error) { return w.p.openContainer(w.ctx, inspect.FormatZIP, r, w.l, w.a.Passwords) }
	return z, nil
}

// closed are the archive kinds with a signature that clamd does not open.
var closed = []string{sigZstd, sigDEB, sigSquashFS, sigISO, sigUDF, sigVMDK, sigVHD, sigVHDX, sigGPT, sigMBR, sigFAT,
	sigExt, sigNTFS, sigHFS}

// signature7z starts a 7-Zip archive.
const signature7z = "7z\xbc\xaf\x27\x1c"

// programs are the types that may have an archive appended which clamd opens only at or below the file limit.
var programs = []string{"pe", "elf", "macho"}

func isProgram(typ string) bool { return isOneOf(typ, programs) }

// appendedSearch is how far into a program an appended 7-Zip archive may start.
const appendedSearch = 1 << 20

// appended walks the ZIP, 7-Zip archive or RAR appended to the program in r, at depth, at location; a program with none
// is left to its chunks. So are the bytes outside the archive, which the chunks cover. The RAR is looked for at the
// marks given, which are the program's own, and only when there is a command for it.
func (w *walker) appended(r Reader, depth int, location []string, marks []int64, seen *inspect.Detection) error {
	s := &source{at: newReaderAt(w.ctx, r)}
	z, err := zip.NewReader(&budget{r: s, left: int64(w.l.entries)*directoryBytes + 1<<20}, r.Size())
	fn := func(m member) error {
		if m.gap {
			return nil
		}
		return w.entry(m, sigNone, depth, append(slices.Clip(location), m.name))
	}
	switch {
	case s.err != nil:
		return s.err
	case errors.As(err, new(*bomb)):
		return err
	case err != nil || len(z.File) == 0: // nothing that opens as a ZIP
		head, err := readRange(w.ctx, r, 0, min(r.Size(), appendedSearch+int64(len(signature7z))))
		switch {
		case err != nil:
			return err
		case bytes.Contains(head, []byte(signature7z)):
			return w.opened(w.p.containerMembers(w.ctx, sigSevenZip, r, w.l, w.a.Passwords, false, fn),
				unopened{sigSevenZip, location, seen})
		case len(marks) > 0 && w.p.rar != "":
			err := w.p.containerMembers(withOffsets(w.ctx, marks), sigRAR, r, w.l, w.a.Passwords, false, fn)
			if errors.Is(err, errNotRAR) {
				return nil // what no listing confirms is no RAR: it is only the program's bytes
			}
			return w.opened(err, unopened{sigRAR, location, seen})
		}
		return nil
	}
	opened, err := w.openZIP(r)
	if err == nil {
		err = opened.members(w.ctx, fn)
	}
	return w.opened(err, unopened{sigZIP, location, seen})
}

// opened is what the walk of an archive inside the artefact ended with. One that cannot be read, from the start or
// part way, is already scanned as a file: what was read of it before stays, and the walk goes on. A failure to read
// what it is stored in is not this, and fails the walk.
func (w *walker) opened(err error, u unopened) error {
	if errors.As(err, new(*corrupt)) {
		w.unopened = append(w.unopened, u)
		return nil
	}
	return err
}

// entry checks one entry of an archive of the kind in and puts it where clamd will scan it.
func (w *walker) entry(m member, in string, depth int, location []string) error {
	if w.failed.Load() {
		return errStop
	}
	if err := w.l.entry(); err != nil {
		return err
	}
	switch {
	case m.encrypted:
		return &rejection{reason: ReasonEncryptedNoPassword}
	case m.unreadable:
		return &rejection{ReasonUnsupportedFormat, "zip compression method"}
	case m.r == nil:
		return nil
	}
	rest := w.l.count(m.r)
	head, err := readUpTo(rest, sniffSize)
	if err != nil || len(head) == 0 {
		return err
	}
	body := io.MultiReader(newBytes(head), rest)
	switch kind := sniff(head); kind {
	case sigZIP, sigTAR, sigGZIP, sigBZIP2, sigXZ, sigZstd, sigZlib, sigSevenZip, sigCAB, sigCPIO, sigDEB, sigSquashFS,
		sigLZMA, sigXAR, sigISO, sigUDF, sigVMDK, sigVHD, sigVHDX, sigGPT, sigMBR, sigFAT, sigExt, sigNTFS, sigHFS:
		// A gap need not be a whole archive, whatever it starts with: it is scanned as a file, and clamd opens what it
		// can of it. It opens nothing of the kinds in closed, which are rejected. A guessed kind is not among them: a
		// gap that only looks like one is not rejected for it.
		switch {
		case m.gap && slices.Contains(closed, kind):
			return &rejection{ReasonUnsupportedFormat, kind}
		case m.gap:
			return w.file(body, m.size, depth, location)
		}
		// A disk's partition table, and a table's filesystem, are no deeper than what holds them.
		if layer(in) == 0 || layer(kind) <= layer(in) {
			depth++
		}
		return w.nested(kind, body, depth, location)
	case sigRAR:
		if w.p.rar == "" {
			return &rejection{ReasonUnsupportedFormat, kind}
		}
		if m.gap {
			return w.file(body, m.size, depth, location)
		}
		return w.nested(kind, body, depth+1, location)
	case sigNone:
		if !m.gap && looksLikeProgram(head) {
			return w.program(body, m.size, depth, location)
		}
		return w.file(body, m.size, depth, location)
	case sigCompound:
		if m.gap {
			return w.file(body, m.size, depth, location)
		}
		return w.compound(body, m.size, depth, location)
	default:
		return &rejection{ReasonUnsupportedFormat, kind}
	}
}

// looksLikeProgram reports a head that starts as a PE, ELF or Mach-O program.
func looksLikeProgram(head []byte) bool {
	for _, magic := range []string{"MZ", "\x7fELF", "\xfe\xed\xfa\xce", "\xfe\xed\xfa\xcf", "\xce\xfa\xed\xfe",
		"\xcf\xfa\xed\xfe", "\xca\xfe\xba\xbe"} {
		if bytes.HasPrefix(head, []byte(magic)) {
			return true
		}
	}
	return false
}

// program is an entry that starts as a program. One with a RAR appended is walked as the top-level one is: the program
// is scanned as a file, and its RAR is walked with the command, or the entry is rejected for there being none. One that
// is too large to be held is left to its own check.
func (w *walker) program(body io.Reader, size int64, depth int, location []string) error {
	held, err := readUpTo(body, w.p.walkBuffer+1)
	if err != nil {
		return err
	}
	whole := io.MultiReader(newBytes(held), body)
	if int64(len(held)) > w.p.walkBuffer || !bytes.Contains(held, []byte(rarStart)) {
		return w.file(whole, size, depth, location)
	}
	d, err := w.p.inspector.Detect(w.ctx, inspect.DetectInput{Size: int64(len(held)), Stream: newBytes(held),
		EmbeddedMax: int64(w.s.ScanEmbeddedMaxBytes)})
	if err != nil {
		return fmt.Errorf("pipeline: type detection: %w", err)
	}
	if !isProgram(d.Type) || len(d.RAROffsets) == 0 {
		return w.file(whole, size, depth, location)
	}
	r := memoryReader(held)
	c := &checker{p: w.p, l: w.l, above: int64(w.s.ArchiveWalkAbove)}
	switch err := c.listing(withOffsets(w.ctx, d.RAROffsets), inspect.FormatRAR, r, w.a.Passwords); {
	case errors.Is(err, errNotRAR):
		return w.file(whole, size, depth, location)
	case err != nil && !errors.As(err, new(*corrupt)):
		return err
	case w.p.rar == "":
		return &rejection{ReasonUnsupportedFormat, "a RAR appended to a program, and archive.rar_command is not set"}
	}
	if err := w.l.open(depth + 1); err != nil {
		return err
	}
	if err := w.file(newBytes(held), int64(len(held)), depth, location); err != nil {
		return err
	}
	return w.appended(r, depth+1, location, d.RAROffsets, &d)
}

// compound is a compound document: an office document, which is a file like any other, or an MSI, which is walked.
// Only the inspector's magic method tells them apart, from the start of one too large to be held.
func (w *walker) compound(body io.Reader, size int64, depth int, location []string) error {
	held, err := readUpTo(body, w.p.walkBuffer+1)
	if err != nil {
		return err
	}
	d, err := w.p.inspector.Detect(w.ctx, inspect.DetectInput{Size: int64(len(held)), Stream: newBytes(held),
		EmbeddedMax: -2})
	if err != nil {
		return fmt.Errorf("pipeline: type detection: %w", err)
	}
	all := io.MultiReader(newBytes(held), body)
	if inspect.IsA(d.Type, "msi") {
		return w.nested(sigMSI, all, depth+1, location)
	}
	return w.file(all, size, depth, location)
}

// file is an entry that is not walked.
func (w *walker) file(body io.Reader, size int64, depth int, location []string) error {
	if size < 0 {
		// A bundle's header needs the size: held until it is known, and past walk_buffer in a part of its own.
		held, err := readUpTo(body, w.p.walkBuffer+1)
		if err != nil {
			return err
		}
		if int64(len(held)) > w.p.walkBuffer {
			return w.large(io.MultiReader(newBytes(held), body), depth, location)
		}
		body, size = newBytes(held), int64(len(held))
	}
	switch {
	case size > w.p.bundleBytes:
		return w.large(body, depth, location)
	case size <= w.p.walkCheckMax:
		return w.beside(body, size, location)
	}
	out, err := w.add(&w.files, location, size)
	if err != nil {
		return err
	}
	c := w.record()
	written := &tallyWriter{w: out}
	w.check(c, io.TeeReader(body, written), size, location, false)
	if errors.As(c.err, new(*corrupt)) {
		// The bundle holds a header for size bytes, so it is filled out for the entries that follow.
		if _, err := io.CopyN(out, zeroReader{}, size-written.n); err != nil {
			return fmt.Errorf("pipeline: writing a bundle: %w", err)
		}
	}
	return c.unreadable()
}

// unreadable is the entry's error. That the entry cannot be read is a fault of the archive holding it, which the
// caller judges, so it is not kept as something the entry's check found.
func (c *checked) unreadable() error {
	err := c.err
	if errors.As(err, new(*corrupt)) {
		c.err = nil
	}
	return err
}

type tallyWriter struct {
	w io.Writer
	n int64
}

func (t *tallyWriter) Write(p []byte) (int, error) {
	n, err := t.w.Write(p)
	t.n += int64(n)
	return n, err
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// large is an entry too big for a bundle: it goes to a part of its own. A program in one, above the file limit, has
// its appended archive walked too.
func (w *walker) large(body io.Reader, depth int, location []string) error {
	r, c, err := w.own(body, location, false)
	if err != nil || r.Size() <= int64(w.s.ScanMaxFileBytes) || !isProgram(r.typ) {
		return err
	}
	if err := w.l.open(depth + 1); err != nil {
		return err
	}
	return w.appended(r, depth+1, location, nil, &c.seen)
}

// record is the next entry's place among the results.
func (w *walker) record() *checked {
	c := &checked{}
	w.checks = append(w.checks, c)
	return c
}

// beside writes a small entry to its bundle and checks it while the walk goes on.
func (w *walker) beside(body io.Reader, size int64, location []string) error {
	data, err := io.ReadAll(body)
	if err != nil {
		return err
	}
	if int64(len(data)) != size {
		return &corrupt{fmt.Errorf("an entry of %d bytes holds %d", size, len(data))}
	}
	out, err := w.add(&w.files, location, size)
	if err != nil {
		return err
	}
	if _, err := out.Write(data); err != nil {
		return err
	}
	c := w.record()
	w.slots <- struct{}{}
	w.wait.Add(1)
	go func() {
		defer w.wait.Done()
		defer func() { <-w.slots }()
		w.check(c, newBytes(data), size, location, false)
	}()
	return nil
}

// check reads an entry once, for its type and its hash, and records what they mean in c. size is -1 when it is not
// known; opened says that the entry is one that is walked.
func (w *walker) check(c *checked, body io.Reader, size int64, location []string,
	opened bool) (typ string, read int64) {
	h := &hasher{Hash: sha256.New()}
	d, err := w.p.inspector.Detect(w.ctx, inspect.DetectInput{
		Size: size, EmbeddedMax: int64(w.s.ScanEmbeddedMaxBytes), Stream: io.TeeReader(body, h),
	})
	if err == nil {
		_, err = io.Copy(h, body) // whatever was not asked for
		d = d.WithEntropy(h.meter.Highest(), h.n)
	}
	switch {
	case err != nil:
		c.err = fmt.Errorf("pipeline: checking an entry: %w", err)
	case size >= 0 && h.n != size:
		c.err = &corrupt{fmt.Errorf("an entry of %d bytes holds %d", size, h.n)}
	default:
		c.Caution, c.EmbeddedSkipped, c.seen = d.Reasons, d.EmbeddedSkipped, d
		c.keep(cautionsOf(d, location)...)
		if list, ok := w.p.hashes.Blocklist(h.n, hex.EncodeToString(h.Sum(nil))); ok {
			c.found = append(c.found, finding(blocklistPrefix+list, KindMalware, location))
		}
		switch {
		// A type that only the model names is a guess, and bytes with no mark of a disk or installer, such as the zeros
		// of a gap, can pass for one: the walk looks inside what the marks name, and this is not rejected for it.
		case d.Magic != "" && (w.p.unreadable(d.Type) || !opened && slices.Contains(walkedOnly, d.Type)):
			c.err = &rejection{ReasonUnsupportedFormat, d.Type}
		case h.n > int64(w.s.ScanExecMaxBytes) && slices.Contains(executables, d.Type):
			switch w.s.ScanExecPolicy {
			case config.ExecFlag:
				c.found = append(c.found, finding(policySignature, KindPolicy, location))
			case config.ExecReject:
				c.err = &rejection{reason: ReasonExecutableTooLarge}
			}
		}
	}
	// A rejection found beside the walk does not end it: where it would end would depend on timing, and a walk made
	// again must make the same bundles.
	if c.err != nil && rejected(c.err) == nil {
		w.failed.Store(true)
	}
	return d.Type, h.n
}

// hasher hashes, counts and measures what is written to it.
type hasher struct {
	hash.Hash
	n     int64
	meter inspect.Meter // the highest entropy of any window, for type_unknown
}

func (h *hasher) Write(p []byte) (int, error) {
	h.n += int64(len(p))
	_, _ = h.meter.Write(p)
	return h.Hash.Write(p)
}

// newPart begins the next part.
func (w *walker) newPart() *stored {
	r, pw := io.Pipe()
	s := &stored{n: w.next, w: pw, done: make(chan struct{})}
	w.next++
	go func() {
		defer close(s.done)
		s.sha, s.err = w.p.parts.PutPart(w.ctx, w.a.ScanID, s.n, r)
		if s.err != nil {
			s.err = fmt.Errorf("pipeline: writing part %d: %w", s.n, s.err)
		}
		_ = r.CloseWithError(errors.New("pipeline: the part is no longer being written"))
	}()
	return s
}

// own writes an entry to a part of its own, checking it as it goes, queues it in chunks, and returns where to read it.
func (w *walker) own(body io.Reader, location []string, nested bool) (partReader, *checked, error) {
	part := w.newPart()
	c := w.record()
	typ, size := w.check(c, io.TeeReader(body, part), -1, location, nested)
	if c.err != nil {
		part.abort()
		return partReader{}, nil, c.unreadable()
	}
	sha, err := part.finish()
	if err != nil {
		return partReader{}, nil, err
	}
	all, err := chunks(size, *w.a.Split)
	if err != nil {
		return partReader{}, nil, err
	}
	for i, ch := range all {
		n := part.n
		if i > 0 {
			n = w.next
			w.next++
		}
		p := partPayload{Offset: ch.Offset, Length: ch.Length, Of: &part.n, Nested: nested, Location: location,
			Type: typ, Size: size}
		if err := emitPart(w.emit, n, sha, p); err != nil {
			return partReader{}, nil, err
		}
	}
	return partReader{parts: w.p.parts, scanID: w.a.ScanID, n: part.n, sha: sha, size: size, typ: typ}, c, nil
}

// nested is an archive inside the artefact: scanned as a file, and walked, but for a ZIP that clamd can be given
// whole. It is held in memory, or past walk_buffer in a part of its own, so that one that cannot be read as a stream
// can be walked.
func (w *walker) nested(kind string, body io.Reader, depth int, location []string) error {
	if err := w.l.open(depth); err != nil {
		return err
	}
	held, err := readUpTo(body, w.p.walkBuffer+1)
	if err != nil {
		return err
	}
	var r Reader
	var seen *inspect.Detection
	if int64(len(held)) > w.p.walkBuffer {
		own, c, err := w.own(io.MultiReader(newBytes(held), body), location, true)
		if err != nil {
			return err
		}
		r, seen = own, &c.seen
	} else {
		c := w.record()
		w.check(c, newBytes(held), int64(len(held)), location, true)
		if c.err != nil {
			return c.err
		}
		if kind == sigZIP {
			if done, err := w.givenWhole(held, depth, location, c); done || err != nil {
				return err
			}
		}
		out, err := w.add(&w.archives, location, int64(len(held)))
		if err != nil {
			return err
		}
		if _, err := out.Write(held); err != nil {
			return err
		}
		r, seen = memoryReader(held), &c.seen
	}
	err = w.archive(kind, r, depth, location, seen)
	if guessed(kind) && errors.As(err, new(*corrupt)) {
		return nil // it was not one: it is scanned as the file it is
	}
	return w.opened(err, unopened{kind, location, seen})
}

// givenWhole scans a nested ZIP in one piece, when nothing in it at any depth means a walk and it alone expands to no
// more than archive.walk_above, and records in c what clamd finds. It reports false for one that is to be walked, also
// one that clamd says it could not look at all of; the limits then stand as they did, so that the walk counts it once.
func (w *walker) givenWhole(held []byte, depth int, location []string, c *checked) (bool, error) {
	counted, expanded := w.l.counted, w.l.expanded
	look := &checker{p: w.p, l: w.l, above: expanded + w.a.Split.WalkAbove}
	switch err := look.nestedZIP(w.ctx, memoryReader(held), depth); {
	case err == nil:
		reply, refused, err := w.p.scan(w.ctx, bytes.NewReader(held))
		if err != nil {
			return false, err
		}
		if k := classify(reply); refused == nil && k != classEncrypted && k != classLimit && k != classPUA &&
			!w.a.Corrected.names(reply) {
			for _, f := range whole(reply, "", false).Detail.Findings {
				f.Location = location
				c.found = append(c.found, f)
			}
			return true, nil
		}
	case !errors.Is(err, errWalk):
		return false, err
	}
	w.l.counted, w.l.expanded = counted, expanded
	return false, nil
}

// partReader is a part of a walk's own, as a Reader.
type partReader struct {
	parts  Parts
	scanID string
	n      int
	sha    string
	size   int64
	typ    string
}

func (r partReader) Size() int64 { return r.size }

func (r partReader) Open(ctx context.Context) (io.ReadCloser, error) {
	return r.parts.OpenPart(ctx, r.scanID, r.n, r.sha)
}

func (r partReader) OpenRange(ctx context.Context, off, n int64) (io.ReadCloser, error) {
	return r.parts.OpenPartRange(ctx, r.scanID, r.n, off, n)
}

func finding(signature, kind string, location []string) Finding {
	severity := SeverityMedium
	if kind == KindMalware {
		severity = SeverityCritical
	}
	return Finding{Signature: signature, Kind: kind, Severity: severity, Location: location}
}
