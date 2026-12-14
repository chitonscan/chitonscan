package pipeline

import (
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
	Detail
	err error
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
}

// walk reads the artefact's entries into bundles and parts of their own, and gives what the walk itself found.
func (p *Pipeline) walk(ctx context.Context, a Artefact, kind string, emit func(queue.Part) error) (PartResult, error) {
	s := p.settings()
	w := &walker{p: p, ctx: ctx, a: a, s: s, l: newLimits(s, a.Reader.Size()), emit: emit,
		archives: bundle{nested: true}, slots: make(chan struct{}, max(p.walkChecks, 1))}
	defer func() { // whatever is still open when the walk fails is given up
		w.wait.Wait()
		for _, b := range []*bundle{&w.files, &w.archives} {
			if b.part != nil {
				b.part.abort()
			}
		}
	}()

	err := w.archive(kind, a.Reader, 1, nil)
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
		r.Detail.EmbeddedSkipped = r.Detail.EmbeddedSkipped || c.EmbeddedSkipped
		if c.err != nil {
			err = c.err // the earliest rejection
			break
		}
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
	return r, nil
}

// errStop ends the walk for a check that could not be made; the check's own error is what is reported.
var errStop = errors.New("pipeline: a check failed")

// archive walks the archive of kind held in r, which is at depth, at location.
func (w *walker) archive(kind string, r Reader, depth int, location []string) error {
	return members(w.ctx, kind, r, w.l, func(m member) error {
		at := location
		if m.name != "" {
			at = append(slices.Clip(location), m.name)
		}
		return w.entry(m, depth, at)
	})
}

// entry checks one entry and puts it where clamd will scan it.
func (w *walker) entry(m member, depth int, location []string) error {
	if w.failed.Load() {
		return errStop
	}
	if err := w.l.entry(); err != nil {
		return err
	}
	switch {
	case m.encrypted && w.a.HasPassword:
		return &rejection{ReasonUnopenable, "encrypted, and cannot be opened with the password"}
	case m.encrypted:
		return &rejection{reason: ReasonEncryptedNoPassword}
	case m.unreadable:
		return &rejection{ReasonUnsupportedFormat, "zip compression method"}
	case m.r == nil:
		return nil
	}
	in := w.l.count(m.r)
	head, err := readUpTo(in, sniffSize)
	if err != nil || len(head) == 0 {
		return err
	}
	body := io.MultiReader(newBytes(head), in)
	switch kind := sniff(head); kind {
	case sigZIP, sigTAR, sigGZIP, sigBZIP2:
		// A gap need not be a whole archive, whatever it starts with: it is scanned as a file, and clamd opens what it
		// can of it.
		if m.gap {
			return w.file(body, m.size, location)
		}
		return w.nested(kind, body, depth+1, location)
	case sigNone, sigCompound:
		return w.file(body, m.size, location)
	default:
		return &rejection{ReasonUnsupportedFormat, kind}
	}
}

// file is an entry that is not walked.
func (w *walker) file(body io.Reader, size int64, location []string) error {
	if size < 0 {
		// A bundle's header needs the size: held until it is known, and past walk_buffer in a part of its own.
		held, err := readUpTo(body, w.p.walkBuffer+1)
		if err != nil {
			return err
		}
		if int64(len(held)) > w.p.walkBuffer {
			_, err := w.own(io.MultiReader(newBytes(held), body), location, false)
			return err
		}
		body, size = newBytes(held), int64(len(held))
	}
	switch {
	case size > w.p.bundleBytes:
		_, err := w.own(body, location, false)
		return err
	case size <= w.p.walkCheckMax:
		return w.beside(body, size, location)
	}
	out, err := w.add(&w.files, location, size)
	if err != nil {
		return err
	}
	c := w.record()
	w.check(c, io.TeeReader(body, out), size, location)
	return c.err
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
		w.check(c, newBytes(data), size, location)
	}()
	return nil
}

// check reads an entry once, for its type and its hash, and records what they mean in c. size is -1 when it is not
// known.
func (w *walker) check(c *checked, body io.Reader, size int64, location []string) (typ string, read int64) {
	h := &hasher{Hash: sha256.New()}
	d, err := w.p.inspector.Detect(w.ctx, inspect.DetectInput{
		Size: size, EmbeddedMax: int64(w.s.ScanEmbeddedMaxBytes), Stream: io.TeeReader(body, h),
	})
	if err == nil {
		_, err = io.Copy(h, body) // whatever was not asked for
	}
	switch {
	case err != nil:
		c.err = fmt.Errorf("pipeline: checking an entry: %w", err)
	case size >= 0 && h.n != size:
		c.err = &corrupt{fmt.Errorf("an entry of %d bytes holds %d", size, h.n)}
	default:
		c.Caution, c.EmbeddedSkipped = d.Reasons, d.EmbeddedSkipped
		if list, ok := w.p.hashes.Blocklist(h.n, hex.EncodeToString(h.Sum(nil))); ok {
			c.found = append(c.found, finding(blocklistPrefix+list, KindMalware, location))
		}
		switch {
		case slices.Contains(unscannable, d.Type):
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

// hasher hashes and counts what is written to it.
type hasher struct {
	hash.Hash
	n int64
}

func (h *hasher) Write(p []byte) (int, error) {
	h.n += int64(len(p))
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
func (w *walker) own(body io.Reader, location []string, nested bool) (Reader, error) {
	part := w.newPart()
	c := w.record()
	typ, size := w.check(c, io.TeeReader(body, part), -1, location)
	if c.err != nil {
		part.abort()
		return nil, c.err
	}
	sha, err := part.finish()
	if err != nil {
		return nil, err
	}
	all, err := chunks(size, *w.a.Split)
	if err != nil {
		return nil, err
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
			return nil, err
		}
	}
	return partReader{parts: w.p.parts, scanID: w.a.ScanID, n: part.n, sha: sha, size: size}, nil
}

// nested is an archive inside the artefact: scanned as a file, and walked. It is held in memory, or past walk_buffer in
// a part of its own, so that one that cannot be read as a stream can be walked.
func (w *walker) nested(kind string, body io.Reader, depth int, location []string) error {
	if err := w.l.open(depth); err != nil {
		return err
	}
	held, err := readUpTo(body, w.p.walkBuffer+1)
	if err != nil {
		return err
	}
	var r Reader
	if int64(len(held)) > w.p.walkBuffer {
		if r, err = w.own(io.MultiReader(newBytes(held), body), location, true); err != nil {
			return err
		}
	} else {
		c := w.record()
		w.check(c, newBytes(held), int64(len(held)), location)
		if c.err != nil {
			return c.err
		}
		out, err := w.add(&w.archives, location, int64(len(held)))
		if err != nil {
			return err
		}
		if _, err := out.Write(held); err != nil {
			return err
		}
		r = memoryReader(held)
	}
	return w.archive(kind, r, depth, location)
}

// partReader is a part of a walk's own, as a Reader.
type partReader struct {
	parts  Parts
	scanID string
	n      int
	sha    string
	size   int64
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
