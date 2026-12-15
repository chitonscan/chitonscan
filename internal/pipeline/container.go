package pipeline

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/inspect"
	"github.com/chitonscan/chitonscan/internal/obs"
)

// The containers the inspector's reader opens: the worker does not parse them.

// containerFormats are the format the reader is told to open each kind as.
var containerFormats = map[string]string{
	sigSevenZip: inspect.Format7z, sigCAB: inspect.FormatCAB, sigCPIO: inspect.FormatCPIO, sigDEB: inspect.FormatAr,
	sigSquashFS: inspect.FormatSquashFS, sigLZMA: inspect.FormatLZMA, sigXAR: inspect.FormatXar,
	sigMSI: inspect.FormatCompound, sigISO: inspect.FormatISO, sigUDF: inspect.FormatUDF, sigVMDK: inspect.FormatVMDK,
	sigVHD: inspect.FormatVHD, sigVHDX: inspect.FormatVHDX, sigGPT: inspect.FormatGPT, sigMBR: inspect.FormatMBR,
	sigFAT: inspect.FormatFAT, sigExt: inspect.FormatExt, sigNTFS: inspect.FormatNTFS, sigHFS: inspect.FormatHFS,
	sigRAR: inspect.FormatRAR,
}

// offsetsKey is the context's key for the offsets of the Rar! marks of a program, which a RAR is opened from.
type offsetsKey struct{}

// withOffsets gives the RARs opened under ctx the offsets of a program's marks to look for the archive at: the
// archive is then not the artefact itself but a tail of it.
func withOffsets(ctx context.Context, offsets []int64) context.Context {
	return context.WithValue(ctx, offsetsKey{}, offsets)
}

// layer is where a kind stands in a disk: an image holds a partition table, which holds filesystems. Zero for what is
// none of them. The three together are one level of archive.depth.
func layer(kind string) int {
	switch kind {
	case sigVMDK, sigVHD, sigVHDX:
		return 1
	case sigGPT, sigMBR:
		return 2
	case sigFAT, sigExt, sigNTFS, sigHFS:
		return 3
	}
	return 0
}

// isDisk reports a disk image or an installer package: what no partition or file of one covers cannot be told apart,
// so it is scanned in chunks as well as walked.
func isDisk(kind string) bool {
	return layer(kind) > 0 || kind == sigISO || kind == sigUDF || kind == sigMSI
}

// containerJob asks for what l still allows.
func (p *Pipeline) containerJob(ctx context.Context, format string, l *limits, password obs.Secret) inspect.Container {
	job := inspect.Container{Format: format, Password: password, Limits: inspect.Limits{
		Entries: int(max(int64(l.entries)-l.counted, 0)), Size: l.size - l.expanded, Memory: l.memory - l.held,
	}}
	if format == inspect.FormatRAR {
		job.Command, job.RARTimeout, job.RARScratch = p.rar, config.RARTimeout, config.RARScratch
		job.Offsets, _ = ctx.Value(offsetsKey{}).([]int64)
	}
	return job
}

// errNotRAR is that none of the marks offered is a RAR that 7-Zip lists.
var errNotRAR = errors.New("pipeline: no mark is a RAR")

// containerFault is what an error of the inspector's reader means: a fault of the container, or a limit, is judged as
// the worker's own would be. Anything else is the inspector's failure, and is kept in s, so that nothing takes it for a
// fault of the archive.
func containerFault(err error, password obs.Secret, s *source) error {
	var fault *inspect.ContainerError
	if !errors.As(err, &fault) {
		return s.keep(err)
	}
	switch fault.Kind {
	case inspect.ErrorPassword:
		if password == "" {
			return &rejection{reason: ReasonEncryptedNoPassword}
		}
		return &rejection{reason: ReasonEncryptedWrongPassword}
	case inspect.ErrorUnsupported:
		return &rejection{ReasonUnsupportedFormat, "a method of compression or encryption"}
	case inspect.ErrorMemory:
		return &bomb{limitDecoder}
	case inspect.ErrorEntries:
		return &bomb{limitEntries}
	case inspect.ErrorSize:
		return &bomb{limitSize}
	case inspect.ErrorNoRAR:
		return errNotRAR
	}
	return &corrupt{fault}
}

// reading is a container open in the inspector, with its dictionary charged to the budget.
type reading struct {
	entries inspect.Entries
	s       *source
	pass    obs.Secret
	share   stream
	body    io.Closer
}

// openContainer starts reading the container of format held in r.
func (p *Pipeline) openContainer(ctx context.Context, format string, r Reader, l *limits,
	password obs.Secret) (*reading, error) {
	body, err := r.Open(ctx)
	if err != nil {
		return nil, err
	}
	o := &reading{s: &source{r: body}, pass: password, share: stream{l: l}, body: body}
	o.entries, err = p.inspector.OpenContainer(ctx, o.s, p.containerJob(ctx, format, l, password))
	if v, ok := o.entries.(inspect.Versioned); ok && err == nil {
		version := v.Version()
		p.rarVersion.Store(&version)
	}
	if err == nil {
		if err = o.share.need(o.entries.Dictionary()); err == nil {
			return o, nil
		}
	} else {
		err = containerFault(err, password, o.s)
	}
	o.close()
	return nil, err
}

func (o *reading) close() {
	if o.entries != nil {
		_ = o.entries.Close()
	}
	o.share.close()
	_ = o.body.Close()
}

// next is the next entry and its content; io.EOF after the last.
func (o *reading) next() (inspect.Entry, io.Reader, error) {
	e, body, err := o.entries.Next()
	switch {
	case errors.Is(err, io.EOF):
		return e, nil, io.EOF
	case err != nil:
		return e, nil, containerFault(err, o.pass, o.s)
	}
	return e, extracted{body, o}, nil
}

// extracted is an entry's content as the inspector sends it.
type extracted struct {
	r io.Reader
	o *reading
}

func (x extracted) Read(p []byte) (int, error) {
	n, err := x.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		err = containerFault(err, x.o.pass, x.o.s)
	}
	return n, err
}

// discViews are the formats a disc is opened as. One with both ISO 9660 and UDF is read as both, since each can name
// files the other does not.
func discViews(ctx context.Context, kind string, r Reader) ([]string, error) {
	if kind != sigISO && kind != sigUDF {
		return []string{containerFormats[kind]}, nil
	}
	head, err := readRange(ctx, r, 0, min(r.Size(), sniffSize))
	if err != nil {
		return nil, err
	}
	if iso, udf := inspect.Disc(head); iso && udf {
		return []string{inspect.FormatUDF, inspect.FormatISO}, nil
	}
	return []string{containerFormats[kind]}, nil
}

// containerMembers is members for the formats the inspector reads. With gaps, the bytes before and after a 7-Zip or
// XAR archive are given too.
func (p *Pipeline) containerMembers(ctx context.Context, kind string, r Reader, l *limits, password obs.Secret,
	gaps bool, fn func(member) error) error {
	_, err := p.viewsMembers(ctx, kind, r, l, password, gaps, fn)
	return err
}

// viewsMembers is containerMembers, and gives how far into r the container reaches, as the least that a view of it
// says; 0 when none says.
func (p *Pipeline) viewsMembers(ctx context.Context, kind string, r Reader, l *limits, password obs.Secret,
	gaps bool, fn func(member) error) (int64, error) {
	views, err := discViews(ctx, kind, r)
	if err != nil {
		return 0, err
	}
	var extent int64 // of the disc: the least that a view says, as far as any says
	for _, format := range views {
		layout, err := p.viewMembers(ctx, format, r, l, password, gaps, fn)
		if err != nil {
			return 0, err
		}
		if end := layout.Offset + layout.Size; layout.Size > 0 && (extent == 0 || end < extent) {
			extent = end
		}
	}
	return extent, nil
}

// viewMembers is containerMembers for one format.
func (p *Pipeline) viewMembers(ctx context.Context, format string, r Reader, l *limits, password obs.Secret,
	gaps bool, fn func(member) error) (inspect.Layout, error) {
	var none inspect.Layout
	o, err := p.openContainer(ctx, format, r, l, password)
	if err != nil {
		return none, err
	}
	defer o.close()
	for {
		e, body, err := o.next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return none, err
		}
		if format == inspect.FormatLZMA {
			// One compressed stream, so a TAR in it is one archive with it.
			if err := tarOrOne(ctx, body, o.s, fn); err != nil {
				return none, err
			}
			// What the reader says of the stream comes with its end.
			if _, err := io.Copy(io.Discard, body); err != nil {
				return none, err
			}
			continue
		}
		m := member{name: e.Name, size: e.Size, encrypted: e.Encrypted && password == ""}
		if !e.Dir && e.Size != 0 {
			m.r = body
		}
		if err := fn(m); err != nil {
			return none, err
		}
	}
	layout := o.entries.Layout()
	spans := format == inspect.Format7z || format == inspect.FormatXar || format == inspect.FormatRAR
	if !gaps || !spans || layout.Size <= 0 {
		return layout, nil
	}
	s := &source{at: newReaderAt(ctx, r)}
	from := min(max(layout.Offset, 0), r.Size())
	taken := []span{{from, from + min(layout.Size, r.Size()-from)}}
	return layout, gapMembers(ctx, s, between(taken, r.Size()), fn)
}

// tarOrOne gives the content of a compressed stream: the entries of the TAR it starts as, or one entry.
func tarOrOne(ctx context.Context, out io.Reader, s *source, fn func(member) error) error {
	b := bufio.NewReaderSize(out, sniffSize)
	head, err := b.Peek(sniffSize)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if sniff(head) == sigTAR {
		return tarMembers(ctx, b, s, fn)
	}
	return fn(member{size: -1, r: b})
}

// needsReader reports that the ZIP has an entry only the inspector's reader can give: one of a method the worker does
// not implement, or an encrypted one that there is a password for.
func (z *zipArchive) needsReader(password obs.Secret) bool {
	return slices.ContainsFunc(z.z.File, func(f *zip.File) bool {
		if f.Flags&1 != 0 {
			return password != ""
		}
		return !readable(f.Method)
	})
}

// agrees checks that the reader's entry is the directory's: the worker takes each from one or the other, in step.
//
// The reader rewrites names the ZIP does not hold as UTF-8, so only their ASCII is compared. A CRC-32 is compared where
// both give one; an AES entry gives none.
func agrees(f *zip.File, e inspect.Entry) error {
	name := strings.ReplaceAll(strings.TrimSuffix(f.Name, "/"), "\n", "_")
	switch {
	case !bytes.Equal(asciiOf(name), asciiOf(e.Name)):
		return &corrupt{errors.New("the reader's names are not the directory's")}
	case e.Size < 0 || uint64(e.Size) != f.UncompressedSize64:
		return &corrupt{fmt.Errorf("an entry of %d bytes to the directory and %d to the reader",
			f.UncompressedSize64, e.Size)}
	case f.CRC32 != 0 && e.CRC != 0 && f.CRC32 != e.CRC:
		return &corrupt{errors.New("the reader's checksum is not the directory's")}
	}
	return nil
}

func asciiOf(s string) []byte {
	var b []byte
	for i := range len(s) {
		if s[i] < 0x80 {
			b = append(b, s[i])
		}
	}
	return b
}
