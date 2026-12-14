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

	"github.com/chitonscan/chitonscan/internal/inspect"
	"github.com/chitonscan/chitonscan/internal/obs"
)

// The containers the inspector's reader opens: the worker does not parse them.

// containerFormats are the format the reader is told to open each kind as.
var containerFormats = map[string]string{
	sigSevenZip: inspect.Format7z, sigCAB: inspect.FormatCAB, sigCPIO: inspect.FormatCPIO, sigDEB: inspect.FormatAr,
	sigSquashFS: inspect.FormatSquashFS, sigLZMA: inspect.FormatLZMA,
}

// containerJob asks for what l still allows.
func containerJob(format string, l *limits, password obs.Secret) inspect.Container {
	return inspect.Container{Format: format, Password: password, Limits: inspect.Limits{
		Entries: int(max(int64(l.entries)-l.counted, 0)), Size: l.size - l.expanded, Memory: l.memory - l.held,
	}}
}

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
	o.entries, err = p.inspector.OpenContainer(ctx, o.s, containerJob(format, l, password))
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

// containerMembers is members for the formats the inspector reads. With gaps, the bytes before and after a 7-Zip
// archive are given too.
func (p *Pipeline) containerMembers(ctx context.Context, kind string, r Reader, l *limits, password obs.Secret,
	gaps bool, fn func(member) error) error {
	format := containerFormats[kind]
	o, err := p.openContainer(ctx, format, r, l, password)
	if err != nil {
		return err
	}
	defer o.close()
	for {
		e, body, err := o.next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if format == inspect.FormatLZMA {
			// One compressed stream, so a TAR in it is one archive with it.
			if err := tarOrOne(ctx, body, o.s, fn); err != nil {
				return err
			}
			// What the reader says of the stream comes with its end.
			if _, err := io.Copy(io.Discard, body); err != nil {
				return err
			}
			continue
		}
		m := member{name: e.Name, size: e.Size, encrypted: e.Encrypted && password == ""}
		if !e.Dir && e.Size != 0 {
			m.r = body
		}
		if err := fn(m); err != nil {
			return err
		}
	}
	layout := o.entries.Layout()
	if !gaps || format != inspect.Format7z || layout.Size <= 0 {
		return nil
	}
	s := &source{at: newReaderAt(ctx, r)}
	from := min(max(layout.Offset, 0), r.Size())
	taken := []span{{from, from + min(layout.Size, r.Size()-from)}}
	return gapMembers(ctx, s, between(taken, r.Size()), fn)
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
