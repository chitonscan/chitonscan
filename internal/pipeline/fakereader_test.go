package pipeline

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"

	"github.com/ulikunitz/xz/lzma"

	"github.com/chitonscan/chitonscan/internal/inspect"
	"github.com/chitonscan/chitonscan/internal/obs"
)

// fakeReader stands in for the inspector's container reader. It opens a ZIP and an LZMA stream as they are; any other
// container is its format's signature and then a packed, in JSON.
type fakeReader struct {
	failure error                              // every request fails so
	midway  error                              // the content of an entry fails so
	after   error                              // what is said once the last entry is read
	change  func(n int, e *inspect.Entry) bool // false drops the entry
	jobs    []inspect.Container

	rarErr   error // the RAR command gives no version
	rarAsked int   // how often it was asked
}

const fakePassword = "sec ret"

// secrets is the passwords a test gives: the one, or none when it is empty.
func secrets[S ~string](p S) []obs.Secret {
	if p == "" {
		return nil
	}
	return []obs.Secret{obs.Secret(p)}
}

const bridge = "BRIDGE"

type packed struct {
	Entries    []packedEntry
	Closed     bool  // the listing needs the password
	Dictionary int64 `json:",omitempty"`
}

// blob is content that JSON carries as it is, which it does not a string that is not UTF-8.
type blob string

func (b blob) MarshalText() ([]byte, error) {
	return []byte(base64.StdEncoding.EncodeToString([]byte(b))), nil
}

func (b *blob) UnmarshalText(text []byte) error {
	raw, err := base64.StdEncoding.DecodeString(string(text))
	*b = blob(raw)
	return err
}

type packedEntry struct {
	Name           string
	Data           blob
	Encrypted, Dir bool  `json:",omitempty"`
	Size           int64 `json:",omitempty"` // what the listing declares, when not the content's
}

var magics = map[string]string{
	inspect.FormatRAR: "Rar!\x1a\x07\x01\x00", inspect.Format7z: signature7z, inspect.FormatCAB: "MSCF\x00\x00\x00\x00", inspect.FormatCPIO: "070701",
	inspect.FormatAr: "!<arch>\ndebian-binary\n", inspect.FormatSquashFS: "hsqs",
	inspect.FormatCompound: "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", inspect.FormatXar: "xar!",
	inspect.FormatVMDK: "KDMV" + zeroRun(80), inspect.FormatVHD: "conectix", inspect.FormatVHDX: "vhdxfile",
	inspect.FormatGPT: zeroRun(512) + "EFI PART", inspect.FormatNTFS: "\xeb\x52\x90NTFS    ",
	inspect.FormatHFS: zeroRun(1024) + "H+\x00\x04", inspect.FormatExt: zeroRun(1080) + "\x53\xef",
	inspect.FormatISO: zeroRun(32<<10+1) + "CD001", inspect.FormatUDF: zeroRun(32<<10+1) + "NSR02",
	// A boot sector with a partition table of one entry, and a FAT one.
	inspect.FormatMBR: zeroRun(446) + "\x00\x00\x00\x00\x83\x00\x00\x00\x01\x00\x00\x00\x01\x00\x00\x00" + zeroRun(48) +
		"\x55\xaa",
	inspect.FormatFAT: "\xeb\x3c\x90" + zeroRun(8) + "\x00\x02\x01" + zeroRun(2) + "\x02" + zeroRun(37) + "FAT12" +
		zeroRun(451) + "\x55\xaa",
}

func zeroRun(n int) string { return strings.Repeat("\x00", n) }

// pack is a container of format, as the fake reads it.
func pack(format string, p packed) []byte {
	b, err := json.Marshal(p)
	if err != nil {
		panic(err)
	}
	return append([]byte(magics[format]), b...)
}

type unpacked struct {
	listing inspect.Listing
	data    []string
	fault   []error // for each entry, what reading it meets
}

func corruptFault(text string) error {
	return &inspect.ContainerError{Kind: inspect.ErrorCorrupt, Text: text}
}

func (f *fakeReader) read(src io.Reader, job inspect.Container) (unpacked, error) {
	f.jobs = append(f.jobs, job)
	var u unpacked
	if f.failure != nil {
		return u, f.failure
	}
	b, err := io.ReadAll(src)
	if err != nil {
		return u, err
	}
	password := ""
	if slices.Contains(job.Passwords, fakePassword) {
		password = fakePassword
	}
	add := func(e inspect.Entry, data string, fault error) {
		u.listing.Entries, u.data, u.fault = append(u.listing.Entries, e), append(u.data, data), append(u.fault, fault)
	}
	switch job.Format {
	case inspect.FormatZIP:
		z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
		if err != nil {
			return u, corruptFault("zip")
		}
		for _, file := range z.File {
			raw, err := file.OpenRaw()
			if err != nil {
				return u, corruptFault("zip entry")
			}
			data, err := io.ReadAll(raw)
			if err != nil {
				return u, corruptFault("zip data")
			}
			var fault error
			switch {
			case file.Flags&1 != 0 && password != fakePassword:
				fault, data = &inspect.ContainerError{Kind: inspect.ErrorPassword}, nil
			case file.Method == 98:
				fault, data = &inspect.ContainerError{Kind: inspect.ErrorUnsupported}, nil
			case file.Method == zip.Deflate:
				data = nil // the walker reads these itself
			}
			add(inspect.Entry{Name: strings.TrimSuffix(file.Name, "/"), Size: int64(file.UncompressedSize64), //nolint:gosec // small
				CRC: file.CRC32, Encrypted: file.Flags&1 != 0}, string(data), fault)
		}
	case inspect.FormatLZMA:
		z, err := lzma.ReaderConfig{}.NewReader(bytes.NewReader(b))
		if err != nil {
			return u, corruptFault("lzma")
		}
		data, err := io.ReadAll(io.LimitReader(z, 4<<20))
		var fault error
		if err != nil {
			fault = corruptFault("lzma data")
		}
		add(inspect.Entry{Size: -1}, string(data), fault)
	default:
		magic := magics[job.Format]
		if (job.Format == inspect.FormatISO || job.Format == inspect.FormatUDF) && bytes.Contains(b, []byte(bridge)) {
			magic = bridge // a disc with both sets of marks: each view reads what follows them
		}
		// A RAR in a program is looked for at the offsets given, as the inspector does: the first that holds one.
		var base int64
		if job.Format == inspect.FormatRAR && len(job.Offsets) > 0 {
			found := false
			for _, off := range job.Offsets {
				if off >= 0 && off < int64(len(b)) && bytes.HasPrefix(b[off:], []byte(magic)) &&
					json.NewDecoder(bytes.NewReader(b[off+int64(len(magic)):])).Decode(&packed{}) == nil { // as 7-Zip lists it
					base, b, found = off, b[off:], true
					break
				}
			}
			if !found {
				return u, &inspect.ContainerError{Kind: inspect.ErrorNoRAR}
			}
		}
		at := bytes.Index(b, []byte(magic))
		if at < 0 {
			return u, corruptFault("no signature")
		}
		var p packed
		d := json.NewDecoder(bytes.NewReader(b[at+len(magic):]))
		if d.Decode(&p) != nil {
			return u, corruptFault("not packed")
		}
		if p.Closed && password != fakePassword {
			return u, &inspect.ContainerError{Kind: inspect.ErrorPassword}
		}
		u.listing.Offset, u.listing.Size = base+int64(at), int64(len(magic))+d.InputOffset()
		u.listing.Dictionary = p.Dictionary
		for _, e := range p.Entries {
			var fault error
			if e.Encrypted && password != fakePassword {
				fault, e.Data = &inspect.ContainerError{Kind: inspect.ErrorPassword}, ""
			}
			size := max(int64(len(e.Data)), e.Size)
			if fault != nil {
				size = 1
			}
			add(inspect.Entry{Name: e.Name, Size: size, Dir: e.Dir, Encrypted: e.Encrypted}, string(e.Data), fault)
		}
	}
	// As the inspector judges a listing.
	var total int64
	for _, e := range u.listing.Entries {
		total += max(e.Size, 0)
	}
	switch {
	case len(u.listing.Entries) > job.Limits.Entries:
		return u, &inspect.ContainerError{Kind: inspect.ErrorEntries}
	case total > job.Limits.Size:
		return u, &inspect.ContainerError{Kind: inspect.ErrorSize}
	case u.listing.Dictionary > job.Limits.Memory:
		return u, &inspect.ContainerError{Kind: inspect.ErrorMemory}
	}
	return u, nil
}

func (f *fakeReader) RARVersion(context.Context, string, int64) (string, error) {
	f.rarAsked++
	if f.rarErr != nil {
		return "", f.rarErr
	}
	return "fake-rar 1", nil
}

func (f *fakeReader) ListContainer(_ context.Context, src io.Reader, job inspect.Container) (inspect.Listing, error) {
	u, err := f.read(src, job)
	if err != nil {
		return inspect.Listing{}, err
	}
	return u.listing, nil
}

func (f *fakeReader) OpenContainer(_ context.Context, src io.Reader, job inspect.Container) (inspect.Entries, error) {
	u, err := f.read(src, job)
	if err != nil {
		return nil, err
	}
	return &fakeEntries{u: u, f: f}, nil
}

type fakeEntries struct {
	u    unpacked
	f    *fakeReader
	n    int
	late error // of an entry whose content was asked for, met after it as the trailer is
}

func (c *fakeEntries) Dictionary() int64      { return c.u.listing.Dictionary }
func (c *fakeEntries) Layout() inspect.Layout { return c.u.listing.Layout }
func (c *fakeEntries) Close() error           { return nil }

func (c *fakeEntries) Next() (inspect.Entry, io.Reader, error) {
	for c.n < len(c.u.data) {
		n := c.n
		c.n++
		e := c.u.listing.Entries[n]
		if c.f.change != nil && !c.f.change(n, &e) {
			continue
		}
		var body io.Reader = strings.NewReader(c.u.data[n])
		switch {
		case c.u.fault[n] != nil:
			c.late = c.u.fault[n]
			body = io.MultiReader(body, errorReader{c.u.fault[n]})
		case c.f.midway != nil:
			body = errorReader{c.f.midway}
		}
		return e, body, nil
	}
	if c.late != nil {
		return inspect.Entry{}, nil, c.late
	}
	if c.f.after != nil {
		return inspect.Entry{}, nil, c.f.after
	}
	return inspect.Entry{}, nil, io.EOF
}

type errorReader struct{ err error }

func (r errorReader) Read([]byte) (int, error) {
	if r.err == nil {
		return 0, errors.New("no error to give")
	}
	return 0, r.err
}
