package inspect

import (
	"archive/tar"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/chitonscan/chitonscan/internal/obs"
)

// The formats a container is opened as, each 7-Zip's name for it. The reader is always told which, so that it never
// descends into one found inside another.
const (
	Format7z       = "7z"
	FormatZIP      = "zip"
	FormatCAB      = "cab"
	FormatCPIO     = "cpio"
	FormatAr       = "ar" // a DEB package
	FormatSquashFS = "squashfs"
	FormatLZMA     = "lzma"
	FormatCompound = "Compound" // an MSI package
	FormatXar      = "Xar"
	FormatISO      = "Iso"
	FormatUDF      = "Udf"
	FormatVMDK     = "VMDK"
	FormatVHD      = "VHD"
	FormatVHDX     = "VHDX"
	FormatGPT      = "GPT"
	FormatMBR      = "MBR"
	FormatFAT      = "FAT"
	FormatExt      = "Ext"
	FormatNTFS     = "NTFS"
	FormatHFS      = "HFS"
)

// FormatRAR is a RAR, which the operator's command extracts: it is opened through /rar, and is not one of formats.
const FormatRAR = "rar"

var formats = []string{Format7z, FormatZIP, FormatCAB, FormatCPIO, FormatAr, FormatSquashFS, FormatLZMA,
	FormatCompound, FormatXar, FormatISO, FormatUDF, FormatVMDK, FormatVHD, FormatVHDX, FormatGPT, FormatMBR,
	FormatFAT, FormatExt, FormatNTFS, FormatHFS}

// Limits bound one reading of a container.
type Limits struct {
	Entries int
	Size    int64 // of all the entries' content
	Memory  int64 // what is left of archive.decoder_memory
}

// Container is one to be read.
type Container struct {
	Format string
	// Passwords are tried in order, at most MaxPasswords: an archive, and for 7-Zip each of its entries, is opened with
	// the first that opens it. None for a container that needs none.
	Passwords []obs.Secret
	Limits    Limits
	// For FormatRAR: the operator's command (an absolute path in the inspector), the limits of its runs, and the offsets
	// of the Rar! marks of a program that has one appended; none for an artefact that is a RAR itself.
	Command    string
	RARTimeout time.Duration
	RARScratch int64
	Offsets    []int64
}

// Entry is one entry of a container.
type Entry struct {
	Name      string `json:"-"`    // the bytes the container holds, but for line feeds, which become "_"
	Size      int64  `json:"size"` // -1 when the container does not say
	Dir       bool   `json:"dir,omitempty"`
	Link      bool   `json:"link,omitempty"` // a symbolic link, which nothing extracts
	Encrypted bool   `json:"encrypted,omitempty"`
	CRC       uint32 `json:"crc,omitempty"` // CRC-32; 0 when the container gives none
}

// wireEntry is an Entry as it is sent: its name need not be UTF-8, which a JSON string must be.
type wireEntry struct {
	Name []byte `json:"name"`
	plainEntry
}

type plainEntry Entry

// MarshalJSON sends the name as bytes.
func (e Entry) MarshalJSON() ([]byte, error) {
	return json.Marshal(wireEntry{[]byte(e.Name), plainEntry(e)})
}

// UnmarshalJSON reads what MarshalJSON writes.
func (e *Entry) UnmarshalJSON(b []byte) error {
	var w wireEntry
	if err := json.Unmarshal(b, &w); err != nil {
		return err
	}
	*e = Entry(w.plainEntry)
	e.Name = string(w.Name)
	return nil
}

// Layout is where the container lies in what was given as it, as 7-Zip reports: bytes before it, and its own size,
// which is 0 when 7-Zip does not say.
type Layout struct {
	Offset int64 `json:"offset"`
	Size   int64 `json:"size"`
}

// Listing is a container's entries, without their content.
type Listing struct {
	Entries []Entry `json:"entries"`
	Layout
	// Dictionary is the largest dictionary the listing declares; 0 when it declares none.
	Dictionary int64 `json:"dictionary"`
}

// MaxPasswords is how many passwords a container may be given.
const MaxPasswords = 10

// What can be wrong with a container. Anything else that fails is the inspector's failure, and says nothing of it.
const (
	ErrorCorrupt     = "corrupt"     // it cannot be read
	ErrorPassword    = "password"    // it is encrypted, and the password given, or none, does not open it
	ErrorUnsupported = "unsupported" // it uses a method 7-Zip does not implement
	ErrorMemory      = "memory"      // it needs more than the memory limit
	ErrorEntries     = "entries"     // it holds more entries than the limit
	ErrorSize        = "size"        // its entries expand to more than the limit
	ErrorNoRAR       = "norar"       // none of the marks offered is a RAR that 7-Zip lists
)

// ContainerError is a fault of the container, or a limit it passes.
type ContainerError struct {
	Kind string `json:"kind"`
	Text string `json:"text"`
}

func (e *ContainerError) Error() string { return "inspect: container: " + e.Kind + ": " + e.Text }

// The header that carries the password, and the one that carries the dictionary; the records of an entry in the
// answer's tar stream. An entry's content comes in pieces, each a member of the tar stream of its own, since its size
// is not always known and it can end early.
const (
	passwordHeader   = "Chitonscan-Password" //nolint:gosec // the header's name
	dictionaryHeader = "Chitonscan-Dictionary"
	versionHeader    = "Chitonscan-Version" // the RAR command's, on every answer of /rar
	entryRecord      = "CHITON.entry"       // the Entry, as JSON, on its first piece
	moreRecord       = "CHITON.more"        // on every piece but its last
)

// trailer ends the answer, after the tar stream.
type trailer struct {
	Entries int   `json:"entries"`
	Bytes   int64 `json:"bytes"` // of their content
	Layout
	Error *ContainerError `json:"error,omitempty"`
}

// post sends a container to the inspector. A failure to read src is returned as src gave it, wrapped.
func (c *Client) post(ctx context.Context, src io.Reader, job Container, list bool) (*http.Response, error) {
	if len(job.Passwords) > MaxPasswords || slices.Contains(job.Passwords, "") {
		return nil, fmt.Errorf("inspect: at most %d passwords, none of them empty", MaxPasswords)
	}
	q := c.query()
	path := "/container"
	if job.Format == FormatRAR {
		path = "/rar"
		q.Set("command", job.Command)
		q.Set("rar_timeout", job.RARTimeout.String())
		q.Set("rar_scratch", strconv.FormatInt(job.RARScratch, 10))
		if len(job.Offsets) > 0 {
			offsets := make([]string, len(job.Offsets))
			for i, o := range job.Offsets {
				offsets[i] = strconv.FormatInt(o, 10)
			}
			q.Set("offsets", strings.Join(offsets, ","))
		}
	} else {
		q.Set("format", job.Format)
	}
	q.Set("entries", strconv.Itoa(job.Limits.Entries))
	q.Set("size", strconv.FormatInt(job.Limits.Size, 10))
	q.Set("memory", strconv.FormatInt(job.Limits.Memory, 10))
	if list {
		q.Set("list", "1")
	}
	u := url.URL{Scheme: "http", Host: "inspector", Path: path, RawQuery: q.Encode()}
	source := &sourceReader{r: src}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), io.NopCloser(source))
	if err != nil {
		return nil, err
	}
	for _, p := range job.Passwords {
		req.Header.Add(passwordHeader, base64.StdEncoding.EncodeToString([]byte(string(p))))
	}
	resp, err := c.http.Do(req)
	switch {
	case err != nil && source.err != nil:
		return nil, fmt.Errorf("inspect: reading the container: %w", source.err)
	case err != nil:
		return nil, fmt.Errorf("inspect: /container: %w", err)
	case resp.StatusCode == http.StatusOK:
		return resp, nil
	}
	defer func() { _ = resp.Body.Close() }()
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, errorKept))
	var fault ContainerError
	if resp.StatusCode == http.StatusUnprocessableEntity && json.Unmarshal(msg, &fault) == nil && fault.Kind != "" {
		return nil, &fault
	}
	return nil, fmt.Errorf("inspect: /container: %s: %s", resp.Status, msg)
}

// ListContainer reads a container's listing, extracting nothing.
func (c *Client) ListContainer(ctx context.Context, src io.Reader, job Container) (Listing, error) {
	resp, err := c.post(ctx, src, job, true)
	if err != nil {
		return Listing{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	var l Listing
	if err := json.NewDecoder(resp.Body).Decode(&l); err != nil {
		return Listing{}, fmt.Errorf("inspect: /container: %w", err)
	}
	return l, nil
}

// Entries reads an opened container's entries, in its order.
type Entries interface {
	// Next returns the next entry and its content, which is to be read before Next is called again; what is left of it
	// is passed over. It returns io.EOF after the last, and a *ContainerError when the container turns out to be at
	// fault, which the content of the entry before may already have met.
	Next() (Entry, io.Reader, error)
	// Dictionary is the largest dictionary the listing declares, which is in use while the container is open.
	Dictionary() int64
	// Layout is where the container lies, once Next has returned io.EOF.
	Layout() Layout
	// Close ends the job: the inspector stops reading a container that is not read to its end.
	Close() error
}

// contents is Entries read from the inspector's answer.
type contents struct {
	dictionary int64
	version    string // of the RAR command
	layout     Layout

	body    io.ReadCloser
	tar     *tar.Reader
	open    bool // the last entry's pieces are not all read
	more    bool // another piece follows the one being read
	entries int
	size    int64 // of the content read
	left    int64 // of the entry being read; negative when its size is not given
	ended   error // what the trailer said, once it is read
}

// OpenContainer starts reading a container's entries. Close must be called.
func (c *Client) OpenContainer(ctx context.Context, src io.Reader, job Container) (Entries, error) {
	resp, err := c.post(ctx, src, job, false)
	if err != nil {
		return nil, err
	}
	dictionary, err := strconv.ParseInt(resp.Header.Get(dictionaryHeader), 10, 64)
	if err != nil || dictionary < 0 {
		_ = resp.Body.Close()
		return nil, errors.New("inspect: /container: the answer names no dictionary")
	}
	ct := &contents{dictionary: dictionary, body: resp.Body, tar: tar.NewReader(resp.Body)}
	if job.Format == FormatRAR {
		if ct.version = resp.Header.Get(versionHeader); ct.version == "" {
			_ = resp.Body.Close()
			return nil, errors.New("inspect: /rar: the answer names no version of the command")
		}
	}
	return ct, nil
}

// Versioned is what the entries of a RAR are: they say which version of the operator's command read them.
type Versioned interface {
	// Version is the first line the command prints when run with no arguments.
	Version() string
}

func (c *contents) Version() string { return c.version }

func (c *contents) Dictionary() int64 { return c.dictionary }
func (c *contents) Layout() Layout    { return c.layout }
func (c *contents) Close() error      { return c.body.Close() }

// Next returns the next entry and its content.
func (c *contents) Next() (Entry, io.Reader, error) {
	if c.ended != nil {
		return Entry{}, nil, c.ended
	}
	for c.open {
		if _, err := io.Copy(io.Discard, content{c}); err != nil {
			return Entry{}, nil, err
		}
	}
	h, err := c.tar.Next()
	if errors.Is(err, io.EOF) {
		return Entry{}, nil, c.end()
	}
	if err != nil {
		return Entry{}, nil, fmt.Errorf("inspect: /container: %w", noEOF(err))
	}
	var e Entry
	if err := json.Unmarshal([]byte(h.PAXRecords[entryRecord]), &e); err != nil {
		return Entry{}, nil, fmt.Errorf("inspect: /container: an entry: %w", err)
	}
	c.entries++
	c.left = e.Size
	c.open, c.more = true, h.PAXRecords[moreRecord] != ""
	return e, content{c}, nil
}

// end reads what follows the tar stream, once: Next asks no more of an answer that has ended. An answer without it was
// cut short.
func (c *contents) end() error {
	c.ended = c.readTrailer()
	return c.ended
}

func (c *contents) readTrailer() error {
	var t trailer
	if err := json.NewDecoder(c.body).Decode(&t); err != nil {
		return fmt.Errorf("inspect: /container: the answer was cut short: %w", noEOF(err))
	}
	switch {
	case t.Error != nil:
		return t.Error
	case t.Entries != c.entries || t.Bytes != c.size:
		return fmt.Errorf("inspect: /container: %d entries of %d bytes came, of %d of %d",
			c.entries, c.size, t.Entries, t.Bytes)
	}
	c.layout = t.Layout
	return io.EOF
}

// content is the content of the entry being read.
type content struct{ c *contents }

func (r content) Read(p []byte) (int, error) {
	c := r.c
	for c.open {
		n, err := c.tar.Read(p)
		switch {
		case n > 0:
			c.size += int64(n)
			c.left -= int64(n)
			return n, nil
		case errors.Is(err, io.EOF) && c.more:
			h, err := c.tar.Next()
			if err != nil {
				return 0, fmt.Errorf("inspect: /container: an entry's next piece: %w", noEOF(err))
			}
			c.more = h.PAXRecords[moreRecord] != ""
		case errors.Is(err, io.EOF):
			c.open = false
			if c.left > 0 {
				return 0, c.short()
			}
		case err != nil:
			return 0, fmt.Errorf("inspect: /container: %w", err)
		}
	}
	return 0, io.EOF
}

// short is what an entry that ends before its size means. The inspector sends nothing after one but the trailer, which
// says why.
func (c *contents) short() error {
	if _, err := c.tar.Next(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("inspect: /container: after a short entry: %w", noEOF(err))
	}
	if err := c.end(); !errors.Is(err, io.EOF) {
		return err
	}
	return fmt.Errorf("inspect: /container: a short entry: %w", io.ErrUnexpectedEOF)
}
