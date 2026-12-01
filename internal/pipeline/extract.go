package pipeline

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"unicode"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/engine"
)

// Extraction of archives larger than the engine's largest file (FR-9). The worker walks the archive
// itself and sends each entry to the engine from memory: nothing is written to disk under an entry's
// name, so a path such as ../../etc/passwd can do no harm, and the entry's name is only a label.

// What an artefact or an entry is, recognised by its first bytes and never by its name.
type akind int

const (
	kindNone akind = iota
	kindGzip
	kindZip
	kindTar
	kindZstd
	kindXz
	kindBzip2
	kind7z
	kindRar
)

// sniffLen is enough to recognise a tar, whose magic is at byte 257.
const sniffLen = 512

func sniff(b []byte) akind {
	switch {
	case len(b) >= 2 && b[0] == 0x1f && b[1] == 0x8b:
		return kindGzip
	case len(b) >= 4 && b[0] == 'P' && b[1] == 'K' && b[2] == 3 && b[3] == 4:
		return kindZip
	case len(b) >= 4 && b[0] == 0x28 && b[1] == 0xb5 && b[2] == 0x2f && b[3] == 0xfd:
		return kindZstd
	case len(b) >= 6 && string(b[:6]) == "\xfd7zXZ\x00":
		return kindXz
	case len(b) >= 3 && string(b[:3]) == "BZh":
		return kindBzip2
	case len(b) >= 6 && string(b[:6]) == "7z\xbc\xaf\x27\x1c":
		return kind7z
	case len(b) >= 4 && string(b[:4]) == "Rar!":
		return kindRar
	case len(b) >= 262 && string(b[257:262]) == "ustar":
		return kindTar
	}
	return kindNone
}

// randomAccess is true for the formats that are read by ranges, on a staged copy: a zip and a 7z.
func (k akind) randomAccess() bool { return k == kindZip || k == kind7z }

// compressed is true for the streams that are decompressed and inspected again: what is inside may be a tar.
func (k akind) compressed() bool {
	return k == kindGzip || k == kindZstd || k == kindXz || k == kindBzip2
}

// opens is whether the extractor opens a format: tar, gzip, zstd, xz, bzip2, zip and 7z, and a RAR only when the operator has
// set a command for it.
func (p *Pipeline) opens(k akind) bool {
	switch k {
	case kindGzip, kindZip, kindTar, kindZstd, kindXz, kindBzip2, kind7z:
		return true
	case kindRar:
		return p.Cfg.RarCommand != ""
	}
	return false
}

const (
	maxPathBytes = 4096 // a longer in-archive path is the ExtractPath limit
	labelMax     = 1024 // a name in a finding is shortened to this many characters

)

// The names of the limits that end an extraction, as they appear in the finding.
const (
	limDepth   = "ExtractDepth"
	limEntries = "ExtractEntries"
	limSize    = "ExtractSize"
	limRatio   = "ExtractRatio"
	limPath    = "ExtractPath"
	limTime    = "ExtractTime"
	limFormat  = "ExtractFormat" // the archive, or an entry in it, could not be read
	limDecoder = "decoder"       // a decompressor needed more memory than CHITOND_DECODER_MEMORY allows
)

// rejectErr is a password-protected archive: the walk stops at its first encrypted entry, which it
// does not expand, and the job ends as rejected. path is that entry's path.
type rejectErr struct{ path string }

func (e rejectErr) Error() string { return "extract: encrypted entry" }

// limitErr is a budget that ended the walk.
type limitErr struct{ name string }

func (e limitErr) Error() string { return "extract: " + e.name }

// hit is the end of a walk: the engine found something, or answered with an error, at path.
type hit struct {
	reply engine.Reply
	path  string
}

// walker holds the state of one extraction.
type walker struct {
	r   *run
	cfg config.Worker

	entries  int
	expanded int64        // bytes of entries sent to the engine so far
	inflated int64        // bytes the decompressors have produced so far, whether or not they reached the engine
	packedFn func() int64 // the size of the artefact as fetched, which the ratio is measured against
	tmpBytes int64        // bytes of entries copied aside in the scratch directory, which are bounded by the largest file
	// readErr is why the last read of an entry failed, which is not the engine's fault.
	readErr error

	unread bool // an entry used a compression method the extractor cannot open
	rar    bool // a RAR inside the archive was not opened, because no command is set, and was scanned as an ordinary entry
	nested bool // a zip or a 7z inside the archive could not be opened, and was scanned as an ordinary entry
	chunks int  // the chunks of the entries that needed more than one

	buf *[]byte

	// u is set when the archive is fanned out: entries go to bundles in the spool instead of to the engine.
	u *fanner
	// check is set when the walk is the bomb check (bombcheck.go): nothing is sent to the engine.
	check *checkState
}

// encrypted is the encrypted-entry decision (scan pipeline, step 4a): every encrypted entry the walk meets, inline, in
// a walk that fans out or in a bundle, comes here. In this version it always rejects, so the walk stops at the first one, before
// anything in it is expanded. A later version that handles password-protected archives changes only this.
func (w *walker) encrypted(path string) error {
	if w.check != nil {
		return errCheckDone // the engine rejects it: the check has nothing to add
	}
	return rejectErr{path: path}
}

var chunkBuffers sync.Pool

// buffer is the chunk buffer, which is reused by the jobs that follow.
func (w *walker) buffer() []byte {
	n := int(w.cfg.StreamChunk + w.cfg.ChunkOverlap)
	if p, ok := chunkBuffers.Get().(*[]byte); ok && cap(*p) >= n {
		w.buf = p
	} else {
		b := make([]byte, n)
		w.buf = &b
	}
	return (*w.buf)[:n]
}

func (w *walker) release() {
	if w.buf != nil {
		chunkBuffers.Put(w.buf)
		w.buf = nil
	}
}

// scanArchive extracts and scans the staged artefact. The reply is Clean, a detection with the path
// of the entry in r.hitPath, or a limit pseudo-signature when a budget ended the walk.
func (r *run) scanArchive(ctx context.Context, src walkSrc) (engine.Reply, error) {
	w := &walker{r: r, cfg: r.p.Cfg}
	defer w.release()
	h, err := src.walk(ctx, w, r.job.Name)
	r.res.Chunks = w.chunks
	if w.rar {
		r.rar = true
	}
	if w.nested {
		r.someNested = true
	}
	// What a later job would see from the staged file alone cannot rebuild these findings.
	r.noCache = w.rar || w.nested || h != nil

	var (
		le limitErr
		re rejectErr
	)
	switch {
	case errors.As(err, &le):
		return limitReply(le.name), nil
	case errors.As(err, &re):
		r.hitPath = re.path
		return engine.Reply{Kind: engine.Found, Signature: engine.EncryptedPrefix + ".Zip"}, nil
	case err != nil:
		return engine.Reply{}, err
	case h != nil:
		if h.reply.Kind == engine.Found {
			r.hitPath = h.path
		}
		return h.reply, nil
	case w.unread:
		return limitReply(limFormat), nil
	}
	return engine.Reply{Kind: engine.Clean}, nil
}

func limitReply(name string) engine.Reply {
	return engine.Reply{Kind: engine.Found, Signature: engine.LimitPrefix + "." + name}
}

// tick ends the walk when the job's time is up or the job was cancelled.
func (w *walker) tick(ctx context.Context) error {
	if ctx.Err() == nil {
		return nil
	}
	if errors.Is(context.Cause(ctx), context.DeadlineExceeded) {
		return limitErr{limTime}
	}
	return context.Cause(ctx)
}

// stream walks an archive of kind tar, or a compressed stream (gzip, zstd, xz or bzip2) that is read from rd, at nesting depth depth.
func (w *walker) stream(ctx context.Context, rd io.Reader, kind akind, path string, depth int) (*hit, error) {
	if depth > w.cfg.ArchiveDepth {
		return nil, limitErr{limDepth}
	}
	switch kind {
	case kindGzip:
		zr, err := gzip.NewReader(rd)
		if err != nil {
			return nil, w.readFailure(ctx, err)
		}
		defer zr.Close()
		// What is inside is inspected again; it has no name of its own.
		return w.content(ctx, &inflateReader{w: w, ctx: ctx, r: zr}, path, -1, depth)
	case kindZstd:
		zr, err := zstd.NewReader(rd, zstd.WithDecoderMaxMemory(uint64(w.cfg.DecoderMemory)), zstd.WithDecoderConcurrency(1))
		if err != nil {
			return nil, w.readFailure(ctx, err)
		}
		defer zr.Close()
		return w.content(ctx, &inflateReader{w: w, ctx: ctx, r: zr}, path, -1, depth)
	case kindXz:
		zr, err := xz.ReaderConfig{DictCap: int(w.cfg.DecoderMemory)}.NewReader(rd)
		if err != nil {
			return nil, w.readFailure(ctx, w.decoderFailure(err))
		}
		return w.content(ctx, &inflateReader{w: w, ctx: ctx, r: zr}, path, -1, depth)
	case kindBzip2:
		return w.content(ctx, &inflateReader{w: w, ctx: ctx, r: bzip2.NewReader(rd)}, path, -1, depth)
	case kindTar:
		tr := tar.NewReader(rd)
		for {
			if err := w.tick(ctx); err != nil {
				return nil, err
			}
			hdr, err := tr.Next()
			if err == io.EOF {
				return nil, nil
			}
			if err != nil {
				return nil, w.readFailure(ctx, err)
			}
			if err := w.count(len(hdr.Name)); err != nil {
				return nil, err
			}
			// Links, devices, directories and the rest are never followed. A sparse or contiguous file
			// is a file: skipping it would let anything hide there and the artefact be reported clean.
			if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeGNUSparse && hdr.Typeflag != tar.TypeCont {
				continue
			}
			if w.check != nil {
				if err := w.check.declare(w, hdr.Size); err != nil {
					return nil, err
				}
			}
			if h, err := w.content(ctx, tr, joinPath(path, hdr.Name), hdr.Size, depth); h != nil || err != nil {
				return h, err
			}
		}
	}
	return nil, limitErr{limFormat}
}

// zip walks a zip by random access, which includes zip64.
func (w *walker) zip(ctx context.Context, ra io.ReaderAt, size int64, path string, depth int) (*hit, error) {
	if depth > w.cfg.ArchiveDepth {
		return nil, limitErr{limDepth}
	}
	if n, ok := zipEntries(ra, size); ok && n > uint64(w.cfg.ArchiveEntries) {
		return nil, limitErr{limEntries}
	}
	zr, err := zip.NewReader(ra, size)
	if err != nil {
		return nil, limitErr{limFormat}
	}
	if w.check != nil {
		if err := w.check.zipDirectory(w, zr); err != nil {
			return nil, err
		}
	}
	// A password-protected archive is rejected at its first encrypted entry, before anything in it is expanded.
	for _, f := range zr.File {
		if f.Flags&1 != 0 || f.Method == 99 {
			return nil, w.encrypted(joinPath(path, f.Name))
		}
	}
	for _, f := range zr.File {
		if err := w.tick(ctx); err != nil {
			return nil, err
		}
		if w.check == nil { // the check counted the directory already
			if err := w.count(len(f.Name)); err != nil {
				return nil, err
			}
		}
		if !f.Mode().IsRegular() {
			continue // directories, links and the rest
		}
		rc, err := f.Open()
		if err != nil { // a compression method the extractor cannot open
			w.unread = true
			continue
		}
		h, err := w.content(ctx, &inflateReader{w: w, ctx: ctx, r: rc}, joinPath(path, f.Name), int64(f.UncompressedSize64), depth)
		_ = rc.Close()
		if h != nil || err != nil {
			return h, err
		}
	}
	return nil, nil
}

// count charges an entry against the entry and path budgets.
func (w *walker) count(pathLen int) error {
	w.entries++
	if w.entries > w.cfg.ArchiveEntries {
		return limitErr{limEntries}
	}
	if pathLen > maxPathBytes {
		return limitErr{limPath}
	}
	return nil
}

// content scans what rd holds, which is an entry of an archive at depth depth (or what a gzip held).
// An archive inside is opened one level deeper. size is -1 when it is not known.
func (w *walker) content(ctx context.Context, rd io.Reader, path string, size int64, depth int) (*hit, error) {
	br := bufio.NewReaderSize(rd, sniffLen)
	head, perr := br.Peek(sniffLen)
	if perr != nil && perr != io.EOF && w.readErr != nil {
		// The stream failed before it could be recognised, and a second read of it would not say why.
		return nil, w.readFailure(ctx, w.readErr)
	}
	switch kind := sniff(head); {
	case kind == kindTar || kind.compressed():
		return w.stream(ctx, br, kind, path, depth+1)
	case kind.randomAccess():
		return w.nestedRandom(ctx, br, kind, path, size, depth)
	case kind == kindRar:
		if w.cfg.RarCommand != "" && w.check == nil {
			return w.nestedRar(ctx, br, path, size, depth)
		}
		w.rar = true // scanned as an ordinary entry, and reported as not opened
	}
	return w.leaf(ctx, br, path, size)
}

// nestedRandom opens a zip or a 7z that is an entry of an archive. It needs random access, so it is copied aside
// in the scratch directory (as unpack-<job key>-*, never under its own name) and opened there. What is
// copied aside at once is bounded by the largest file, however deep the nesting; a zip that would not
// fit in what is left is scanned like any other entry: by the engine, or in chunks.
func (w *walker) nestedRandom(ctx context.Context, rd io.Reader, kind akind, path string, size int64, depth int) (*hit, error) {
	if depth+1 > w.cfg.ArchiveDepth {
		return nil, limitErr{limDepth}
	}
	room := w.cfg.MaxFileBytes - w.tmpBytes
	if size > room || size == 0 {
		w.nested = true
		return w.leaf(ctx, rd, path, size)
	}
	tmp, err := os.CreateTemp(w.cfg.WorkDir, "unpack-"+w.r.job.Key+"-")
	if err != nil {
		return nil, errNoScratch
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	// The copy stops one byte past the size the entry declared: an entry that holds more than its header said is damaged, or a bomb,
	// and ends the scan at once, having written no more than it declared. One of unknown size stops past the room there is.
	limit := room
	if size > 0 {
		limit = size
	}
	src := &readErrs{r: rd}
	n, err := io.Copy(tmp, io.LimitReader(src, limit+1))
	switch {
	case err != nil && w.readErr != nil:
		return nil, w.readFailure(ctx, w.readErr)
	case err != nil && src.err != nil: // the entry could not be read: its decompressor or its archive refused it
		if w.check != nil && errors.Is(src.err, zip.ErrFormat) {
			w.check.overDeclared = true // the zip reader refuses an entry that holds more than it declared
		}
		return nil, w.readFailure(ctx, src.err)
	case err != nil:
		return nil, errNoScratch
	case size > 0 && n > size:
		if w.check != nil {
			w.check.overDeclared = true
		}
		return nil, limitErr{limFormat}
	}
	if n > room { // more than it said: scan what there is as an ordinary entry
		w.nested = true
		return w.leaf(ctx, io.MultiReader(io.NewSectionReader(tmp, 0, n), rd), path, -1)
	}
	w.tmpBytes += n
	defer func() { w.tmpBytes -= n }()
	return w.randomAccess(ctx, tmp, kind, n, path, depth+1)
}

// randomAccess walks a zip or a 7z read by ranges.
func (w *walker) randomAccess(ctx context.Context, ra io.ReaderAt, kind akind, size int64, path string, depth int) (*hit, error) {
	if kind == kind7z {
		return w.sevenzip(ctx, ra, size, path, depth)
	}
	return w.zip(ctx, ra, size, path, depth)
}

// leaf sends one entry to the engine.
func (w *walker) leaf(ctx context.Context, rd io.Reader, path string, size int64) (*hit, error) {
	if size == 0 {
		return nil, nil
	}
	if w.u != nil {
		return w.u.leaf(ctx, rd, path, size)
	}
	if w.check != nil {
		return nil, w.check.leaf(rd, size)
	}
	br := &budgetReader{w: w, ctx: ctx, r: rd, max: size}
	if m := w.r.p.Metrics; m != nil {
		m.ArchiveEntries.Inc()
	}
	if size > 0 && size <= w.cfg.StreamWholeMax {
		if err := w.ready(ctx, size); err != nil {
			return nil, err
		}
		reply, err := w.r.p.Engine.ScanStream(ctx, br)
		return w.result(ctx, reply, err, path)
	}
	return w.chunked(ctx, br, path)
}

// chunked scans an entry too large to send whole, or of unknown size, as overlapping chunks built
// from the stream: a buffer of one chunk is sent, its last overlap kept, and the rest refilled.
// Memory is bounded by the buffer, never by the entry. An entry that ends inside the first chunk
// is one scan and has full coverage.
func (w *walker) chunked(ctx context.Context, rd io.Reader, path string) (*hit, error) {
	o := int(w.cfg.ChunkOverlap)
	buf := w.buffer()
	n, err := io.ReadFull(rd, buf)
	count := 0
	for {
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return nil, w.readFailure(ctx, err)
		}
		if n == 0 {
			break
		}
		if err := w.ready(ctx, int64(n)); err != nil {
			return nil, err
		}
		reply, serr := w.r.p.Engine.ScanStream(ctx, bytes.NewReader(buf[:n]))
		if m := w.r.p.Metrics; m != nil && serr == nil {
			m.ChunksScanned.Inc()
		}
		count++
		if h, err := w.result(ctx, reply, serr, path); h != nil || err != nil {
			if count > 1 {
				w.chunks += count
			}
			return h, err
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF { // that was the last chunk
			break
		}
		copy(buf, buf[n-o:n])
		var m int
		m, err = io.ReadFull(rd, buf[o:])
		if m == 0 && err == io.EOF { // the entry ended on a boundary: the overlap was already scanned
			break
		}
		n = o + m
	}
	if count > 1 {
		w.chunks += count
	}
	return nil, nil
}

// ready waits for the engine to answer and for room for size bytes in its temporary volume. A stream
// that has begun cannot be sent again, so the engine is checked before it starts.
func (w *walker) ready(ctx context.Context, size int64) error {
	_, err := w.r.engineRetry(ctx, func() (engine.Reply, error) { return engine.Reply{}, w.r.p.Engine.Ping(ctx) })
	if err != nil {
		return w.engineFailure(ctx, err)
	}
	if err := w.r.waitForRoom(ctx, size); err != nil {
		return w.engineFailure(ctx, err)
	}
	return nil
}

// result turns what the engine said about one entry or chunk into a hit, an error, or neither.
func (w *walker) result(ctx context.Context, reply engine.Reply, err error, path string) (*hit, error) {
	if err != nil {
		if w.readErr != nil { // the entry could not be read: that is not the engine's fault
			return nil, w.readFailure(ctx, w.readErr)
		}
		return nil, w.engineFailure(ctx, err)
	}
	if reply.Kind == engine.Clean {
		return nil, nil
	}
	return &hit{reply: reply, path: path}, nil
}

func (w *walker) engineFailure(ctx context.Context, err error) error {
	if e := w.tick(ctx); e != nil {
		return e
	}
	if errors.Is(err, errNoScratch) {
		return errNoScratch
	}
	return errUnavailable
}

// readFailure is what a failed read of the archive means: a budget, the end of the job's time, or a
// damaged archive, which is not fully scanned.
func (w *walker) readFailure(ctx context.Context, err error) error {
	var le limitErr
	if errors.As(err, &le) {
		return le
	}
	if e := w.tick(ctx); e != nil {
		return e
	}
	return limitErr{limFormat}
}

// budgetReader charges the bytes of an entry to the size and ratio budgets as they are read, so a
// bomb is stopped part-way, and checks an entry against the size it declared.
type budgetReader struct {
	w   *walker
	ctx context.Context
	r   io.Reader
	n   int64
	max int64 // the declared size, or -1
}

func (b *budgetReader) Read(p []byte) (int, error) {
	w := b.w
	if err := w.tick(b.ctx); err != nil {
		w.readErr = err
		return 0, err
	}
	n, err := b.r.Read(p)
	b.n += int64(n)
	w.expanded += int64(n)
	if b.max >= 0 && b.n > b.max { // more than the header said
		err = limitErr{limFormat}
	} else if e := w.over(w.expanded); e != nil {
		err = e
	}
	if err != nil && err != io.EOF {
		w.readErr = err
	}
	return n, err
}

// joinPath is the path of an entry: the artefact's name, then ! and the entry's path, and so on
// for each archive inside. The entry's name is only a label: control characters are removed and it
// is shortened.
func joinPath(parent, name string) string {
	name = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, name)
	if rs := []rune(name); len(rs) > labelMax {
		name = string(rs[:labelMax])
	}
	return parent + "!" + name
}

// packedBytes is the size of the artefact as fetched, or, for one that streams in, how much of it has been read.
func (w *walker) packedBytes() int64 {
	if w.packedFn == nil {
		return 1
	}
	return w.packedFn()
}

// over is the size and ratio budgets applied to a running total of expanded bytes.
func (w *walker) over(total int64) error {
	switch {
	case total > w.cfg.ArchiveSize:
		return limitErr{limSize}
	case total > w.cfg.ArchiveRatioAfter && total/max(w.packedBytes(), 1) > int64(w.cfg.ArchiveRatio):
		return limitErr{limRatio}
	}
	return nil
}

// readErrs remembers the error that ended a read, so that a failed copy says whether the reading or the writing failed.
type readErrs struct {
	r   io.Reader
	err error
}

func (e *readErrs) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	if err != nil && err != io.EOF {
		e.err = err
	}
	return n, err
}

// inflateReader meters what a decompressor produces. Bytes the engine never sees are metered too:
// a tar reader that skips an entry still reads (and so decompresses) all of it.
type inflateReader struct {
	w   *walker
	ctx context.Context
	r   io.Reader
}

func (i *inflateReader) Read(p []byte) (int, error) {
	w := i.w
	if err := w.tick(i.ctx); err != nil {
		w.readErr = err
		return 0, err
	}
	n, err := i.r.Read(p)
	if err != nil && err != io.EOF {
		err = w.decoderFailure(err)
		if _, ok := err.(limitErr); ok {
			w.readErr = err
		}
	}
	w.inflated += int64(n)
	if e := w.over(w.inflated); e != nil {
		w.readErr, err = e, e
	} else if c := w.check; c != nil {
		if e := c.probe(w); e != nil {
			w.readErr, err = e, e
		}
	}
	return n, err
}

// decoderFailure is a decompressor's refusal to use more memory than CHITOND_DECODER_MEMORY allows, as a limit; any other error is
// returned as it is.
func (w *walker) decoderFailure(err error) error {
	var dict *lzma.ErrDictSize
	if errors.Is(err, zstd.ErrWindowSizeExceeded) || errors.Is(err, zstd.ErrDecoderSizeExceeded) || errors.As(err, &dict) {
		return limitErr{limDecoder}
	}
	return err
}

// zipEntries reads the number of entries a zip declares from its end record (and its zip64 end
// record), without reading the directory: the reader allocates for every declared entry.
func zipEntries(ra io.ReaderAt, size int64) (uint64, bool) {
	const eocdLen, locLen = 22, 20
	n := min(size, 65535+eocdLen+locLen)
	tail := make([]byte, n)
	if _, err := ra.ReadAt(tail, size-n); err != nil && err != io.EOF {
		return 0, false
	}
	i := bytes.LastIndex(tail, []byte{'P', 'K', 5, 6})
	if i < 0 || len(tail)-i < eocdLen {
		return 0, false
	}
	count := uint64(binary.LittleEndian.Uint16(tail[i+10:]))
	if count != 0xFFFF || i < locLen || !bytes.Equal(tail[i-locLen:i-locLen+4], []byte{'P', 'K', 6, 7}) {
		return count, true
	}
	off := int64(binary.LittleEndian.Uint64(tail[i-locLen+8:]))
	var rec [56]byte
	if off < 0 || off+int64(len(rec)) > size {
		return 0, false
	}
	if _, err := ra.ReadAt(rec[:], off); err != nil || !bytes.Equal(rec[:4], []byte{'P', 'K', 6, 6}) {
		return 0, false
	}
	return binary.LittleEndian.Uint64(rec[32:]), true
}
