package pipeline

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	gohash "hash"
	"io"
	"os"
	"sync"

	"github.com/chitonscan/chitonscan/internal/engine"
	"github.com/chitonscan/chitonscan/internal/fetch"
)

// An archive above the largest file, or of unknown size, with archives open, is not staged when it can be walked where it
// is: a tar, a gzip or an OCI layout as it streams in, a zip by range requests when the server allows them. Its
// SHA-256 and byte count are taken as the stream is read. Nothing of it is written to the scratch volume but the
// bundles of an unpacker, so the artefact's part of the reservation is given back as soon as it is recognised.

// ErrStreamBroke ends a streamed archive whose body failed part-way: the worker hands the job back, which does not count an
// attempt up to the yield limit, and the next walk finds the bundles of this one already scanned.
var ErrStreamBroke = errors.New("pipeline: the artefact's stream broke")

// srcReader is the artefact's body as the walk reads it: it hashes and counts what goes by, ends the read with
// errTooLarge past the total size limit, and remembers a read that failed, which is not the end of the archive.
type srcReader struct {
	mu    sync.Mutex
	r     io.Reader
	h     gohash.Hash
	n     int64
	limit int64
	err   error // a read that failed, or errTooLarge; never io.EOF
	eof   bool
	// onPass is called once, when the bytes read pass the heavy threshold of an artefact whose size was not stated: from then on
	// the job counts as a heavy one, as it does for a staged artefact.
	onPass    func()
	threshold int64
	// skip is how many of the first bytes read were counted and hashed already, when the stream starts with a part that was
	// staged: they go by without being counted twice.
	skip int64
}

func newSrcReader(r io.Reader, limit int64) *srcReader {
	return &srcReader{r: r, h: sha256.New(), limit: limit}
}

func (s *srcReader) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	s.mu.Lock()
	defer s.mu.Unlock()
	if n > 0 && s.skip > 0 {
		k := int(min(s.skip, int64(n)))
		s.skip -= int64(k)
		if k == n {
			return n, err
		}
		// What follows the staged part is new: count and hash that only.
		fresh := p[k:n]
		s.n += int64(len(fresh))
		if s.n > s.limit {
			s.err = errTooLarge
			return 0, errTooLarge
		}
		s.h.Write(fresh)
		if err == io.EOF {
			s.eof = true
		} else if err != nil {
			s.err = err
		}
		return n, err
	}
	if n > 0 {
		s.n += int64(n)
		if s.n > s.limit {
			s.err = errTooLarge
			return 0, errTooLarge
		}
		if s.onPass != nil && s.n > s.threshold {
			f := s.onPass
			s.onPass = nil
			s.mu.Unlock()
			f()
			s.mu.Lock()
		}
		s.h.Write(p[:n])
	}
	switch {
	case err == io.EOF:
		s.eof = true
	case err != nil:
		s.err = err
	}
	return n, err
}

// bytes is how many bytes have been read so far.
func (s *srcReader) bytes() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.n
}

// failure is why the stream stopped, when it did not end.
func (s *srcReader) failure() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

// drain reads what the walk left unread, hashing it, so that the digest is of the whole artefact. It reports whether the
// stream ended cleanly.
func (s *srcReader) drain() bool {
	_, _ = io.Copy(io.Discard, s)
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.eof && s.err == nil
}

// sum is the SHA-256 of what has been read.
func (s *srcReader) sum() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return hex.EncodeToString(s.h.Sum(nil))
}

// stagedPart is the start of an artefact that was staged before it was known to be a tar or a gzip past the largest file. The
// walk reads it first and then the rest of the stream, and when it has been read to its end the file is emptied and the
// room it held goes back to the ledger.
type stagedPart struct {
	rd     *io.SectionReader
	size   int64
	onDone func()
	done   bool
}

func (p *stagedPart) Read(b []byte) (int, error) {
	n, err := p.rd.Read(b)
	if err == io.EOF && !p.done {
		p.done = true
		if p.onDone != nil {
			p.onDone()
		}
	}
	return n, err
}

// streamFromStaged turns the n bytes staged in f, and the rest of the body, into a stream to walk. The hash and the count
// carry on from what was read.
func (r *run) streamFromStaged(f *os.File, n int64, h gohash.Hash, art *fetch.Artefact) *source {
	part := &stagedPart{rd: io.NewSectionReader(f, 0, n), size: n}
	rd := newSrcReader(io.MultiReader(part, art.Body), r.p.Cfg.MaxTotalBytes)
	rd.h, rd.n, rd.skip = h, n, n
	if r.job.OnThreshold != nil && !r.passed && n <= r.p.Cfg.HeavyThreshold {
		rd.onPass, rd.threshold = r.job.OnThreshold, r.p.Cfg.HeavyThreshold
		r.passed = true
	}
	return &source{kind: sniffKind(f), rd: rd, body: art.Body, checksum: art.Checksum, part: part, staged: f}
}

// sniffKind reads the format from the start of a staged file.
func sniffKind(f *os.File) akind {
	var head [sniffLen]byte
	n, _ := f.ReadAt(head[:], 0)
	return sniff(head[:n])
}

// source is an artefact that is walked in place.
type source struct {
	kind akind
	rd   *srcReader  // a tar or gzip, read as it streams in
	ra   io.ReaderAt // a zip, read by range requests
	size int64       // the zip's size
	body io.Closer
	// checksum is the digest the server offered, checked against the stream's when it has been read to its end.
	checksum string
	// part is the staged start of the stream, when there is one, and staged the file that holds it.
	part   *stagedPart
	staged *os.File
}

func (s *source) close() {
	if s.body != nil {
		_ = s.body.Close()
	}
}

// mayStream is whether an artefact of this size, with these headers, could be walked in place: archives are open, it is
// not an upload already on disk, and it is above the largest file or of unknown size.
func (r *run) mayStream(size int64) bool {
	return r.job.Staged == nil && r.archivesOpen() && (size < 0 || size > r.p.Cfg.MaxFileBytes)
}

// handOver offers an archive above the largest file to the unpackers, when the worker has a spool and archives are open. True
// means one took it, the job is no longer this worker's and nothing more may be done with it; false means none is alive, or the
// hand-over could not be made, and the worker scans the archive itself, inline.
func (r *run) handOver(ctx context.Context) bool {
	if r.job.Handover == nil || !r.archivesOpen() || r.job.Staged != nil {
		return false
	}
	handed, err := r.job.Handover(ctx)
	return err == nil && handed
}

// openSource reads the first bytes of an artefact and, if it is a format that is walked in place, returns it as a
// source and ends the staging; otherwise it gives the body back, with the bytes read, to be staged.
func (r *run) openSource(ctx context.Context, art *fetch.Artefact) (*source, bool) {
	br := bufio.NewReaderSize(art.Body, sniffLen)
	head, _ := br.Peek(sniffLen)
	body := art.Body
	if kind := sniff(head); r.p.opens(kind) && r.handOver(ctx) {
		r.abort = ErrHandedOver // the unpacker fetches the archive afresh: nothing more is read here
		return nil, false
	}
	switch kind := sniff(head); {
	case kind == kindTar || kind.compressed() || (kind == kindRar && r.p.opens(kind)):
		rd := newSrcReader(br, r.p.Cfg.MaxTotalBytes)
		if art.Size < 0 && r.job.OnThreshold != nil && !r.passed {
			rd.onPass, rd.threshold = r.job.OnThreshold, r.p.Cfg.HeavyThreshold
			r.passed = true
		}
		return &source{kind: kind, rd: rd, body: body, checksum: art.Checksum}, true
	case kind.randomAccess() && art.AcceptRanges && art.Size > 0:
		if rf, ok := r.p.Fetcher.(fetch.RangeFetcher); ok {
			_ = body.Close() // read by range requests from here on
			return &source{kind: kind, ra: newRangeReader(ctx, rf, r.job.ArtefactURL, art.Size), size: art.Size}, true
		}
	}
	art.Body = struct {
		io.Reader
		io.Closer
	}{br, body}
	return nil, false
}

// rangeBlock is the unit a zip is read in: a request fetches a whole block, and the last few are kept, so that the
// small reads of a zip's directory and of its entries do not each cost a request.
const (
	rangeBlock  = 1 << 20
	rangeBlocks = 4
)

// rangeReader reads an artefact by range requests, for a zip.
type rangeReader struct {
	f    fetch.RangeFetcher
	url  string
	size int64

	mu     sync.Mutex
	blocks map[int64][]byte
	order  []int64
	// err is the last request that failed: a stream of the archive that cannot be read is not a damaged one.
	err error
	ctx context.Context
}

func newRangeReader(ctx context.Context, f fetch.RangeFetcher, url string, size int64) *rangeReader {
	return &rangeReader{f: f, url: url, size: size, blocks: map[int64][]byte{}, ctx: ctx}
}

func (b *rangeReader) block(n int64) ([]byte, error) {
	if blk, ok := b.blocks[n]; ok {
		return blk, nil
	}
	start := n * rangeBlock
	length := min(rangeBlock, b.size-start)
	rc, err := b.f.OpenRange(b.ctx, b.url, start, length)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	blk := make([]byte, length)
	if _, err := io.ReadFull(rc, blk); err != nil {
		return nil, err
	}
	if len(b.order) >= rangeBlocks {
		delete(b.blocks, b.order[0])
		b.order = b.order[1:]
	}
	b.blocks[n] = blk
	b.order = append(b.order, n)
	return blk, nil
}

// ReadAt implements io.ReaderAt.
func (b *rangeReader) ReadAt(p []byte, off int64) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if off < 0 || off >= b.size {
		return 0, io.EOF
	}
	n := 0
	for n < len(p) && off < b.size {
		blk, err := b.block(off / rangeBlock)
		if err != nil {
			b.err = err
			return n, err
		}
		c := copy(p[n:], blk[off%rangeBlock:])
		n += c
		off += int64(c)
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// digestByFetch reads the whole artefact again, hashing it, to learn the digest that an exception is bound to. A
// streamed walk does not know the digest until it ends, so an archive with an encrypted entry is read a second time.
func (r *run) digestByFetch(ctx context.Context) (string, bool) {
	art, err := r.p.Fetcher.Open(ctx, r.job.ArtefactURL)
	if err != nil {
		return "", false
	}
	defer art.Body.Close()
	if art.Status != 200 {
		return "", false
	}
	s := newSrcReader(art.Body, r.p.Cfg.MaxTotalBytes)
	if !s.drain() {
		return "", false
	}
	return s.sum(), true
}

// lateException is asked once, at the first encrypted entry of a streamed archive, whether an approver has accepted
// these exact bytes. The digest is not known yet, so it is learnt by reading the artefact again; an archive that cannot
// be checked is rejected, never passed. When there is an exception the walk goes on where it is, skipping the encrypted
// entries and scanning everything else, and the digest read here is compared with the stream's at its end.
func (r *run) lateException(ctx context.Context) bool {
	cfg := r.p.Cfg
	if !cfg.Waivers || r.p.Waivers == nil || r.job.Scope == "" {
		return false
	}
	sum, ok := r.digestByFetch(ctx)
	if !ok {
		return false
	}
	r.res.SHA256, r.lateDigest = sum, sum
	r.lookupException(ctx)
	return r.exception != nil
}

// walkSrc is what a walk reads: a tar or a gzip as a stream, a zip by random access. The same walk serves a staged
// file and an artefact read in place.
type walkSrc struct {
	kind akind
	rd   io.Reader
	ra   io.ReaderAt
	size int64
	// packed is the size of the artefact as fetched, which the expansion ratio is measured against; for a stream it is
	// what has been read so far.
	packed func() int64
}

func (s walkSrc) walk(ctx context.Context, w *walker, name string) (*hit, error) {
	w.packedFn = s.packed
	switch {
	case s.kind.randomAccess():
		return w.randomAccess(ctx, s.ra, s.kind, s.size, name, 1)
	case s.kind == kindRar:
		return w.rarArchive(ctx, s, name)
	}
	return w.stream(ctx, s.rd, s.kind, name, 1)
}

// stagedSrc is the staged file as a walk's source.
func stagedSrc(f io.ReaderAt, kind akind, size int64) walkSrc {
	return walkSrc{kind: kind, rd: io.NewSectionReader(f, 0, size), ra: f, size: size, packed: func() int64 { return size }}
}

// walkSrc is the source as a walk reads it.
func (s *source) walkSrc() walkSrc {
	if s.kind.randomAccess() {
		return walkSrc{kind: s.kind, ra: s.ra, size: s.size, packed: func() int64 { return s.size }}
	}
	return walkSrc{kind: s.kind, rd: s.rd, packed: s.rd.bytes}
}

// runStreamed walks an artefact in place, and ends the job as the staged path would, except that a digest is known only
// when the stream was read to its end.
func (r *run) runStreamed(ctx context.Context) Result {
	src := r.src
	defer src.close()
	r.archive = true
	r.res.Mode = ModeArchive
	// The artefact is not staged beyond what it was already: its part of the reservation goes back, and an unpacker keeps its
	// minimum spool. A part that was staged before its format was known keeps its room until the walk has read it, and
	// then the file is emptied and that goes back too.
	keep := int64(0)
	if src.part == nil {
		_ = os.Remove(r.path) // the staging file was made empty before the fetch, and is not used
		if res := r.job.Scratch; res != nil {
			_ = res.Set(keep)
		}
	} else if res := r.job.Scratch; res != nil {
		_ = res.Set(keep + src.part.size)
		src.part.onDone = func() {
			_ = src.staged.Truncate(0)
			_ = res.Set(keep)
		}
	} else {
		src.part.onDone = func() { _ = src.staged.Truncate(0) }
	}

	t1 := r.p.now()
	var (
		reply engine.Reply
		err   error
	)
	if r.job.OnStaged != nil {
		r.job.OnStaged()
	}
	reply, err = r.scanArchive(ctx, src.walkSrc())
	r.res.ScanTime = r.p.now().Sub(t1)
	if m := r.p.Metrics; m != nil {
		m.ScanDuration.Observe(r.res.ScanTime.Seconds())
	}

	// What was read. A read that failed is the network's, not the archive's.
	_, isLimit := engine.Limit(reply.Signature)
	decisive := err == nil && reply.Kind == engine.Found && !isLimit // a limit may be a stream that failed, and is not an answer
	complete := err == nil && reply.Kind != engine.Found
	switch {
	case src.rd != nil:
		if complete && src.rd.failure() == nil {
			src.rd.drain() // the digest is of the whole artefact
		}
		r.res.Size = src.rd.bytes()
		if m := r.p.Metrics; m != nil {
			m.BytesFetched.Add(float64(r.res.Size))
			m.ArtefactSize.Observe(float64(r.res.Size))
		}
		switch f := src.rd.failure(); {
		case errors.Is(f, errTooLarge):
			return r.unsupported()
		case f != nil && ctx.Err() == nil && !decisive:
			r.abort = ErrStreamBroke
			return Result{}
		}
		if src.rd.eof {
			sum := src.rd.sum()
			switch {
			case src.checksum != "" && src.checksum != sum, r.lateDigest != "" && r.lateDigest != sum:
				return r.fail(StageFetch, ErrChecksum) // nothing is stored
			}
			r.res.SHA256 = sum
		}
	default:
		r.res.Size = src.size
	}
	if r.res.SHA256 == "" {
		r.res.SHA256 = r.lateDigest // known only when an exception was looked for
		r.noCache = true
	}
	if err != nil {
		return r.scanError(ctx, err)
	}
	return r.classify(ctx, reply)
}
