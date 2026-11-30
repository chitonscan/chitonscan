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
	"github.com/chitonscan/chitonscan/internal/queue"
)

// An archive above the largest file, or of unknown size, with archives open, is not staged when it can be walked where it
// is: a tar, a gzip or an OCI layout as it streams in, a zip by range requests when the server allows them. Its
// SHA-256 and byte count are taken as the stream is read. Nothing of it is written to the scratch volume, so the artefact's
// part of the reservation is given back as soon as it is recognised.

// ErrStreamBroke ends a streamed archive whose body failed part-way: the worker hands the job back, which does not count an
// attempt up to the yield limit, and the next walk finds the bundles of this one already scanned.
var ErrStreamBroke = errors.New("pipeline: the artefact's stream broke")

// srcReader is the artefact's body as the walk reads it: it hashes and counts what goes by, ends the read with
// errTooLarge past the total size limit, and remembers a read that failed, which is not the end of the archive. For a walk
// that resumes a lost one, it takes the SHA-256 of exactly the first bytes up to where the lost walk stopped, and can read ahead
// to there, keeping what it read for the walk.
type srcReader struct {
	mu    sync.Mutex
	r     io.Reader
	h     gohash.Hash
	n     int64
	limit int64
	err   error // a read that failed, or errTooLarge; never io.EOF
	eof   bool
	// skip is how many of the first bytes read were counted and hashed already, when the stream starts with a part that was
	// staged: they go by without being counted twice.
	skip int64
	// mark, when above zero, is the offset at whose crossing markSum takes the SHA-256 of the bytes before it.
	mark    int64
	markSum string
	// pend is what was read ahead and not yet given to the walk; it was counted and hashed already.
	pend []byte
	rerr error // the error that ended a read ahead, given to the walk once pend is empty
}

// readAheadMax bounds what verify reads ahead of the walk. The walk of the same bytes stops within a few buffers of where the
// lost walk did, so more than this means the archive is not the same.
const readAheadMax = 32 << 20

func newSrcReader(r io.Reader, limit int64) *srcReader {
	return &srcReader{r: r, h: sha256.New(), limit: limit}
}

func (s *srcReader) Read(p []byte) (int, error) {
	s.mu.Lock()
	if len(s.pend) > 0 {
		n := copy(p, s.pend)
		s.pend = s.pend[n:]
		s.mu.Unlock()
		return n, nil
	}
	if s.rerr != nil {
		err := s.rerr
		s.mu.Unlock()
		return 0, err
	}
	s.mu.Unlock()
	n, err := s.r.Read(p)
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.account(p, n, err)
}

// account counts and hashes the n bytes just read into p, and records how the read ended. The caller holds mu.
func (s *srcReader) account(p []byte, n int, err error) (int, error) {
	fresh := p[:n]
	if n > 0 && s.skip > 0 {
		// What was staged before the stream was read again from the file: it was counted and hashed already.
		k := int(min(s.skip, int64(n)))
		s.skip -= int64(k)
		fresh = p[k:n]
	}
	if len(fresh) > 0 {
		if s.n+int64(len(fresh)) > s.limit {
			s.n += int64(len(fresh))
			s.err = errTooLarge
			return 0, errTooLarge
		}
		if s.mark > 0 && s.markSum == "" && s.n+int64(len(fresh)) >= s.mark {
			k := s.mark - s.n
			s.h.Write(fresh[:k])
			s.markSum = hex.EncodeToString(s.h.Sum(nil))
			s.h.Write(fresh[k:])
		} else {
			s.h.Write(fresh)
		}
		s.n += int64(len(fresh))
	}
	switch {
	case err == io.EOF:
		s.eof = true
	case err != nil:
		s.err = err
	}
	return n, err
}

// expect asks for the SHA-256 of the first n bytes, which a resumed walk compares with what the lost walk recorded.
func (s *srcReader) expect(n int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mark, s.markSum = n, ""
	if n > 0 && s.n == n {
		s.markSum = hex.EncodeToString(s.h.Sum(nil))
	}
}

// at implements position: the bytes read so far, any read ahead included, and their SHA-256.
func (s *srcReader) at() (int64, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.n, hex.EncodeToString(s.h.Sum(nil))
}

// verify implements position. The bytes before the mark were hashed as they went by; if the walk has not read so far, it reads
// ahead and keeps what it read for the walk.
func (s *srcReader) verify(n int64, sum string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n != s.mark || (s.markSum == "" && s.n > n) {
		return false // no mark was asked for, or it fell inside a part that was hashed before it was asked for
	}
	buf := make([]byte, copyBuffer)
	for s.markSum == "" {
		if s.rerr != nil || len(s.pend) > readAheadMax {
			return false
		}
		m, err := s.r.Read(buf)
		m, err = s.account(buf, m, err)
		s.pend = append(s.pend, buf[:m]...)
		if err != nil {
			s.rerr = err
		}
	}
	return s.markSum == sum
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
	if r.fan != nil && r.fan.Status == queue.FanResume {
		// What was staged was hashed already: a resume point inside it cannot be checked, and is taken as a mismatch.
		rd.expect(r.fan.Agg.ResumeAt)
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

// openSource reads the first bytes of an artefact and, if it is a format that is walked in place, returns it as a
// source and ends the staging; otherwise it gives the body back, with the bytes read, to be staged.
func (r *run) openSource(ctx context.Context, art *fetch.Artefact) (*source, bool) {
	br := bufio.NewReaderSize(art.Body, sniffLen)
	head, _ := br.Peek(sniffLen)
	body := art.Body
	switch kind := sniff(head); {
	case kind == kindTar || kind.compressed() || (kind == kindRar && r.p.opens(kind)):
		// Fanned out when it can be: a place for it is taken before anything more is read, and when there is none the job is
		// deferred, having cost no download.
		if r.fanEligible() && !r.startFan(ctx, false) {
			return nil, false
		}
		rd := newSrcReader(br, r.p.Cfg.MaxTotalBytes)
		if r.fan != nil && r.fan.Status == queue.FanResume {
			rd.expect(r.fan.Agg.ResumeAt)
		}
		return &source{kind: kind, rd: rd, body: body, checksum: art.Checksum}, true
	case kind.randomAccess() && r.fanEligible():
		// A zip or a 7z that is fanned out is staged on the scratch volume first, so that its SHA-256 is known before its walk.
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
	// The artefact is not staged beyond what it was already: its part of the reservation goes back. A part that was staged
	// before its format was known keeps its room until the walk has read it, and then the file is emptied and that goes back too.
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

	if r.fan != nil {
		// A walk that fans out is not marked as scanning: a stopping worker hands it back at once, and the next resumes it.
		return r.fanRun(ctx, src.walkSrc(), src.rd)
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
			if src.checksum != "" && src.checksum != sum {
				return r.fail(StageFetch, ErrChecksum) // nothing is stored
			}
			r.res.SHA256 = sum
		}
	default:
		r.res.Size = src.size
	}
	if r.res.SHA256 == "" {
		r.noCache = true // a walk that stopped early never learnt the digest
	}
	if err != nil {
		return r.scanError(ctx, err)
	}
	return r.classify(ctx, reply)
}
