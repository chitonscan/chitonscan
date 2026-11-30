package pipeline

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	gohash "hash"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/chitonscan/chitonscan/internal/engine"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/spool"
)

// Fanning an archive out (FR-9). The worker that takes an archive above the largest file walks it: it writes its entries to the
// spool, in bundles, queues a bundle job for each, and lets the archive go when the walk ends. Any worker then streams a bundle
// from the spool into its engine. This file is the walking side, the fanner, which is the walk's sink, and the scanning side,
// ScanBundle, at the end.

// FanQueue is what a walking worker needs of the queue.
type FanQueue interface {
	Fanout(ctx context.Context, h queue.Hold, key queue.JobKey, max int, afresh bool) (queue.FanStart, error)
	AdmitBundle(ctx context.Context, h queue.Hold, parent queue.JobKey, gen int64, n int, form, sum string, resumeAt int64, resumeSHA string) (bool, error)
	Walked(ctx context.Context, h queue.Hold, parent queue.JobKey, gen int64, sha string, size int64, own *queue.BundleResult) (queue.WalkedStatus, error)
}

// The form of a bundle job: a tar of entries, or one chunk of an entry.
const (
	FormTar   = "tar"
	FormChunk = "chunk"
)

// Why a walk ended early, besides the limits.
var (
	errStopped    = errors.New("fanout: the archive has stopped")
	errBundleFail = errors.New("fanout: a bundle failed")
	errNotHeld    = errors.New("fanout: the archive is no longer held")
	// errQueue is the queue being out of reach while an archive is walked: the job is left as it is, and its lease and the reaper
	// decide what becomes of it.
	errQueue = errors.New("fanout: the queue is out of reach")
	// errSpool is the spool failing while an archive is walked.
	errSpool = errors.New("fanout: the spool failed")
	// errAfresh is a resumed walk that found the archive different from what the lost walk read, up to where it stopped.
	errAfresh = errors.New("fanout: the archive is not what the earlier walk read")
)

// ErrSpoolBusy ends an archive that cannot be fanned out yet, because CHITOND_FANOUT_MAX archives are being fanned out already,
// before anything more was downloaded: the worker defers it, which is not a failure.
var ErrSpoolBusy = errors.New("pipeline: as many archives as allowed are being fanned out")

// ErrSpoolDown ends an archive whose spool failed while it was walked: the job is handed back, and the worker scans archives
// inline until the spool answers again.
var ErrSpoolDown = errors.New("pipeline: the spool is unreachable")

// ErrFanned ends an archive whose walk is over: its bundles are queued and it waits for them, held by no worker. The worker
// sends nothing and lets the job go.
var ErrFanned = errors.New("pipeline: the archive was fanned out")

// tarOverhead is what a bundle member costs besides its bytes: a header block and padding.
const tarOverhead = 1024

// pathsSuffix names the item beside bundle n that holds the in-archive paths of its entries, by member name; ownPaths is the
// item that holds the path of an entry the walk itself found (an encrypted one).
const (
	pathsSuffix = ".p"
	ownPaths    = "w.p"
)

// position is where a walk has reached in the archive, and the SHA-256 of what it has read up to there, which a resumed walk
// compares with what the lost one recorded.
type position interface {
	// at is how many bytes of the archive have been read, and their SHA-256.
	at() (int64, string)
	// verify reports whether the first n bytes of the archive have the SHA-256 sum, reading ahead if the walk has read fewer.
	verify(n int64, sum string) bool
}

// stagedPos is the position in an archive staged whole before its walk: its size and SHA-256 are known before anything is
// queued, so every bundle is recorded at the end of the archive.
type stagedPos struct {
	size int64
	sum  string
}

func (s stagedPos) at() (int64, string)             { return s.size, s.sum }
func (s stagedPos) verify(n int64, sum string) bool { return n == s.size && sum == s.sum }

// openBundle is the tar being formed. Its bytes go to the spool, or nowhere when an earlier attempt already queued it.
type openBundle struct {
	n     int
	w     spool.Writer // nil when skipped
	lw    *itemWriter
	tw    *tar.Writer
	paths map[string]string
}

// itemWriter is what an item's bytes go through: they are counted and hashed, and sent to the spool unless the item is skipped.
type itemWriter struct {
	w    io.Writer
	h    gohash.Hash
	size int64
}

func (iw *itemWriter) Write(p []byte) (int, error) {
	n, err := iw.w.Write(p)
	iw.size += int64(n)
	iw.h.Write(p[:n])
	if err != nil {
		return n, fmt.Errorf("%w: %v", errSpool, err)
	}
	return n, nil
}

// fanner is the walk's sink when the archive is fanned out: entries go to bundles in the spool instead of to the engine.
type fanner struct {
	w      *walker
	p      *Pipeline
	q      FanQueue
	store  spool.Store
	hold   queue.Hold
	key    queue.JobKey
	gen    int64
	prefix string
	pos    position

	// queued is how many bundles an earlier attempt's walk queued: this walk forms them again, in the same order, and neither
	// writes nor queues them. At the end of the last of them it checks that the archive is the same as the lost walk read.
	queued    int
	resumeAt  int64
	resumeSHA string
	verified  bool

	cur   *openBundle
	next  int // the next bundle number
	entry int // the next entry number
}

func (u *fanner) skipping(n int) bool { return n < u.queued }

func (u *fanner) itemName(n int, form string) string {
	if form == FormChunk {
		return u.prefix + strconv.Itoa(n) + ".c"
	}
	return u.prefix + strconv.Itoa(n)
}

// check is the resume check, at the end of the last bundle the lost walk queued.
func (u *fanner) check() error {
	if u.verified || u.queued == 0 {
		return nil
	}
	if !u.pos.verify(u.resumeAt, u.resumeSHA) {
		return errAfresh
	}
	u.verified = true
	return nil
}

// spoolErr is a failed call to the spool, counted by its operation.
func (u *fanner) spoolErr(op string, err error) error {
	if m := u.p.Metrics; m != nil && m.SpoolErrors != nil {
		m.SpoolErrors.WithLabelValues(op).Inc()
	}
	return fmt.Errorf("%w: %v", errSpool, err)
}

// leaf is the walk's way of dealing with one entry: an entry whose size is known and within the whole-entry limit goes into a bundle,
// and any other, of unknown size or larger, is written as chunks.
func (u *fanner) leaf(ctx context.Context, rd io.Reader, path string, size int64) (*hit, error) {
	w := u.w
	br := &budgetReader{w: w, ctx: ctx, r: rd, max: size}
	num := u.entry
	u.entry++
	if m := w.r.p.Metrics; m != nil {
		m.ArchiveEntries.Inc()
	}
	if size >= 0 && size <= w.cfg.StreamWholeMax {
		return nil, u.add(ctx, br, size, path, num)
	}
	return nil, u.chunks(ctx, br, path, num)
}

// add copies one entry into the open bundle as the member e<num>.
func (u *fanner) add(ctx context.Context, rd io.Reader, size int64, path string, num int) error {
	w := u.w
	// An entry that would take the bundle past its size closes it first, so that one larger than a bundle is a bundle of its own.
	if u.cur != nil && len(u.cur.paths) > 0 && u.cur.lw.size+size+tarOverhead > w.cfg.BundleBytes {
		if err := u.closeCur(ctx); err != nil {
			return err
		}
	}
	if u.cur == nil {
		if err := u.openBundle(ctx); err != nil {
			return err
		}
	}
	b := u.cur
	member := "e" + strconv.Itoa(num)
	// Normalised, so that the same entries always make the same bytes.
	hdr := &tar.Header{Name: member, Size: size, Mode: 0o644, ModTime: time.Unix(0, 0), Typeflag: tar.TypeReg, Format: tar.FormatUSTAR}
	if err := b.tw.WriteHeader(hdr); err != nil {
		return u.writeErr(ctx, err)
	}
	n, err := io.Copy(b.tw, rd)
	if err != nil {
		return u.writeErr(ctx, err)
	}
	if n != size { // the archive held less than it said: it is damaged
		return limitErr{limFormat}
	}
	b.paths[member] = path
	if b.lw.size >= w.cfg.BundleBytes || len(b.paths) >= w.cfg.BundleEntries {
		return u.closeCur(ctx)
	}
	return nil
}

// writeErr says what a failed write is: the archive's read failing, the job ending, the queue or the spool.
func (u *fanner) writeErr(ctx context.Context, err error) error {
	w := u.w
	switch {
	case errors.Is(err, errSpool), errors.Is(err, errQueue), errors.Is(err, errStopped), errors.Is(err, errNotHeld), errors.Is(err, errAfresh):
		return err
	}
	var le limitErr
	if errors.As(err, &le) {
		return le
	}
	if w.readErr != nil {
		return w.readFailure(ctx, w.readErr)
	}
	if e := w.tick(ctx); e != nil {
		return e
	}
	return fmt.Errorf("%w: %v", errSpool, err)
}

func (u *fanner) openBundle(ctx context.Context) error {
	n := u.next
	u.next++
	b := &openBundle{n: n, paths: map[string]string{}}
	var dst io.Writer = io.Discard
	if !u.skipping(n) {
		sw, err := u.store.Put(ctx, u.itemName(n, FormTar))
		if err != nil {
			return u.spoolErr("put", err)
		}
		b.w, dst = sw, sw
	}
	b.lw = &itemWriter{w: dst, h: sha256.New()}
	b.tw = tar.NewWriter(b.lw)
	u.cur = b
	return nil
}

// closeCur finishes the open bundle and queues its bundle job; a bundle an earlier attempt queued is only checked off.
func (u *fanner) closeCur(ctx context.Context) error {
	b := u.cur
	if b == nil {
		return nil
	}
	u.cur = nil
	if len(b.paths) == 0 {
		if b.w != nil {
			b.w.Abort()
		}
		u.next-- // nothing was in it: the number is used by the next bundle
		return nil
	}
	if err := b.tw.Close(); err != nil {
		if b.w != nil {
			b.w.Abort()
		}
		return u.writeErr(ctx, err)
	}
	if b.w == nil {
		if b.n == u.queued-1 {
			return u.check()
		}
		return nil
	}
	if _, err := b.w.Commit(ctx); err != nil {
		return u.spoolErr("commit", err)
	}
	return u.publish(ctx, b.n, FormTar, hex.EncodeToString(b.lw.h.Sum(nil)), b.paths)
}

// publish writes the paths of a written item beside it and queues its bundle job.
func (u *fanner) publish(ctx context.Context, n int, form, sum string, paths map[string]string) error {
	if err := u.writePaths(ctx, u.prefix+strconv.Itoa(n)+pathsSuffix, paths); err != nil {
		return err
	}
	at, atSum := u.pos.at()
	ok, err := u.q.AdmitBundle(ctx, u.hold, u.key, u.gen, n, form, sum, at, atSum)
	if err != nil {
		return errQueue
	}
	if !ok {
		// The archive has stopped, ended, or been taken over: what was written for this bundle is of no use.
		_ = u.store.Delete(ctx, u.itemName(n, form), u.prefix+strconv.Itoa(n)+pathsSuffix)
		return errStopped
	}
	return nil
}

// writePaths writes an item of in-archive paths, by member name.
func (u *fanner) writePaths(ctx context.Context, name string, paths map[string]string) error {
	b, err := json.Marshal(paths)
	if err != nil {
		return err
	}
	sw, err := u.store.Put(ctx, name)
	if err != nil {
		return u.spoolErr("put", err)
	}
	if _, err := sw.Write(b); err != nil {
		sw.Abort()
		return u.spoolErr("put", err)
	}
	if _, err := sw.Commit(ctx); err != nil {
		return u.spoolErr("commit", err)
	}
	return nil
}

// chunks writes an entry of unknown size, or above the whole-entry limit, as overlapping chunks, each its own item: chunk i
// holds the bytes from i x W to i x W + W + O, so the stride is W and each chunk repeats the first O bytes of the next. Memory is
// one chunk, however large the entry.
func (u *fanner) chunks(ctx context.Context, rd io.Reader, path string, num int) error {
	w := u.w
	// A chunk is a bundle of its own: the open one is closed first, so that the numbers stay in the walk's order.
	if err := u.closeCur(ctx); err != nil {
		return err
	}
	o := int(w.cfg.ChunkOverlap)
	stride := int(w.cfg.StreamChunk)
	buf := w.buffer()
	n, err := io.ReadFull(rd, buf)
	count := 0
	for {
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return w.readFailure(ctx, err)
		}
		if n == 0 {
			break
		}
		if e := u.chunk(ctx, buf[:n], path, num); e != nil {
			return e
		}
		count++
		if err == io.EOF || err == io.ErrUnexpectedEOF { // that was the last chunk
			break
		}
		copy(buf[:o], buf[stride:stride+o])
		var m int
		m, err = io.ReadFull(rd, buf[o:])
		if m == 0 && err == io.EOF { // the entry ended on a boundary: the overlap was already written
			break
		}
		n = o + m
	}
	if count > 1 {
		w.chunks += count
	}
	return nil
}

// chunk writes one chunk as an item and queues its bundle job.
func (u *fanner) chunk(ctx context.Context, b []byte, path string, num int) error {
	n := u.next
	u.next++
	if u.skipping(n) {
		if n == u.queued-1 {
			return u.check()
		}
		return nil
	}
	name := u.itemName(n, FormChunk)
	sw, err := u.store.Put(ctx, name)
	if err != nil {
		return u.spoolErr("put", err)
	}
	iw := &itemWriter{w: sw, h: sha256.New()}
	if _, err := iw.Write(b); err != nil {
		sw.Abort()
		return u.writeErr(ctx, err)
	}
	if _, err := sw.Commit(ctx); err != nil {
		return u.spoolErr("commit", err)
	}
	return u.publish(ctx, n, FormChunk, hex.EncodeToString(iw.h.Sum(nil)), map[string]string{"e" + strconv.Itoa(num): path})
}

// reasons is why content the walk handled was not opened.
func (u *fanner) reasons() []string {
	var rs []string
	if u.w.rar {
		rs = append(rs, "rar")
	}
	if u.w.nested {
		rs = append(rs, "archives")
	}
	return rs
}

// cleanup aborts a write that was begun and not completed.
func (u *fanner) cleanup() {
	if u.cur != nil && u.cur.w != nil {
		u.cur.w.Abort()
	}
	u.cur = nil
}

// ---------------------------------------------------------------------------------------------
// The worker's side: scanning a bundle.

// ScanBundle scans the item of a bundle job as it streams in from rd, with nothing written to disk. A tar's members, each named
// e<entry number>, are scanned in turn, whole up to the whole-entry limit; a chunk is scanned whole. It returns the worst result:
// infected, then rejected, then failed, then limit, then clean, the lowest entry number first, and stops at the first detection.
// A chunk's result names its entry as -(seq+1).
func (p *Pipeline) ScanBundle(ctx context.Context, rd io.Reader, form string, seq int) (queue.BundleResult, error) {
	cfg := p.Cfg
	// Budgets are counted by the walking worker alone.
	cfg.ArchiveSize, cfg.ArchiveRatio = 1<<62, 1<<30
	r := &run{p: p}
	w := &walker{r: r, cfg: cfg}
	defer w.release()
	res := queue.BundleResult{Outcome: queue.OutcomeClean}
	fail := func(text string) (queue.BundleResult, error) {
		res.Outcome, res.Name = queue.OutcomeFailed, text
		return res, nil
	}
	describe := func(h *hit, entry int) {
		res.Entry = entry
		switch {
		case h.reply.Kind != engine.Found:
			res.Outcome, res.Name = queue.OutcomeFailed, ErrScanFailed
		default:
			if _, enc := engine.Encrypted(h.reply.Signature); enc {
				res.Outcome, res.Name = queue.OutcomeRejected, h.reply.Signature
			} else if lim, isLim := engine.Limit(h.reply.Signature); isLim {
				res.Outcome, res.Name = queue.OutcomeLimit, lim
			} else {
				res.Outcome, res.Name = queue.OutcomeInfected, h.reply.Signature
			}
		}
	}
	if form == FormChunk {
		br := &budgetReader{w: w, ctx: ctx, r: rd, max: -1}
		if err := w.ready(ctx, cfg.StreamChunk+cfg.ChunkOverlap); err != nil {
			return queue.BundleResult{}, ErrEngineDown
		}
		reply, err := p.Engine.ScanStream(ctx, br)
		h, err := w.result(ctx, reply, err, "")
		if err != nil {
			var le limitErr
			switch {
			case errors.As(err, &le) && le.name == limTime:
				return fail(ErrTimedOut)
			case errors.As(err, &le):
				res.Outcome, res.Entry, res.Name = queue.OutcomeLimit, -(seq + 1), le.name
				return res, nil
			case errors.Is(err, errNoScratch):
				return fail(ErrNoScratch)
			}
			return queue.BundleResult{}, ErrEngineDown // not a result: the bundle is handed back
		}
		if h != nil {
			describe(h, -(seq + 1))
		}
		return res, nil
	}
	tr := tar.NewReader(rd)
	for {
		if e := w.tick(ctx); e != nil {
			if errors.Is(e, limitErr{limTime}) {
				return fail(ErrTimedOut)
			}
			return fail(e.Error())
		}
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fail("bundle damaged")
		}
		num, ok := memberNumber(hdr.Name)
		if !ok || hdr.Typeflag != tar.TypeReg {
			return fail("bundle damaged")
		}
		h, err := w.leaf(ctx, tr, hdr.Name, hdr.Size)
		if err != nil {
			var le limitErr
			switch {
			case errors.As(err, &le) && le.name == limTime:
				return fail(ErrTimedOut)
			case errors.As(err, &le):
				res.Outcome, res.Entry, res.Name = queue.OutcomeLimit, num, le.name
			case errors.Is(err, errNoScratch):
				return fail(ErrNoScratch)
			default:
				return queue.BundleResult{}, ErrEngineDown // not a result: the bundle is handed back
			}
			break
		}
		if h != nil {
			describe(h, num)
			break
		}
	}
	return res, nil
}

// memberNumber is the entry number of a bundle's member e<number>.
func memberNumber(name string) (int, bool) {
	n, err := strconv.Atoi(strings.TrimPrefix(name, "e"))
	return n, err == nil && strings.HasPrefix(name, "e") && n >= 0
}
