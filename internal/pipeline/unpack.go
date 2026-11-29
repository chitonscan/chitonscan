package pipeline

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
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

// An unpacker has no engine and no disk. It reads an archive, writes its entries to the spool as items, and queues a bundle job
// for each; any worker streams an item from the spool into its engine. This file is the unpacker's side: the walk's sink, the space
// it takes in the spool's ledger, and the result it builds when every bundle has one. The worker's side, a bundle scan, is at the
// end.

// UnpackQueue is what an unpacker needs of the queue: its bundles and aggregate, and the spool ledger.
type UnpackQueue interface {
	AdmitBundle(ctx context.Context, h queue.Hold, parent queue.JobKey, n int, sum, form string, excepted bool, sigVer int64, cleanReuse time.Duration) (a queue.Aggregate, known, ok bool, err error)
	UnpackState(ctx context.Context, h queue.Hold, parent queue.JobKey, walked, stop bool, own *queue.BundleResult) (a queue.Aggregate, ok bool, err error)
	Present(ctx context.Context, keys []queue.JobKey) ([]bool, error)
	SpoolReserve(ctx context.Context, h queue.Hold, key queue.JobKey, bytes int64) (bool, error)
	SpoolGrow(ctx context.Context, h queue.Hold, key queue.JobKey, bytes int64) (bool, error)
	SpoolShrink(ctx context.Context, h queue.Hold, key queue.JobKey, bytes, minimum int64) (bool, error)
	SpoolFree(ctx context.Context, h *queue.Hold, key queue.JobKey) (bool, error)
}

// The form of a bundle job: a tar of entries, or one chunk of an entry.
const (
	FormTar   = "tar"
	FormChunk = "chunk"
)

// Why a walk ended early, besides the limits.
var (
	errStopped    = errors.New("unpack: the scan has stopped")
	errBundleFail = errors.New("unpack: a bundle failed")
	errNotHeld    = errors.New("unpack: the archive is no longer held")
	// errQueue is the queue being out of reach while an archive is unpacked: the job is left as it is, and its lease and the reaper
	// decide what becomes of it.
	errQueue = errors.New("unpack: the queue is out of reach")
	// errSpool is the spool failing while an archive is unpacked.
	errSpool = errors.New("unpack: the spool failed")
)

// ErrSpoolBusy ends an archive whose room in the spool the ledger cannot give yet, before anything was downloaded: the
// worker defers it, which is not a failure.
var ErrSpoolBusy = errors.New("pipeline: the spool has no room for the archive yet")

// ErrSpoolDown ends an archive whose spool could not be reached: the job is handed back, and the unpacker stops taking archives.
var ErrSpoolDown = errors.New("pipeline: the spool is unreachable")

// pollEvery is how often an unpacker looks at its bundles while it waits.
var pollEvery = time.Second

// tarOverhead is what a bundle member costs besides its bytes: a header block and padding.
const tarOverhead = 1024

// growStep is how much the ledger is asked for at a time beyond the minimum: a part of an upload, so that the parts in flight are
// always covered and the ledger is not called for every write.
const growStep = 16 << 20

type entryRef struct {
	num  int
	path string
}

// item is a bundle that has been written: its number, its name in the spool, its size and what it holds.
type item struct {
	n    int
	name string
	size int64
	refs []entryRef // a tar's entries, with their paths, which never leave the unpacker
}

// openBundle is the tar that is being written.
type openBundle struct {
	n    int
	name string
	w    spool.Writer
	lw   *itemWriter
	tw   *tar.Writer
	refs []entryRef
}

// itemWriter is what an item's bytes go through: they take room in the ledger before they are sent, and are counted and hashed.
type itemWriter struct {
	u    *unpacker
	ctx  context.Context
	w    spool.Writer
	h    gohash.Hash
	size int64
}

func (iw *itemWriter) Write(p []byte) (int, error) {
	if err := iw.u.room(iw.ctx, int64(len(p))); err != nil {
		return 0, err
	}
	n, err := iw.w.Write(p)
	iw.size += int64(n)
	iw.h.Write(p[:n])
	if err != nil {
		return n, fmt.Errorf("%w: %v", errSpool, err)
	}
	return n, nil
}

// unpacker is the state of one archive being written to the spool.
type unpacker struct {
	w      *walker
	p      *Pipeline
	q      UnpackQueue
	store  spool.Store
	hold   queue.Hold
	key    queue.JobKey
	prefix string
	// excepted is whether an approver accepted these exact bytes: its bundles skip what is password-protected.
	excepted bool

	// The ledger. min is the least the archive reserved, staged what a staged copy of the archive and any nested zip take, and grown
	// what it has taken beyond both for items; alive is the bytes of items written and not yet deleted, the one being written
	// among them, which must fit in min and grown.
	min, staged, grown, alive int64

	cur   *openBundle
	next  int // the next bundle number
	entry int // the next entry number
	open  map[int]*item
	// winEntry is, for each chunk item, the entry it is a chunk of, which the result's entry number is turned back into a path by.
	winEntry map[int]entryRef
	agg      queue.Aggregate

	foundEntry int
	foundPath  string
	zips       int // nested zips written, named z<k>
	reused     int
}

// learn takes an aggregate read from the queue and resolves the path of a detection while the item that held it still has its entries.
func (u *unpacker) learn(agg queue.Aggregate) {
	u.agg = agg
	if f := agg.First; (f.Outcome == queue.OutcomeInfected || f.Outcome == queue.OutcomeRejected) && (u.foundPath == "" || f.Entry != u.foundEntry) {
		if p := u.pathOf(f.Entry); p != "" {
			u.foundEntry, u.foundPath = f.Entry, p
		}
	}
}

// pathOf is the in-archive path of the entry a result names. A chunk result names its item by a negative number, -(n+1).
func (u *unpacker) pathOf(entry int) string {
	if u.foundPath != "" && entry == u.foundEntry {
		return u.foundPath
	}
	if entry < 0 {
		return u.winEntry[-entry-1].path
	}
	for _, it := range u.open {
		for _, r := range it.refs {
			if r.num == entry {
				return r.path
			}
		}
	}
	if u.cur != nil {
		for _, r := range u.cur.refs {
			if r.num == entry {
				return r.path
			}
		}
	}
	return ""
}

func (u *unpacker) itemName(n int, form string) string {
	if form == FormChunk {
		return u.prefix + strconv.Itoa(n) + ".c"
	}
	return u.prefix + strconv.Itoa(n)
}

// room makes sure that n more bytes of items fit in what the archive has reserved, taking more of the ledger when it has room, and
// waiting, while it deletes the items of finished bundles, when it has not. The minimum holds one item being scanned and one
// being built, so a wait always ends once the item before has been scanned: scanners need no space.
func (u *unpacker) room(ctx context.Context, n int64) error {
	for {
		if u.alive+n <= u.min+u.grown {
			u.alive += n
			return nil
		}
		need := u.alive + n - (u.min + u.grown)
		step := (need + growStep - 1) / growStep * growStep
		ok, err := u.q.SpoolGrow(ctx, u.hold, u.key, step)
		if err != nil {
			return errQueue
		}
		if ok {
			u.grown += step
			continue
		}
		// Not even a part: ask for what is needed and no more.
		if ok, err = u.q.SpoolGrow(ctx, u.hold, u.key, need); err != nil {
			return errQueue
		} else if ok {
			u.grown += need
			continue
		}
		if err := u.w.tick(ctx); err != nil {
			return err
		}
		if m := u.p.Metrics; m != nil {
			m.SpoolWaits.Inc()
		}
		if err := u.wait(ctx); err != nil {
			return err
		}
	}
}

// spoolErr is a failed call to the spool, counted by its operation.
func (u *unpacker) spoolErr(op string, err error) error {
	if m := u.p.Metrics; m != nil && m.SpoolErrors != nil {
		m.SpoolErrors.WithLabelValues(op).Inc()
	}
	return fmt.Errorf("%w: %v", errSpool, err)
}

// wait looks at the bundles once and then waits a second.
func (u *unpacker) wait(ctx context.Context) error {
	if err := u.poll(ctx); err != nil {
		return err
	}
	return u.sleep(ctx)
}

func (u *unpacker) sleep(ctx context.Context) error {
	t := time.NewTimer(pollEvery)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return u.w.tick(ctx)
	}
}

// poll learns which bundle jobs have ended, deletes their items and gives the room back, and reads the aggregate. The bundles are
// asked about first, so that a result in the aggregate is never missing for a bundle that is gone.
func (u *unpacker) poll(ctx context.Context) error {
	var ns []int
	var keys []queue.JobKey
	for n := range u.open {
		ns = append(ns, n)
		keys = append(keys, queue.BundleKey(u.key, n))
	}
	var gone []int
	if len(ns) > 0 {
		present, err := u.q.Present(ctx, keys)
		if err != nil {
			return errQueue
		}
		for i, ok := range present {
			if !ok {
				gone = append(gone, ns[i])
			}
		}
	}
	agg, ok, err := u.q.UnpackState(ctx, u.hold, u.key, false, false, nil)
	if err != nil {
		return errQueue
	}
	if !ok {
		return errNotHeld
	}
	u.learn(agg)
	for _, n := range gone {
		if err := u.release(ctx, n); err != nil {
			return err
		}
	}
	if agg.Stop {
		return errStopped
	}
	return nil
}

// release deletes a finished bundle's item and gives its room back.
func (u *unpacker) release(ctx context.Context, n int) error {
	it := u.open[n]
	if it == nil {
		return nil
	}
	delete(u.open, n)
	if err := u.store.Delete(ctx, it.name); err != nil {
		return u.spoolErr("delete", err)
	}
	u.alive -= it.size
	return u.trim(ctx)
}

// trim gives back the room beyond the minimum that the items no longer need, in whole steps.
func (u *unpacker) trim(ctx context.Context) error {
	slack := u.min + u.grown - u.alive
	give := min(slack/growStep*growStep, u.grown)
	if give <= 0 {
		return nil
	}
	if _, err := u.q.SpoolShrink(ctx, u.hold, u.key, give, u.min+u.staged); err != nil {
		return errQueue
	}
	u.grown -= give
	return nil
}

// leaf is the walk's way of dealing with one entry: an entry whose size is known and within the whole-entry limit goes into a bundle,
// and any other, of unknown size or larger, is written as chunks.
func (u *unpacker) leaf(ctx context.Context, rd io.Reader, path string, size int64) (*hit, error) {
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
func (u *unpacker) add(ctx context.Context, rd io.Reader, size int64, path string, num int) error {
	w := u.w
	// An entry that would take the bundle past its size closes it first, so that one larger than a bundle is a bundle of its own.
	if u.cur != nil && len(u.cur.refs) > 0 && u.cur.lw.size+size+tarOverhead > w.cfg.BundleBytes {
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
	// Normalised, so that the same entries always make the same bytes, and the same SHA-256: that is what lets a later attempt at the
	// archive recognise a bundle it has already had scanned.
	hdr := &tar.Header{Name: "e" + strconv.Itoa(num), Size: size, Mode: 0o644, Uid: 0, Gid: 0, ModTime: time.Unix(0, 0), Typeflag: tar.TypeReg, Format: tar.FormatUSTAR}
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
	b.refs = append(b.refs, entryRef{num: num, path: path})
	if b.lw.size >= w.cfg.BundleBytes || len(b.refs) >= w.cfg.BundleEntries {
		return u.closeCur(ctx)
	}
	return nil
}

// writeErr says what a failed write is: the archive's read failing, the job ending, the queue or the spool.
func (u *unpacker) writeErr(ctx context.Context, err error) error {
	w := u.w
	switch {
	case errors.Is(err, errSpool), errors.Is(err, errQueue), errors.Is(err, errStopped), errors.Is(err, errNotHeld):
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

func (u *unpacker) openBundle(ctx context.Context) error {
	n := u.next
	u.next++
	name := u.itemName(n, FormTar)
	w, err := u.store.Put(ctx, name)
	if err != nil {
		return u.spoolErr("put", err)
	}
	lw := &itemWriter{u: u, ctx: ctx, w: w, h: sha256.New()}
	u.cur = &openBundle{n: n, name: name, w: w, lw: lw, tw: tar.NewWriter(lw)}
	return nil
}

// closeCur finishes the open bundle, queues its bundle job and keeps its item until the job has a result.
func (u *unpacker) closeCur(ctx context.Context) error {
	b := u.cur
	if b == nil {
		return nil
	}
	u.cur = nil
	if len(b.refs) == 0 {
		b.w.Abort()
		u.alive -= b.lw.size
		return nil
	}
	if err := b.tw.Close(); err != nil {
		b.w.Abort()
		return u.writeErr(ctx, err)
	}
	if _, err := b.w.Commit(ctx); err != nil {
		return u.spoolErr("commit", err)
	}
	return u.publish(ctx, &item{n: b.n, name: b.name, size: b.lw.size, refs: b.refs}, FormTar, hex.EncodeToString(b.lw.h.Sum(nil)))
}

// publish queues the bundle job for a written item, or, when an earlier attempt already scanned this very item, drops it.
func (u *unpacker) publish(ctx context.Context, it *item, form, sum string) error {
	agg, known, ok, err := u.q.AdmitBundle(ctx, u.hold, u.key, it.n, sum, form, u.excepted, 0, u.p.Cfg.Cache.CleanReuse)
	if err != nil {
		return errQueue
	}
	if !ok {
		_ = u.store.Delete(ctx, it.name)
		u.alive -= it.size
		return errStopped
	}
	u.learn(agg)
	if known {
		// Scanned by an earlier attempt: its result is already in the aggregate, and the item is not needed.
		if err := u.store.Delete(ctx, it.name); err != nil {
			return fmt.Errorf("%w: %v", errSpool, err)
		}
		u.alive -= it.size
		u.reused++
		if m := u.p.Metrics; m != nil {
			m.BundlesReused.Inc()
		}
		if err := u.trim(ctx); err != nil {
			return err
		}
	} else {
		u.open[it.n] = it
	}
	if agg.Stop {
		return errStopped
	}
	return nil
}

// chunks writes an entry of unknown size, or above the whole-entry limit, as overlapping chunks, each its own item: chunk i
// holds the bytes from i x W to i x W + W + O, so the stride is W and each chunk repeats the first O bytes of the next. Memory is
// one chunk, however large the entry.
func (u *unpacker) chunks(ctx context.Context, rd io.Reader, path string, num int) error {
	w := u.w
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
func (u *unpacker) chunk(ctx context.Context, b []byte, path string, num int) error {
	n := u.next
	u.next++
	name := u.itemName(n, FormChunk)
	sw, err := u.store.Put(ctx, name)
	if err != nil {
		return fmt.Errorf("%w: %v", errSpool, err)
	}
	iw := &itemWriter{u: u, ctx: ctx, w: sw, h: sha256.New()}
	if _, err := iw.Write(b); err != nil {
		sw.Abort()
		return u.writeErr(ctx, err)
	}
	if _, err := sw.Commit(ctx); err != nil {
		return fmt.Errorf("%w: %v", errSpool, err)
	}
	u.winEntry[n] = entryRef{num: num, path: path}
	return u.publish(ctx, &item{n: n, name: name, size: iw.size}, FormChunk, hex.EncodeToString(iw.h.Sum(nil)))
}

// nestedRandom opens a zip or a 7z that is an entry of the archive: it is written to the spool as an item of its own, kept until the archive
// ends, and read from there by ranges. It is opened only if its size is declared and the reservation can grow by that much at once;
// it never waits for the room, because nothing could ever free it. Otherwise the zip is scanned as an ordinary entry, with a not-opened
// coverage naming `archives`.
func (u *unpacker) nestedRandom(ctx context.Context, rd io.Reader, kind akind, path string, size int64, depth int) (*hit, error) {
	w := u.w
	if depth+1 > w.cfg.ArchiveDepth {
		return nil, limitErr{limDepth}
	}
	if size <= 0 {
		w.nested = true
		return w.leaf(ctx, rd, path, size)
	}
	ok, err := u.q.SpoolGrow(ctx, u.hold, u.key, size)
	if err != nil {
		return nil, errQueue
	}
	if !ok {
		w.nested = true
		return w.leaf(ctx, rd, path, size)
	}
	u.staged += size
	name := u.prefix + "z" + strconv.Itoa(u.zips)
	u.zips++
	sw, err := u.store.Put(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errSpool, err)
	}
	n, err := io.Copy(sw, io.LimitReader(rd, size+1))
	if err != nil || n != size {
		sw.Abort()
		if err != nil {
			return nil, u.writeErr(ctx, err)
		}
		return nil, limitErr{limFormat}
	}
	if _, err := sw.Commit(ctx); err != nil {
		return nil, fmt.Errorf("%w: %v", errSpool, err)
	}
	ra := newSpoolReaderAt(ctx, u.store, name, size)
	return w.randomAccess(ctx, ra, kind, size, path, depth+1)
}

// reasons is why content the unpacker itself handled was not opened.
func (u *unpacker) reasons() []string {
	var rs []string
	if u.w.rar {
		rs = append(rs, "rar")
	}
	if u.w.nested {
		rs = append(rs, "archives")
	}
	if u.w.encrypted { // an encrypted entry was skipped, on record
		rs = append(rs, "encrypted")
	}
	return rs
}

// cleanup aborts a write that was begun and not completed. The items are deleted by the caller, which lists the archive's prefix.
func (u *unpacker) cleanup() {
	if u.cur != nil {
		u.cur.w.Abort()
		u.cur = nil
	}
}

// spoolReaderAt reads an item of the spool by ranges, for a zip, in blocks that are kept.
type spoolReaderAt struct {
	ctx    context.Context
	store  spool.Store
	name   string
	size   int64
	blocks map[int64][]byte
	order  []int64
}

func newSpoolReaderAt(ctx context.Context, s spool.Store, name string, size int64) *spoolReaderAt {
	return &spoolReaderAt{ctx: ctx, store: s, name: name, size: size, blocks: map[int64][]byte{}}
}

func (r *spoolReaderAt) block(n int64) ([]byte, error) {
	if b, ok := r.blocks[n]; ok {
		return b, nil
	}
	start := n * rangeBlock
	length := min(rangeBlock, r.size-start)
	rc, err := r.store.GetRange(r.ctx, r.name, start, length)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	b := make([]byte, length)
	if _, err := io.ReadFull(rc, b); err != nil {
		return nil, err
	}
	if len(r.order) >= rangeBlocks {
		delete(r.blocks, r.order[0])
		r.order = r.order[1:]
	}
	r.blocks[n] = b
	r.order = append(r.order, n)
	return b, nil
}

// ReadAt implements io.ReaderAt. A zip is read from one goroutine, so it needs no lock.
func (r *spoolReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 || off >= r.size {
		return 0, io.EOF
	}
	n := 0
	for n < len(p) && off < r.size {
		b, err := r.block(off / rangeBlock)
		if err != nil {
			return n, err
		}
		c := copy(p[n:], b[off%rangeBlock:])
		n += c
		off += int64(c)
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// ---------------------------------------------------------------------------------------------
// The worker's side: scanning a bundle.

// ScanBundle scans the item of a bundle job as it streams in from rd, with nothing written to disk. A tar's members, each named
// e<entry number>, are scanned in turn, whole up to the whole-entry limit; a chunk is scanned whole. It returns the worst result:
// infected, then rejected, then failed, then limit, then clean, the lowest entry number first, and stops at the first detection.
// A chunk's result names its entry as -(seq+1), which the unpacker turns back into the entry's path.
func (p *Pipeline) ScanBundle(ctx context.Context, rd io.Reader, form string, seq int, excepted bool) (queue.BundleResult, error) {
	cfg := p.Cfg
	// Budgets are counted by the unpacker alone.
	cfg.ArchiveSize, cfg.ArchiveRatio = 1<<62, 1<<30
	r := &run{p: p}
	w := &walker{r: r, cfg: cfg, excepted: excepted}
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
		if w.encrypted {
			res.NotOpened = append(res.NotOpened, "encrypted")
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
	if w.encrypted {
		res.NotOpened = append(res.NotOpened, "encrypted")
	}
	return res, nil
}

// memberNumber is the entry number of a bundle's member e<number>.
func memberNumber(name string) (int, bool) {
	n, err := strconv.Atoi(strings.TrimPrefix(name, "e"))
	return n, err == nil && strings.HasPrefix(name, "e") && n >= 0
}

// UnpackRunner makes a Pipeline the Runner of an unpacker: it unpacks the archive instead of scanning it.
type UnpackRunner struct{ *Pipeline }

// Run implements the worker's Runner for an unpacker.
func (u UnpackRunner) Run(ctx context.Context, job Job) (Result, error) {
	return u.Pipeline.RunUnpack(ctx, job)
}
