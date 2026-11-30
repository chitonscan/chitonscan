package pipeline

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/spool"
)

// loopQueue stands in for the queue and the workers: a bundle that the walk queues is checked against the item in the spool, then
// scanned by a goroutine with the pipeline's own ScanBundle, streaming the item from the spool, and its result goes into an
// aggregate that merges as the queue's bundledone does.
type loopQueue struct {
	t     *testing.T
	scan  *Pipeline
	store *spool.Memory
	mu    sync.Mutex
	wg    sync.WaitGroup

	busy      bool // Fanout answers that no place is free
	agg       queue.Aggregate
	sums      map[int]string // the SHA-256 of each bundle, as it was queued
	forms     map[int]string
	published []int
	walked    int
	// onAdmit, when set, is called after each bundle is queued, with its number.
	onAdmit func(n int)
}

var _ FanQueue = (*loopQueue)(nil)

func newLoopQueue(t *testing.T, scan *Pipeline, store *spool.Memory) *loopQueue {
	return &loopQueue{t: t, scan: scan, store: store, sums: map[int]string{}, forms: map[int]string{}}
}

var rank = map[queue.Outcome]int{queue.OutcomeInfected: 5, queue.OutcomeRejected: 4, queue.OutcomeFailed: 3, queue.OutcomeLimit: 2, queue.OutcomeClean: 1}

// merge is the queue's rule: the better rank wins, the lower entry number on a tie; a detection or a rejection stops the archive.
func (q *loopQueue) merge(r queue.BundleResult, seq int64) {
	b := q.agg.First
	if b.Outcome == "" || rank[r.Outcome] > rank[b.Outcome] || (rank[r.Outcome] == rank[b.Outcome] && r.Outcome != queue.OutcomeClean && r.Entry < b.Entry) {
		q.agg.First = queue.Best{Outcome: r.Outcome, Entry: r.Entry, Seq: seq, Name: r.Name}
	}
	for _, p := range r.NotOpened {
		found := false
		for _, x := range q.agg.NotOpened {
			found = found || p == x
		}
		if !found {
			q.agg.NotOpened = append(q.agg.NotOpened, p)
		}
	}
	if r.Outcome == queue.OutcomeInfected || r.Outcome == queue.OutcomeRejected {
		q.agg.Stop = true
	}
}

func (q *loopQueue) Fanout(_ context.Context, _ queue.Hold, _ queue.JobKey, _ int, afresh bool) (queue.FanStart, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.busy {
		return queue.FanStart{Status: queue.FanBusy}, nil
	}
	if q.agg.Gen == 0 || afresh {
		q.agg = queue.Aggregate{Gen: q.agg.Gen + 1}
		return queue.FanStart{Status: queue.FanFresh, Agg: q.agg}, nil
	}
	return queue.FanStart{Status: queue.FanResume, Agg: q.agg}, nil
}

func (q *loopQueue) AdmitBundle(ctx context.Context, _ queue.Hold, parent queue.JobKey, gen int64, n int, form, sum string, at int64, atSum string) (bool, error) {
	// What a worker would be given: the item, whose digest is the one sent, which for a tar has members named e<number> and nothing
	// else, and the paths beside it.
	name := fmt.Sprintf("%s/%d/%d", parent, gen, n)
	if form == FormChunk {
		name += ".c"
	}
	data, ok := q.store.Bytes(name)
	if !ok {
		q.t.Errorf("bundle %d: no item %s in the spool when it was queued", n, name)
		return false, errors.New("no item")
	}
	if _, ok := q.store.Bytes(fmt.Sprintf("%s/%d/%d.p", parent, gen, n)); !ok {
		q.t.Errorf("bundle %d: no paths beside it", n)
	}
	if d := sha256.Sum256(data); hex.EncodeToString(d[:]) != sum {
		q.t.Errorf("bundle %d: the digest sent is not the item's", n)
	}
	if form == FormTar {
		tr := tar.NewReader(bytes.NewReader(data))
		for {
			hdr, err := tr.Next()
			if err != nil {
				break
			}
			if !memberName.MatchString(hdr.Name) || hdr.Typeflag != tar.TypeReg || hdr.Linkname != "" || len(hdr.PAXRecords) != 0 {
				q.t.Errorf("bundle %d: member %q", n, hdr.Name)
			}
		}
	}
	q.mu.Lock()
	if gen != q.agg.Gen || q.agg.Stop {
		q.mu.Unlock()
		return false, nil
	}
	if int64(n) < q.agg.Queued {
		q.mu.Unlock()
		return true, nil
	}
	if int64(n) != q.agg.Queued {
		q.mu.Unlock()
		q.t.Errorf("bundle %d queued after %d", n, q.agg.Queued)
		return false, errors.New("out of order")
	}
	q.agg.Queued++
	q.agg.ResumeAt, q.agg.ResumeSHA = at, atSum
	q.sums[n], q.forms[n] = sum, form
	q.published = append(q.published, n)
	q.wg.Add(1)
	q.mu.Unlock()
	go func() {
		defer q.wg.Done()
		var res queue.BundleResult
		rc, err := q.store.Get(context.Background(), name)
		if err != nil {
			res = queue.BundleResult{Outcome: queue.OutcomeFailed, Name: "bundle gone"}
		} else {
			res, _ = q.scan.ScanBundle(context.Background(), rc, form, n)
			_ = rc.Close()
		}
		q.mu.Lock()
		defer q.mu.Unlock()
		if gen != q.agg.Gen {
			return // a bundle of an earlier generation
		}
		q.agg.Done++
		q.merge(res, int64(n))
	}()
	if q.onAdmit != nil {
		q.onAdmit(n)
	}
	return true, nil
}

func (q *loopQueue) Walked(_ context.Context, _ queue.Hold, _ queue.JobKey, gen int64, sha string, size int64, own *queue.BundleResult) (queue.WalkedStatus, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if gen != q.agg.Gen {
		return queue.WalkedNotHeld, nil
	}
	if own != nil {
		q.merge(*own, -1)
	}
	q.agg.Walked, q.agg.SHA, q.agg.Size = true, sha, size
	q.walked++
	if q.agg.Done == q.agg.Queued {
		return queue.WalkedFinish, nil
	}
	return queue.WalkedFanned, nil
}

var memberName = regexp.MustCompile(`^e[0-9]+$`)

func (q *loopQueue) count() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.published)
}

func (q *loopQueue) aggregate() queue.Aggregate {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.agg
}

// fanFixture is a fixture whose archives above the largest file are fanned out: the pipeline has a spool and a queue that scans each
// bundle with the same pipeline.
func fanFixture(t *testing.T, mod func(*config.Worker)) (*fixture, *loopQueue) {
	f := archiveFixture(t, func(c *config.Worker) {
		c.BundleBytes, c.BundleEntries = 4<<10, 3
		c.ArchiveEntries, c.ArchiveSize = 10000, 64<<20
		c.FanoutMax = 4
		if mod != nil {
			mod(c)
		}
	})
	store := spool.NewMemory()
	q := newLoopQueue(t, f.p, store)
	f.p.Spool, f.p.FQ = store, q
	return f, q
}

func (f *fixture) fanJobOf(path string) Job {
	return Job{Key: "k1", ArtefactURL: f.srv.URL + path + "?token=secret-token", Name: "lodash", Version: "4.17.20",
		UseCache: true, Fan: true, Hold: queue.Hold{Worker: "w1", Epoch: 1}}
}

// fanJob runs an archive as a worker would: the walk fans it out and lets it go, the bundles are scanned, and then the archive is
// finished from its aggregate, and its items deleted. data is served at path, unless it is nil and path is served already.
func (f *fixture) fanJob(path string, data []byte, q *loopQueue) Result {
	f.t.Helper()
	if data != nil {
		f.serveSized(path, data)
	}
	job := f.fanJobOf(path)
	if _, err := f.p.Run(context.Background(), job); !errors.Is(err, ErrFanned) {
		f.t.Fatalf("Run = %v, want the archive fanned out", err)
	}
	return f.finish(job, q)
}

func (f *fixture) finish(job Job, q *loopQueue) Result {
	f.t.Helper()
	q.wg.Wait()
	st := q.store
	if st.Writes() != 0 {
		f.t.Errorf("%d writes left open", st.Writes())
	}
	res := f.p.Finish(context.Background(), job, q.aggregate())
	f.p.DeleteItems(context.Background(), job.Key)
	if names := st.Names(); len(names) != 0 {
		f.t.Errorf("items left in the spool: %v", names)
	}
	return res
}

func smallEntries(t *testing.T, n, size int, extra ...ent) []byte {
	var es []ent
	for i := 0; i < n; i++ {
		es = append(es, ent{name: fmt.Sprintf("dir/f%d", i), data: filler(size)})
	}
	return tarOf(t, append(es, extra...)...)
}

// FR-9: the entries go to bundles, any worker scans them, and the result names the entry's path, which the walk wrote beside the
// bundle: no path was in a bundle.
func TestFanoutFindsAnEntryByNumber(t *testing.T) {
	f, q := fanFixture(t, nil)
	data := smallEntries(t, 20, 3<<10, ent{name: "lib/payload.bin", data: marker()})
	res := f.fanJob("/u", gz(data), q)
	wantInfected(t, res, "lodash!lib/payload.bin")
	if n := q.count(); n < 2 {
		t.Fatalf("one bundle for twenty entries and a bundle entry limit of three: %d", n)
	}
}

func TestFanoutCleanIsCacheable(t *testing.T) {
	f, q := fanFixture(t, nil)
	data := gz(smallEntries(t, 12, 3<<10))
	res := f.fanJob("/c", data, q)
	if res.Outcome != Clean || res.Mode != ModeArchive || !strings.Contains(res.Body, `"findings":[]`) {
		t.Fatalf("%s %s %s", res.Outcome, res.Mode, res.Body)
	}
	// Read to its end: the digest is the artefact's, and a complete clean scan is cacheable.
	if res.Verdict == nil || res.SHA256 != digest(data) || res.Size != int64(len(data)) {
		t.Fatalf("verdict %+v sha %s size %d", res.Verdict, res.SHA256, res.Size)
	}
}

// An entry larger than a bundle is a bundle of its own.
func TestFanoutBigEntryIsABundleOfItsOwn(t *testing.T) {
	f, q := fanFixture(t, func(c *config.Worker) { c.MaxFileBytes = 4 << 10 })
	data := tarOf(t, ent{name: "a", data: filler(1 << 10)}, ent{name: "big.bin", data: filler(3<<10 + 512)}, ent{name: "b", data: filler(1 << 10)})
	res := f.fanJob("/b", data, q)
	if res.Outcome != Clean {
		t.Fatalf("%s %s", res.Outcome, res.Body)
	}
	if n := q.count(); n != 3 {
		t.Fatalf("bundles = %d, want 3 (the small one, the big one, the last)", n)
	}
}

// An entry above the whole-entry limit is written as chunks, which the workers scan, and a detection in one names the entry's path;
// the chunks overlap, so a signature that crosses a boundary is whole in one of them.
func TestFanoutWritesAnEntryTooLargeAsChunks(t *testing.T) {
	f, q := fanFixture(t, nil)
	big := filler(20 << 10)
	copy(big[10<<10:], marker())
	res := f.fanJob("/o", tarOf(t, ent{name: "small", data: filler(1 << 10)}, ent{name: "huge.bin", data: big}), q)
	wantInfected(t, res, "lodash!huge.bin")
	q.mu.Lock()
	chunks := 0
	for _, form := range q.forms {
		if form == FormChunk {
			chunks++
		}
	}
	q.mu.Unlock()
	if chunks < 2 {
		t.Fatalf("chunks = %d", chunks)
	}

	// A marker across a chunk boundary: with stride W = 2048 and overlap O = 256, it straddles the end of chunk 0 (bytes 0 to 2304)
	// and the start of chunk 1 (from 2048).
	f3, q3 := fanFixture(t, nil)
	across := filler(20 << 10)
	m := marker()
	copy(across[2048+256-len(m)/2:], m)
	res = f3.fanJob("/x", tarOf(t, ent{name: "huge.bin", data: across}), q3)
	wantInfected(t, res, "lodash!huge.bin")

	f2, q2 := fanFixture(t, nil)
	res = f2.fanJob("/oc", tarOf(t, ent{name: "huge.bin", data: filler(20 << 10)}), q2)
	if res.Outcome != Clean || strings.Contains(res.Body, "ChitonScan.") {
		t.Fatalf("%s %s", res.Outcome, res.Body)
	}
	if res.Verdict == nil {
		t.Fatal("a chunked clean is a plain clean, and is cached as one")
	}
}

// A gzip's content has no declared size: it is written as chunks, and an entry that ends within one chunk is one chunk.
func TestFanoutEntryOfUnknownSizeIsChunks(t *testing.T) {
	f, q := fanFixture(t, nil)
	res := f.fanJob("/g", gz(filler(9<<10)), q)
	if res.Outcome != Clean {
		t.Fatalf("%s %s", res.Outcome, res.Body)
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	for n, form := range q.forms {
		if form != FormChunk {
			t.Fatalf("item %d is a %s", n, form)
		}
	}
	if len(q.forms) < 3 {
		t.Fatalf("a 9 KiB entry in chunks of 2 KiB: %d items", len(q.forms))
	}
}

// A budget ends the walk as a limit, whatever the bundles say.
func TestFanoutBudget(t *testing.T) {
	f, q := fanFixture(t, func(c *config.Worker) { c.ArchiveEntries = 5 })
	res := f.fanJob("/e", smallEntries(t, 20, 1<<10), q)
	wantLimit(t, res, limEntries)
}

// With every place taken, an archive is deferred at its response headers, having downloaded nothing more and written nothing.
func TestFanoutBusyDefers(t *testing.T) {
	f, q := fanFixture(t, nil)
	q.busy = true
	data := gz(smallEntries(t, 12, 3<<10))
	var bodies atomic.Int32
	f.mux.HandleFunc("/c", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.WriteHeader(200)
		_, _ = w.Write(data[:600]) // the headers and the first bytes, which a sniff needs: the rest is never read
		w.(http.Flusher).Flush()
		bodies.Add(1)
	})
	if _, err := f.p.Run(context.Background(), f.fanJobOf("/c")); !errors.Is(err, ErrSpoolBusy) {
		t.Fatalf("err = %v, want no place yet", err)
	}
	if len(q.store.Names()) != 0 || q.count() != 0 {
		t.Fatal("a deferred archive left something behind")
	}
	// A place is free: it goes.
	q.busy = false
	if res := f.fanJob("/c2", data, q); res.Outcome != Clean {
		t.Fatalf("%s %s", res.Outcome, res.Body)
	}
}

// A stop part way leaves no write open, and the bundles queued so far stand, with their items, for the next walk to resume from.
func TestFanoutStopLeavesTheBundles(t *testing.T) {
	f, q := fanFixture(t, nil)
	data := gz(smallEntries(t, 40, 3<<10))
	f.serveSized("/k", data)
	ctx, cancel := context.WithCancelCause(context.Background())
	errStop := errors.New("shutdown")
	q.onAdmit = func(n int) {
		if n == 3 {
			cancel(errStop)
		}
	}
	if _, err := f.p.Run(ctx, f.fanJobOf("/k")); !errors.Is(err, errStop) {
		t.Fatalf("err = %v", err)
	}
	q.wg.Wait()
	if q.store.Writes() != 0 {
		t.Fatalf("%d writes left open", q.store.Writes())
	}
	if a := q.aggregate(); a.Queued != 4 || a.Walked {
		t.Fatalf("aggregate = %+v", a)
	}
	if len(q.store.Names()) < 8 {
		t.Fatalf("the queued bundles' items went: %v", q.store.Names())
	}
}

// A walk taken over from a lost one reads the archive again, forms the same bundles, writes and queues none of those already
// queued, checks the archive up to where the lost walk stopped, and goes on from there.
func TestFanoutResumes(t *testing.T) {
	f, q := fanFixture(t, nil)
	data := gz(smallEntries(t, 40, 3<<10, ent{name: "lib/payload.bin", data: marker()}))
	f.serveSized("/r", data)
	ctx, cancel := context.WithCancelCause(context.Background())
	q.onAdmit = func(n int) {
		if n == 4 {
			cancel(errors.New("lost"))
		}
	}
	if _, err := f.p.Run(ctx, f.fanJobOf("/r")); err == nil || errors.Is(err, ErrFanned) {
		t.Fatalf("err = %v", err)
	}
	q.wg.Wait()
	first := q.aggregate()
	if first.Queued != 5 {
		t.Fatalf("queued before the loss = %d", first.Queued)
	}
	var puts atomic.Int32
	var rewritten atomic.Int32
	q.store.Fail = func(op, name string) error {
		if op == "put" {
			puts.Add(1)
			for n := 0; n < 5; n++ {
				if name == fmt.Sprintf("k1/%d/%d", first.Gen, n) {
					rewritten.Add(1)
				}
			}
		}
		return nil
	}
	q.onAdmit = nil
	job := f.fanJobOf("/r")
	job.Hold.Epoch = 2
	if _, err := f.p.Run(context.Background(), job); !errors.Is(err, ErrFanned) {
		t.Fatalf("resumed Run = %v", err)
	}
	if rewritten.Load() != 0 || puts.Load() == 0 {
		t.Fatalf("a resumed walk wrote %d items again, and %d in all", rewritten.Load(), puts.Load())
	}
	q.mu.Lock()
	gen := q.agg.Gen
	q.mu.Unlock()
	if gen != first.Gen {
		t.Fatalf("a resumed walk started a new generation")
	}
	q.wg.Wait()
	q.store.Fail = nil
	wantInfected(t, f.finish(job, q), "lodash!lib/payload.bin")
}

// A walk taken over from a lost one that finds the archive different up to where the lost one stopped starts afresh: a new
// generation, the old items deleted, and the archive handed back, since what it read has gone by.
func TestFanoutResumeOfAChangedArchiveStartsAfresh(t *testing.T) {
	f, q := fanFixture(t, nil)
	var serve atomic.Value
	serve.Store(gz(smallEntries(t, 40, 3<<10)))
	f.mux.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) {
		b := serve.Load().([]byte)
		w.Header().Set("Content-Length", strconv.Itoa(len(b)))
		_, _ = w.Write(b)
	})
	ctx, cancel := context.WithCancelCause(context.Background())
	q.onAdmit = func(n int) {
		if n == 2 {
			cancel(errors.New("lost"))
		}
	}
	_, _ = f.p.Run(ctx, f.fanJobOf("/a"))
	q.wg.Wait()
	q.onAdmit = nil
	old := q.aggregate()
	serve.Store(gz(smallEntries(t, 40, 3<<10))) // the same shape, other bytes
	if _, err := f.p.Run(context.Background(), f.fanJobOf("/a")); !errors.Is(err, ErrStreamBroke) {
		t.Fatalf("err = %v, want the archive handed back", err)
	}
	if a := q.aggregate(); a.Gen != old.Gen+1 || a.Queued != 0 {
		t.Fatalf("aggregate = %+v, want a new generation", a)
	}
	if names := q.store.Names(); len(names) != 0 {
		t.Fatalf("items of the old generation left: %v", names)
	}
	// The next walk is a fresh one, and goes to the end.
	if res := f.fanJob("/a", nil, q); res.Outcome != Clean {
		t.Fatalf("%s %s", res.Outcome, res.Body)
	}
}

// The same archive makes the same bundles, byte for byte.
func TestFanoutBundlesAreDeterministic(t *testing.T) {
	data := gz(smallEntries(t, 20, 3<<10))
	var first map[int]string
	for i := 0; i < 2; i++ {
		f, q := fanFixture(t, nil)
		f.fanJob("/d", data, q)
		if i == 0 {
			first = q.sums
			continue
		}
		if len(first) < 3 || len(q.sums) != len(first) {
			t.Fatalf("bundles: %d and %d", len(first), len(q.sums))
		}
		for n, sum := range first {
			if q.sums[n] != sum {
				t.Fatalf("bundle %d differs between two walks of the same archive", n)
			}
		}
	}
}

// A zip is staged on the scratch volume, not in the spool, and walked from there; it has its digest.
func TestFanoutStagesAZip(t *testing.T) {
	f, q := fanFixture(t, nil)
	data := zipOf(t, ent{name: "x.bin", data: filler(20 << 10)}, ent{name: "lib/payload.bin", data: marker()})
	res := f.fanJob("/z", data, q)
	wantInfected(t, res, "lodash!lib/payload.bin")
	if res.SHA256 != digest(data) {
		t.Fatalf("a staged archive has its digest: %q", res.SHA256)
	}
}

// A nested zip within the largest file is copied aside on the scratch volume and walked, as inline, and its entries go to bundles.
// One above it is scanned in chunks, not opened, with a not-opened finding naming archives.
func TestFanoutNestedZip(t *testing.T) {
	inner := storedZip(t, ent{name: "in.bin", data: marker()})
	data := tarOf(t, ent{name: "fill", data: filler(20 << 10)}, ent{name: "vendor.zip", data: inner})
	f, q := fanFixture(t, nil)
	wantInfected(t, f.fanJob("/n", data, q), "lodash!vendor.zip!in.bin")

	big := zipOf(t, ent{name: "fill", data: filler(20 << 10)}, ent{name: "in.bin", data: []byte("fine")})
	f2, q2 := fanFixture(t, nil)
	res := f2.fanJob("/n2", tarOf(t, ent{name: "fill", data: filler(4 << 10)}, ent{name: "vendor.zip", data: big}), q2)
	if res.Outcome != Clean || !strings.Contains(res.Body, "scanned as an ordinary entry") || res.Verdict != nil {
		t.Fatalf("%s %s verdict %v", res.Outcome, res.Body, res.Verdict)
	}
}

// storedZip is a zip whose entries are stored, not compressed, so that what is in them is in its bytes.
func storedZip(t *testing.T, es ...ent) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for _, e := range es {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: e.name, Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write(e.data)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// An encrypted entry stops the walk: the archive is rejected, naming the entry, which the walk wrote beside its bundles.
func TestFanoutEncryptedIsRejected(t *testing.T) {
	f, q := fanFixture(t, nil)
	res := f.fanJob("/e", testdata(t, "encrypted.7z"), q)
	if res.Outcome != Rejected || !strings.HasPrefix(res.RejectedEntry, "lodash") {
		t.Fatalf("%s %q %s", res.Outcome, res.RejectedEntry, res.Body)
	}
}

// A bundle whose item is scanned on a worker sees the form: a chunk is one scan, with its result named by -(n+1).
func TestScanBundleForms(t *testing.T) {
	f := archiveFixture(t, nil)
	res, err := f.p.ScanBundle(context.Background(), strings.NewReader(string(append(filler(100), marker()...))), FormChunk, 4)
	if err != nil || res.Outcome != queue.OutcomeInfected || res.Entry != -5 {
		t.Fatalf("%+v %v", res, err)
	}
	res, err = f.p.ScanBundle(context.Background(), strings.NewReader(string(filler(100))), FormChunk, 4)
	if err != nil || res.Outcome != queue.OutcomeClean {
		t.Fatalf("%+v %v", res, err)
	}
	// A tar names its entries.
	data := tarOfMembers(t, map[string][]byte{"e7": marker()})
	res, err = f.p.ScanBundle(context.Background(), strings.NewReader(string(data)), FormTar, 0)
	if err != nil || res.Outcome != queue.OutcomeInfected || res.Entry != 7 {
		t.Fatalf("%+v %v", res, err)
	}
	// A damaged tar fails and is not clean.
	res, _ = f.p.ScanBundle(context.Background(), strings.NewReader("not a tar"), FormTar, 0)
	if res.Outcome != queue.OutcomeFailed {
		t.Fatalf("%+v", res)
	}
}

func tarOfMembers(t *testing.T, m map[string][]byte) []byte {
	t.Helper()
	var b strings.Builder
	tw := tar.NewWriter(&b)
	for n, d := range m {
		_ = tw.WriteHeader(&tar.Header{Name: n, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(d))})
		_, _ = tw.Write(d)
	}
	_ = tw.Close()
	return []byte(b.String())
}
