package pipeline

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/spool"
)

// loopQueue stands in for the queue and the workers: a bundle that an unpacker queues is checked against the item in the spool, then
// scanned by a goroutine with the pipeline's own ScanBundle, streaming the item from the spool, and its result goes into an aggregate
// that merges as the queue's bundledone does. It also keeps the spool ledger.
type loopQueue struct {
	t     *testing.T
	scan  *Pipeline
	store *spool.Memory
	mu    sync.Mutex
	wg    sync.WaitGroup

	agg       queue.Aggregate
	sums      map[int]string // the SHA-256 of each bundle, as it was queued
	forms     map[int]string
	done      map[int]bool
	published []int
	held      bool // the archive is no longer held: State says so
	delay     time.Duration
	excepted  bool // the last bundle was queued as excepted

	limit    int64
	reserved map[queue.JobKey]int64
	grows    int
}

var _ UnpackQueue = (*loopQueue)(nil)

func newLoopQueue(t *testing.T, scan *Pipeline, store *spool.Memory) *loopQueue {
	return &loopQueue{t: t, scan: scan, store: store, sums: map[int]string{}, forms: map[int]string{}, done: map[int]bool{},
		limit: 1 << 40, reserved: map[queue.JobKey]int64{}}
}

var rank = map[queue.Outcome]int{queue.OutcomeInfected: 5, queue.OutcomeRejected: 4, queue.OutcomeFailed: 3, queue.OutcomeLimit: 2, queue.OutcomeClean: 1}

// merge is the queue's rule: the better rank wins, the lower entry number on a tie.
func (q *loopQueue) merge(r queue.BundleResult) {
	b := q.agg.First
	if b.Outcome == "" || rank[r.Outcome] > rank[b.Outcome] || (rank[r.Outcome] == rank[b.Outcome] && r.Outcome != queue.OutcomeClean && r.Entry < b.Entry) {
		q.agg.First = queue.Best{Outcome: r.Outcome, Entry: r.Entry, Name: r.Name}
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
	if r.Outcome == queue.OutcomeInfected || r.Outcome == queue.OutcomeRejected || r.Outcome == queue.OutcomeLimit {
		q.agg.Stop = true
	}
}

func (q *loopQueue) AdmitBundle(ctx context.Context, h queue.Hold, parent queue.JobKey, n int, sum, form string, excepted bool, _ int64, _ time.Duration) (queue.Aggregate, bool, bool, error) {
	// What a worker would be given: the item, whose digest is the one sent, which for a tar has members named e<number> and nothing else.
	name := fmt.Sprintf("%s/%d/%d", parent, h.Epoch, n)
	if form == FormChunk {
		name += ".c"
	}
	data, ok := q.store.Bytes(name)
	if !ok {
		q.t.Errorf("bundle %d: no item %s in the spool when it was queued", n, name)
		return queue.Aggregate{}, false, false, errors.New("no item")
	}
	if d := sha256.Sum256(data); hex.EncodeToString(d[:]) != sum {
		q.t.Errorf("bundle %d: the digest sent is not the item's", n)
	}
	if form == FormTar {
		tr := tar.NewReader(strings.NewReader(string(data)))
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
	defer q.mu.Unlock()
	if q.agg.Stop || q.held {
		return q.agg, false, false, nil
	}
	q.agg.Queued++
	q.sums[n], q.forms[n], q.excepted = sum, form, excepted
	q.published = append(q.published, n)
	q.wg.Add(1)
	go func() {
		defer q.wg.Done()
		time.Sleep(q.delay)
		var res queue.BundleResult
		rc, err := q.store.Get(ctx, name)
		if err != nil {
			res = queue.BundleResult{Outcome: queue.OutcomeFailed, Name: "bundle gone"} // the archive ended and took its items away
		} else {
			res, _ = q.scan.ScanBundle(ctx, rc, form, n, excepted)
			_ = rc.Close()
		}
		q.mu.Lock()
		defer q.mu.Unlock()
		q.agg.Done++
		q.merge(res)
		q.done[n] = true
	}()
	return q.agg, false, true, nil
}

var memberName = regexp.MustCompile(`^e[0-9]+$`)

func (q *loopQueue) UnpackState(_ context.Context, _ queue.Hold, _ queue.JobKey, walked, stop bool, own *queue.BundleResult) (queue.Aggregate, bool, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.held {
		return queue.Aggregate{}, false, nil
	}
	q.agg.Walked = q.agg.Walked || walked
	q.agg.Stop = q.agg.Stop || stop
	if own != nil {
		q.merge(*own)
	}
	return q.agg, true, nil
}

func (q *loopQueue) Present(_ context.Context, keys []queue.JobKey) ([]bool, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := make([]bool, len(keys))
	for i, k := range keys {
		var n int
		_, _ = fmt.Sscanf(string(k)[strings.LastIndex(string(k), ".")+1:], "%d", &n)
		out[i] = !q.done[n]
	}
	return out, nil
}

func (q *loopQueue) use() int64 {
	var n int64
	for _, v := range q.reserved {
		n += v
	}
	return n
}

func (q *loopQueue) SpoolReserve(_ context.Context, _ queue.Hold, k queue.JobKey, b int64) (bool, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.use()-q.reserved[k]+b > q.limit {
		return false, nil
	}
	q.reserved[k] = b
	return true, nil
}

func (q *loopQueue) SpoolGrow(_ context.Context, _ queue.Hold, k queue.JobKey, b int64) (bool, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.use()+b > q.limit {
		return false, nil
	}
	q.reserved[k] += b
	q.grows++
	return true, nil
}

func (q *loopQueue) SpoolShrink(_ context.Context, _ queue.Hold, k queue.JobKey, b, minimum int64) (bool, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.reserved[k] = max(q.reserved[k]-b, minimum)
	return true, nil
}

func (q *loopQueue) SpoolFree(_ context.Context, _ *queue.Hold, k queue.JobKey) (bool, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	delete(q.reserved, k)
	return true, nil
}

func (q *loopQueue) count() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.published)
}

// unpackFixture is a fixture whose archives are handed to an unpacker: f.up has no engine and writes to the spool, and the queue
// scans each bundle with f.p.
func unpackFixture(t *testing.T, mod func(*config.Worker)) (*fixture, *loopQueue) {
	f := archiveFixture(t, func(c *config.Worker) {
		c.BundleBytes, c.BundleEntries = 4<<10, 3
		c.ArchiveEntries, c.ArchiveSize = 10000, 64<<20
		if mod != nil {
			mod(c)
		}
	})
	store := spool.NewMemory()
	q := newLoopQueue(t, f.p, store)
	f.up = &Pipeline{Cfg: f.p.Cfg, Fetcher: f.p.Fetcher, Metrics: f.p.Metrics, Now: f.p.Now, Sleep: f.p.Sleep, Cache: f.p.Cache,
		Waivers: f.p.Waivers, Spool: store, UQ: q}
	return f, q
}

// unpackJob hands an archive to the unpacker, as a worker would, and returns its result.
func (f *fixture) unpackJob(path string, data []byte, q *loopQueue) Result {
	f.t.Helper()
	f.serveSized(path, data)
	f.up.Waivers = f.p.Waivers
	f.up.Cache = f.p.Cache
	res, err := f.up.RunUnpack(context.Background(), Job{Key: "k1", ArtefactURL: f.srv.URL + path + "?token=secret-token", Name: "lodash", Version: "4.17.20",
		Scope: "entrepot", Hold: queue.Hold{Worker: "u1", Epoch: 1}})
	if err != nil {
		f.t.Fatalf("RunUnpack: %v", err)
	}
	q.wg.Wait()
	// Nothing is left in the spool, and nothing is reserved: whatever the end, the archive's items go and its reservation is given back.
	st := q.store
	if names := st.Names(); len(names) != 0 {
		f.t.Errorf("items left in the spool: %v", names)
	}
	if st.Writes() != 0 {
		f.t.Errorf("%d writes left open", st.Writes())
	}
	q.mu.Lock()
	left := q.use()
	q.mu.Unlock()
	if left != 0 {
		f.t.Errorf("%d bytes still reserved", left)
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

// FR-9: the entries go to bundles, any worker scans them, and the result names the entry's path, which the unpacker kept: no path was
// in a bundle.
func TestUnpackFindsAnEntryByNumber(t *testing.T) {
	f, q := unpackFixture(t, nil)
	data := smallEntries(t, 20, 3<<10, ent{name: "lib/payload.bin", data: marker()})
	res := f.unpackJob("/u", gz(data), q)
	wantInfected(t, res, "lodash!lib/payload.bin")
	if n := q.count(); n < 2 {
		t.Fatalf("one bundle for twenty entries and a bundle entry limit of three: %d", n)
	}
}

func TestUnpackCleanIsCacheable(t *testing.T) {
	f, q := unpackFixture(t, nil)
	data := gz(smallEntries(t, 12, 3<<10))
	res := f.unpackJob("/c", data, q)
	if res.Outcome != Clean || res.Mode != ModeArchive || !strings.Contains(res.Body, `"findings":[]`) {
		t.Fatalf("%s %s %s", res.Outcome, res.Mode, res.Body)
	}
	// Read to its end: the digest is the artefact's, and a complete clean scan is cacheable.
	if res.Verdict == nil || res.SHA256 != digest(data) || res.Size != int64(len(data)) {
		t.Fatalf("verdict %+v sha %s size %d", res.Verdict, res.SHA256, res.Size)
	}
}

// An entry larger than a bundle is a bundle of its own.
func TestUnpackBigEntryIsABundleOfItsOwn(t *testing.T) {
	f, q := unpackFixture(t, nil)
	data := tarOf(t, ent{name: "a", data: filler(1 << 10)}, ent{name: "big.bin", data: filler(3<<10 + 512)}, ent{name: "b", data: filler(1 << 10)})
	res := f.unpackJob("/b", data, q)
	if res.Outcome != Clean {
		t.Fatalf("%s %s", res.Outcome, res.Body)
	}
	if n := q.count(); n != 3 {
		t.Fatalf("bundles = %d, want 3 (the small one, the big one, the last)", n)
	}
}

// An entry above the whole-entry limit is written as chunks, which the workers scan, and a detection in one names the entry's path;
// the chunks overlap, so a signature that crosses a boundary is whole in one of them.
func TestUnpackWritesAnEntryTooLargeAsChunks(t *testing.T) {
	f, q := unpackFixture(t, nil)
	big := filler(20 << 10)
	copy(big[10<<10:], clamdMarker())
	res := f.unpackJob("/o", tarOf(t, ent{name: "small", data: filler(1 << 10)}, ent{name: "huge.bin", data: big}), q)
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

	// A marker across a chunk boundary: with stride W = 2048 and overlap O = 256, chunk 1 starts at 2048 and holds 2048-... of the
	// marker's first bytes in chunk 0's tail too.
	f3, q3 := unpackFixture(t, nil)
	across := filler(20 << 10)
	m := clamdMarker()
	copy(across[2048+256-len(m)/2:], m) // straddles the end of chunk 0 (bytes 0 to 2304) and the start of chunk 1 (from 2048)
	res = f3.unpackJob("/x", tarOf(t, ent{name: "huge.bin", data: across}), q3)
	wantInfected(t, res, "lodash!huge.bin")

	f2, q2 := unpackFixture(t, nil)
	res = f2.unpackJob("/oc", tarOf(t, ent{name: "huge.bin", data: filler(20 << 10)}), q2)
	if res.Outcome != Clean || strings.Contains(res.Body, "ChitonScan.") {
		t.Fatalf("%s %s", res.Outcome, res.Body)
	}
	if res.Verdict == nil {
		t.Fatal("a chunked clean is a plain clean, and is cached as one")
	}
}

// A gzip's content has no declared size: it is written as chunks, and an entry that ends within one chunk is one chunk.
func TestUnpackEntryOfUnknownSizeIsChunks(t *testing.T) {
	f, q := unpackFixture(t, nil)
	res := f.unpackJob("/g", gz(filler(9<<10)), q)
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
func TestUnpackBudget(t *testing.T) {
	f, q := unpackFixture(t, func(c *config.Worker) { c.ArchiveEntries = 5 })
	res := f.unpackJob("/e", smallEntries(t, 20, 1<<10), q)
	wantLimit(t, res, limEntries)
}

// The ledger: an archive reserves at least 2L + 1 MiB up front, and what a staged copy takes as well; an archive the ledger cannot
// cover yet is put back before anything is downloaded.
func TestUnpackReservesAtTheStartAndIsDeferredWhenThereIsNoRoom(t *testing.T) {
	f, q := unpackFixture(t, nil)
	data := gz(smallEntries(t, 12, 3<<10))
	var bodyRead atomic.Int32
	f.mux.HandleFunc("/c", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.WriteHeader(200)
		_, _ = w.Write(data[:600]) // the headers and the first bytes, which a sniff needs: the rest is never read
		w.(http.Flusher).Flush()
		bodyRead.Add(1)
	})
	q.limit = f.p.Cfg.SpoolMin() - 1
	_, err := f.up.RunUnpack(context.Background(), Job{Key: "k1", ArtefactURL: f.srv.URL + "/c", Name: "lodash", Hold: queue.Hold{Worker: "u1", Epoch: 1}})
	if !errors.Is(err, ErrSpoolBusy) {
		t.Fatalf("err = %v, want the spool has no room yet", err)
	}
	if len(q.store.Names()) != 0 || q.use() != 0 {
		t.Fatal("a deferred archive left something behind")
	}
	// With room it goes.
	q.limit = 1 << 40
	if res := f.unpackJob("/c2", data, q); res.Outcome != Clean {
		t.Fatalf("%s %s", res.Outcome, res.Body)
	}
}

// With no ledger room beyond the minimum the walk waits for bundles to be scanned, takes the room again, and finishes; the items it
// has written never exceed what it reserved.
func TestUnpackWaitsForRoomAndFinishes(t *testing.T) {
	f, q := unpackFixture(t, nil)
	data := gz(smallEntries(t, 400, 3<<10)) // 1.2 MB of entries, over the 1 MiB minimum
	q.delay = 5 * time.Millisecond
	q.limit = f.p.Cfg.SpoolMin()
	res := f.unpackJob("/s", data, q)
	if res.Outcome != Clean {
		t.Fatalf("%s %s", res.Outcome, res.Body)
	}
	if n := q.count(); n < 100 {
		t.Fatalf("bundles = %d", n)
	}
}

// Cancelling the job aborts the write in progress and removes every item, and frees the reservation (the helper checks).
func TestUnpackCancelLeavesNothing(t *testing.T) {
	f, q := unpackFixture(t, nil)
	q.delay = time.Hour
	q.limit = f.p.Cfg.SpoolMin()
	data := gz(smallEntries(t, 400, 3<<10))
	f.serveSized("/k", data)
	ctx, cancel := context.WithCancelCause(context.Background())
	errStop := errors.New("shutdown")
	go func() { time.Sleep(300 * time.Millisecond); cancel(errStop) }()
	_, err := f.up.RunUnpack(ctx, Job{Key: "k1", ArtefactURL: f.srv.URL + "/k", Name: "n", Hold: queue.Hold{Worker: "u1", Epoch: 1}})
	if !errors.Is(err, errStop) {
		t.Fatalf("err = %v", err)
	}
	if names := q.store.Names(); len(names) != 0 {
		t.Fatalf("items left: %v", names)
	}
	if q.store.Writes() != 0 || q.use() != 0 {
		t.Fatalf("writes %d, reserved %d", q.store.Writes(), q.use())
	}
}

// The same archive makes the same bundles, byte for byte, so that a later attempt can tell what an earlier one scanned.
func TestUnpackBundlesAreDeterministic(t *testing.T) {
	data := gz(smallEntries(t, 20, 3<<10))
	var first map[int]string
	for i := 0; i < 2; i++ {
		f, q := unpackFixture(t, nil)
		f.unpackJob("/d", data, q)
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

// A zip is staged in the spool as one item, read back by ranges, and kept until the archive ends; it has its digest.
func TestUnpackStagesAZip(t *testing.T) {
	f, q := unpackFixture(t, nil)
	data := zipOf(t, ent{name: "x.bin", data: filler(20 << 10)}, ent{name: "lib/payload.bin", data: marker()})
	var staged int
	f.up.Spool.(*spool.Memory).Fail = func(op, name string) error {
		if op == "commit" && strings.HasSuffix(name, "/a") {
			staged++
		}
		return nil
	}
	res := f.unpackJob("/z", data, q)
	wantInfected(t, res, "lodash!lib/payload.bin")
	if staged != 1 {
		t.Fatalf("staged copies = %d", staged)
	}
	if res.SHA256 != digest(data) {
		t.Fatalf("a staged archive has its digest: %q", res.SHA256)
	}
}

// A nested zip is opened only if it can be reserved at once; otherwise it is scanned as an entry, with a not-opened finding naming archives.
func TestUnpackNestedZip(t *testing.T) {
	inner := zipOf(t, ent{name: "in.bin", data: marker()})
	data := tarOf(t, ent{name: "fill", data: filler(20 << 10)}, ent{name: "vendor.zip", data: inner})
	f, q := unpackFixture(t, nil)
	wantInfected(t, f.unpackJob("/n", data, q), "lodash!vendor.zip!in.bin")

	// With no room to grow by the zip's size, it is not opened: it is an ordinary entry and the finding says so.
	f2, q2 := unpackFixture(t, nil)
	q2.limit = f2.p.Cfg.SpoolMin()
	res := f2.unpackJob("/n2", data, q2)
	if _, _, real := realEngine(); real {
		// A real engine opens the zip itself, as an entry, and finds what is inside it.
		wantInfected(t, res, "lodash!vendor.zip")
		return
	}
	if res.Outcome != Clean || !strings.Contains(res.Body, "scanned as an ordinary entry") || res.Verdict != nil {
		t.Fatalf("%s %s verdict %v", res.Outcome, res.Body, res.Verdict)
	}
}

// With exceptions on, an archive is staged so that its digest is known before the walk, and it is walked as excepted from the
// start if an approver accepted exactly these bytes, which its bundles carry.
func TestUnpackExceptedFromTheStart(t *testing.T) {
	data := tarOf(t, ent{name: "fill", data: filler(20 << 10)}, ent{name: "vendor.zip", data: encZip()}, ent{name: "tail", data: filler(3 << 10)})
	now := time.Unix(1_700_000_000, 0)
	f, q := unpackFixture(t, func(c *config.Worker) { c.Waivers, c.WaiverMaxDays = true, 30 })
	f.p.Waivers = &fakeWaivers{records: map[string]queue.Waiver{"entrepot:" + digest(data): grant(now, 7)}}
	res := f.unpackJob("/x", data, q)
	wantAccepted(t, res, "lodash!vendor.zip!secret.txt", "SEC-1234")
	if !q.excepted {
		t.Fatal("the bundles were not queued as excepted")
	}
	// Without a record it is rejected at the encrypted entry, with the digest known.
	f2, q2 := unpackFixture(t, func(c *config.Worker) { c.Waivers, c.WaiverMaxDays = true, 30 })
	f2.p.Waivers = &fakeWaivers{}
	res = f2.unpackJob("/x", data, q2)
	wantRejected(t, res, "lodash!vendor.zip!secret.txt")
	if res.SHA256 != digest(data) {
		t.Fatalf("a rejected archive has its digest, for the approval console: %q", res.SHA256)
	}
}

// A bundle whose item is scanned on a worker sees the form: a chunk is one scan, with its result named by -(n+1).
func TestScanBundleForms(t *testing.T) {
	f := archiveFixture(t, nil)
	res, err := f.p.ScanBundle(context.Background(), strings.NewReader(string(append(filler(100), clamdMarker()...))), FormChunk, 4, false)
	if err != nil || res.Outcome != queue.OutcomeInfected || res.Entry != -5 {
		t.Fatalf("%+v %v", res, err)
	}
	res, err = f.p.ScanBundle(context.Background(), strings.NewReader(string(filler(100))), FormChunk, 4, false)
	if err != nil || res.Outcome != queue.OutcomeClean {
		t.Fatalf("%+v %v", res, err)
	}
	// A tar names its entries.
	data := tarOfMembers(t, map[string][]byte{"e7": marker()})
	res, err = f.p.ScanBundle(context.Background(), strings.NewReader(string(data)), FormTar, 0, false)
	if err != nil || res.Outcome != queue.OutcomeInfected || res.Entry != 7 {
		t.Fatalf("%+v %v", res, err)
	}
	// A damaged tar fails and is not clean.
	res, _ = f.p.ScanBundle(context.Background(), strings.NewReader("not a tar"), FormTar, 0, false)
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

func clamdMarker() []byte { return marker() }

func init() { pollEvery = 10 * time.Millisecond }

var _ = io.EOF
