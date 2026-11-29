package pipeline

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/engine"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/scratch"
)

// An archive above the largest file is walked where it is: a tar, a gzip and an OCI layout as they stream in, a zip by
// range requests when the server allows them. None is staged, and the digest and the size are taken on the stream.

// smallEnts are n entries within the whole-entry limit, so that nothing is scanned in chunks, which would keep a
// verdict out of the cache.
func smallEnts(n int) []ent {
	var es []ent
	for i := 0; i < n; i++ {
		es = append(es, ent{name: "f" + strconv.Itoa(i), data: filler(3 << 10)})
	}
	return es
}

// stagedAtScan is an engine that notes whether anything was on the scratch volume while it scanned.
type stagedAtScan struct {
	engine.Engine
	dir  string
	seen atomic.Int32
	// allow is how much of a file may be on the volume: nothing for an artefact whose size is known, and the largest file (and
	// the buffer that crosses it) for one whose size is not, which is staged until its format is known.
	allow int64
}

func (s *stagedAtScan) look() {
	es, _ := os.ReadDir(s.dir)
	for _, e := range es {
		if fi, err := e.Info(); err == nil && fi.Size() > s.allow {
			s.seen.Add(1)
		}
	}
}

func (s *stagedAtScan) ScanStream(ctx context.Context, r io.Reader) (engine.Reply, error) {
	s.look()
	return s.Engine.ScanStream(ctx, r)
}

func (s *stagedAtScan) ScanPath(ctx context.Context, p string) (engine.Reply, error) {
	s.look()
	return s.Engine.ScanPath(ctx, p)
}

func streamFixture(t *testing.T, mod func(*config.Worker)) (*fixture, *stagedAtScan) {
	f := archiveFixture(t, mod)
	probe := &stagedAtScan{Engine: f.p.Engine, dir: f.p.Cfg.WorkDir, allow: f.p.Cfg.MaxFileBytes + copyBuffer}
	f.p.Engine = probe
	return f, probe
}

func TestStreamedArchiveIsNeverStagedBeyondTheLargestFile(t *testing.T) {
	for name, build := range map[string]func(*testing.T, ...ent) []byte{
		"tar": tarOf,
		"tgz": func(t *testing.T, es ...ent) []byte { return gz(tarOf(t, es...)) },
	} {
		t.Run(name, func(t *testing.T) {
			f, probe := streamFixture(t, nil)
			clean := build(t, smallEnts(8)...)
			res := f.archive("/clean", clean)
			if res.Outcome != Clean || res.Mode != ModeArchive {
				t.Fatalf("%s %s %s", res.Outcome, res.Mode, res.Body)
			}
			// Read to its end: the digest and the size are those of the artefact, and a verdict can be kept.
			if res.SHA256 != digest(clean) || res.Size != int64(len(clean)) || res.Verdict == nil || res.Verdict.SHA256 != digest(clean) {
				t.Fatalf("sha %s size %d verdict %+v; want %s, %d", res.SHA256, res.Size, res.Verdict, digest(clean), len(clean))
			}
			bad := build(t, ent{name: "a", data: filler(20 << 10)}, ent{name: "lib/payload.bin", data: marker()}, ent{name: "z", data: filler(20 << 10)})
			wantInfected(t, f.archive("/bad", bad), "lodash!lib/payload.bin")
			if n := probe.seen.Load(); n != 0 {
				t.Fatalf("something was on the scratch volume while the engine scanned: %d times", n)
			}
		})
	}
}

// An archive whose size is known is not staged at all; one whose size is not is staged only until its format is known, and
// what was staged is gone once the walk has read it.
func TestStreamedArchiveWithAKnownSizeIsNeverStaged(t *testing.T) {
	f, probe := streamFixture(t, nil)
	probe.allow = 0
	data := tarOf(t, smallEnts(12)...)
	f.serveSized("/k", data)
	res := f.run("/k")
	if res.Outcome != Clean || res.Mode != ModeArchive || res.SHA256 != digest(data) {
		t.Fatalf("%s %s %s sha %s", res.Outcome, res.Mode, res.Body, res.SHA256)
	}
	if probe.seen.Load() != 0 {
		t.Fatal("an archive of known size was staged")
	}
}

// A walk that stops at a detection has not read the whole artefact, so it has no digest and keeps no verdict.
func TestStreamedArchiveStoppedEarlyHasNoDigest(t *testing.T) {
	f, _ := streamFixture(t, nil)
	bad := tarOf(t, ent{name: "lib/payload.bin", data: marker()}, ent{name: "z", data: filler(40 << 10)})
	res := f.archive("/bad", bad)
	wantInfected(t, res, "lodash!lib/payload.bin")
	if res.SHA256 != "" || res.Verdict != nil {
		t.Fatalf("a digest of bytes not read: %q, verdict %+v", res.SHA256, res.Verdict)
	}
}

// The total size limit applies to the bytes read, whatever the headers said.
func TestStreamedArchiveOverTheTotalLimit(t *testing.T) {
	f, _ := streamFixture(t, func(c *config.Worker) { c.MaxTotalBytes = 64 << 10 })
	big := tarOf(t, ent{name: "a", data: filler(40 << 10)}, ent{name: "b", data: filler(40 << 10)})
	res := f.archive("/big", big)
	if res.Outcome != Unsupported {
		t.Fatalf("%s %s", res.Outcome, res.Body)
	}
}

// A checksum that the server offered and the stream does not match fails the job and stores nothing.
func TestStreamedArchiveChecksumMismatch(t *testing.T) {
	f, _ := streamFixture(t, nil)
	data := tarOf(t, smallEnts(8)...)
	f.mux.HandleFunc("/c", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Checksum-Sha256", strings.Repeat("0", 64))
		_, _ = w.Write(data)
	})
	res := f.run("/c")
	if res.Outcome != Failed || res.Err != ErrChecksum || res.Verdict != nil {
		t.Fatalf("%s %q verdict %+v", res.Outcome, res.Err, res.Verdict)
	}
	// Entries scanned in chunks are no different: the stream is still read to its end and compared.
	big := tarOf(t, ent{name: "a", data: filler(20 << 10)})
	f.mux.HandleFunc("/w", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Checksum-Sha256", strings.Repeat("0", 64))
		_, _ = w.Write(big)
	})
	if res := f.run("/w"); res.Outcome != Failed || res.Err != ErrChecksum {
		t.Fatalf("%s %q", res.Outcome, res.Err)
	}
	// The offered one, when it is right, is accepted.
	f.mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Checksum-Sha256", digest(data))
		_, _ = w.Write(data)
	})
	if res := f.run("/ok"); res.Outcome != Clean || res.Verdict == nil {
		t.Fatalf("%s %s", res.Outcome, res.Body)
	}
}

// A stream that fails part-way is not a damaged archive: the job is handed back to be walked again.
func TestStreamedArchiveBreaks(t *testing.T) {
	f, _ := streamFixture(t, nil)
	data := gz(tarOf(t, ent{name: "a", data: filler(40 << 10)}, ent{name: "b", data: filler(40 << 10)}))
	f.mux.HandleFunc("/broken", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(data[:len(data)/2])
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	})
	_, err := f.p.Run(context.Background(), Job{Key: "k1", ArtefactURL: f.srv.URL + "/broken", Name: "lodash"})
	if !errors.Is(err, ErrStreamBroke) {
		t.Fatalf("err = %v, want the stream broke", err)
	}
}

// A zip is read by range requests when the server says it can, without staging it, and staged when it cannot.
func TestZipByRangeRequests(t *testing.T) {
	f, probe := streamFixture(t, nil)
	data := zipOf(t, ent{name: "x.bin", data: filler(20 << 10)}, ent{name: "lib/payload.bin", data: marker()})
	var ranges, whole atomic.Int32
	f.mux.HandleFunc("/ranged", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") != "" {
			ranges.Add(1)
		} else {
			whole.Add(1)
		}
		http.ServeContent(w, r, "a.zip", time.Time{}, strings.NewReader(string(data)))
	})
	res := f.run("/ranged")
	wantInfected(t, res, "lodash!lib/payload.bin")
	if ranges.Load() == 0 {
		t.Fatal("no range request was made")
	}
	if res.SHA256 != "" || res.Verdict != nil {
		t.Fatalf("the digest of an artefact that was never read whole: %q", res.SHA256)
	}
	if probe.seen.Load() != 0 {
		t.Fatal("a zip read by range requests was staged")
	}

	// A server that does not say Accept-Ranges: the zip is staged, and has a digest.
	f.serve("/plain", data)
	res = f.run("/plain")
	wantInfected(t, res, "lodash!lib/payload.bin")
	if res.SHA256 != digest(data) {
		t.Fatalf("a staged zip has its digest: %q", res.SHA256)
	}
}

// The reservation is set at the response headers, before the body is read: the artefact's size, or the total size limit when none
// was stated.
func TestReservationAtTheHeaders(t *testing.T) {
	data := tarOf(t, ent{name: "a", data: filler(20 << 10)})
	for name, tc := range map[string]struct {
		known bool
		want  func(cfg config.Worker, size int64) int64
	}{
		"known size":   {true, func(_ config.Worker, size int64) int64 { return size }},
		"unknown size": {false, func(c config.Worker, _ int64) int64 { return c.MaxTotalBytes }},
	} {
		t.Run(name, func(t *testing.T) {
			f, _ := streamFixture(t, nil)
			ledger := scratch.New(1 << 40)
			res := ledger.NewReservation()
			if tc.known {
				f.serveSized("/a", data)
			} else {
				f.serve("/a", data)
			}
			var at int64
			job := Job{Key: "k1", ArtefactURL: f.srv.URL + "/a", Name: "lodash", Scratch: res,
				OnHeaders: func(int64) error { at = res.Held(); return nil }}
			if _, err := f.p.Run(context.Background(), job); err != nil {
				t.Fatal(err)
			}
			if want := tc.want(f.p.Cfg, int64(len(data))); at != want {
				t.Fatalf("reserved %d at the headers, want %d", at, want)
			}
			res.Close()
			if ledger.Reserved() != 0 {
				t.Fatalf("%d left reserved", ledger.Reserved())
			}
		})
	}
}

// A job the ledger cannot cover yet is put back, before anything is downloaded; one that could never fit fails.
func TestReservationBusyAndNever(t *testing.T) {
	f, _ := streamFixture(t, nil)
	data := tarOf(t, ent{name: "a", data: filler(20 << 10)})
	var bodyRead atomic.Int32
	f.mux.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) {
		bodyRead.Add(1)
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		_, _ = w.Write(data)
	})
	ledger := scratch.New(int64(len(data)) * 2)
	other := ledger.NewReservation()
	if err := other.Set(int64(len(data)) + 1); err != nil {
		t.Fatal(err)
	}
	res := ledger.NewReservation()
	_, err := f.p.Run(context.Background(), Job{Key: "k1", ArtefactURL: f.srv.URL + "/a", Name: "lodash", Scratch: res})
	if !errors.Is(err, ErrScratchBusy) {
		t.Fatalf("err = %v, want the ledger cannot cover it yet", err)
	}
	if res.Held() != 0 {
		t.Fatalf("a job that was deferred holds %d", res.Held())
	}
	other.Close()
	out, err := f.p.Run(context.Background(), Job{Key: "k1", ArtefactURL: f.srv.URL + "/a", Name: "lodash", Scratch: res})
	if err != nil || out.Outcome != Clean {
		t.Fatalf("with room: %v %s %s", err, out.Outcome, out.Body)
	}
	res.Close()

	tiny := scratch.New(int64(len(data)) / 2).NewReservation()
	out, err = f.p.Run(context.Background(), Job{Key: "k1", ArtefactURL: f.srv.URL + "/a", Name: "lodash", Scratch: tiny})
	if err != nil || out.Outcome != Failed || out.Err != ErrNoScratch {
		t.Fatalf("an artefact that could never fit: %v %s %q", err, out.Outcome, out.Err)
	}
	if m, _ := filepath.Glob(filepath.Join(f.p.Cfg.WorkDir, "*")); len(m) != 0 {
		t.Fatalf("left behind: %v", m)
	}
}

// An archive with an encrypted entry in a stream: its digest is not known, so it is read again to find an exception, and
// the walk goes on where it is when there is one. Without one it is rejected, with the digest known.
func TestStreamedArchiveLateException(t *testing.T) {
	data := tarOf(t, ent{name: "fill", data: filler(20 << 10)}, ent{name: "vendor.zip", data: encZip()}, ent{name: "tail", data: filler(20 << 10)})
	now := time.Unix(1_700_000_000, 0) // the fixture's clock
	run := func(t *testing.T, records map[string]queue.Waiver, body []byte) (Result, *fixture) {
		f, _ := streamFixture(t, func(c *config.Worker) { c.Waivers, c.WaiverMaxDays = true, 30 })
		f.p.Waivers = &fakeWaivers{records: records}
		var reads atomic.Int32
		f.mux.HandleFunc("/x", func(w http.ResponseWriter, r *http.Request) { reads.Add(1); _, _ = w.Write(body) })
		res := f.runJob(Job{Key: "k1", ArtefactURL: f.srv.URL + "/x?token=secret-token", Name: "lodash", Version: "4.17.20", Scope: "entrepot"})
		if n := reads.Load(); n != 2 {
			t.Fatalf("the artefact was read %d times, once to walk and once for its digest", n)
		}
		return res, f
	}

	t.Run("excepted", func(t *testing.T) {
		res, _ := run(t, map[string]queue.Waiver{"entrepot:" + digest(data): grant(now, 7)}, data)
		wantAccepted(t, res, "lodash!vendor.zip!secret.txt", "SEC-1234")
	})
	t.Run("not excepted", func(t *testing.T) {
		res, _ := run(t, nil, data)
		wantRejected(t, res, "lodash!vendor.zip!secret.txt")
		if res.SHA256 != digest(data) {
			t.Fatalf("a rejected archive has its digest, for the approval console: %q", res.SHA256)
		}
	})
	t.Run("an infection beside it is found", func(t *testing.T) {
		bad := tarOf(t, ent{name: "fill", data: filler(20 << 10)}, ent{name: "vendor.zip", data: encZip()}, ent{name: "m", data: marker()})
		res, _ := run(t, map[string]queue.Waiver{"entrepot:" + digest(bad): grant(now, 7)}, bad)
		wantInfected(t, res, "lodash!m")
	})
}

// An artefact of unknown size that is walked as it streams in becomes a heavy job when the bytes read pass the threshold,
// once, as a staged one does.
func TestStreamedArchiveCountsAsHeavyWhenItPassesTheThreshold(t *testing.T) {
	f, _ := streamFixture(t, func(c *config.Worker) { c.HeavyThreshold = 10 << 10 })
	f.serve("/u", tarOf(t, smallEnts(12)...))
	var passed atomic.Int32
	res := f.runJob(Job{Key: "k1", ArtefactURL: f.srv.URL + "/u", Name: "lodash", OnThreshold: func() { passed.Add(1) }})
	if res.Outcome != Clean || passed.Load() != 1 {
		t.Fatalf("%s, threshold passed %d times", res.Outcome, passed.Load())
	}
}

// An artefact of unknown size is staged as it arrives, up to the largest file. If the body ends within it, it is an ordinary
// staged artefact, scanned whole, whatever it is; past it, a tar or a gzip is walked as a stream and anything else is staged on.
func TestUnknownSizeIsStagedUpToTheLargestFile(t *testing.T) {
	f, _ := streamFixture(t, nil)
	small := tarOf(t, ent{name: "a", data: filler(2 << 10)})
	// A small image: a tar whose layer is a gzip tar. Within the largest file it is scanned whole, and the engine opens it.
	layer := gz(tarOf(t, ent{name: "usr/bin/tool", data: marker()}))
	image := tarOf(t, ent{name: "blobs/sha256/ab12", data: layer})
	if len(small) > int(f.p.Cfg.MaxFileBytes) || len(image) > int(f.p.Cfg.MaxFileBytes) {
		t.Fatalf("the test's artefacts are not small: %d and %d", len(small), len(image))
	}
	for name, data := range map[string][]byte{"tar": small, "gzip": gz(small), "oci-layout": image} {
		f.serve("/"+name, data) // no Content-Length: the size is not known
		res := f.run("/" + name)
		if res.Mode != ModeWhole || res.SHA256 != digest(data) || res.Size != int64(len(data)) {
			t.Errorf("%s: mode %s, sha %s, size %d; want a whole scan of the staged artefact", name, res.Mode, res.SHA256, res.Size)
		}
	}
	// And a small one that is infected is found by the engine itself, scanning it whole, not by the walk.
	f.serve("/bad", tarOf(t, ent{name: "lib/payload.bin", data: marker()}))
	if res := f.run("/bad"); res.Outcome != Infected || res.Mode != ModeWhole {
		t.Fatalf("%s %s %s", res.Outcome, res.Mode, res.Body)
	}

	// Past the largest file, a tar and a gzip are walked as a stream.
	big := tarOf(t, smallEnts(8)...)
	for name, data := range map[string][]byte{"tar": big, "gzip": gz(big)} {
		if len(data) <= int(f.p.Cfg.MaxFileBytes) {
			t.Fatalf("the test's %s is not past the largest file", name)
		}
		f.serve("/big-"+name, data)
		res := f.run("/big-" + name)
		if res.Mode != ModeArchive || res.Outcome != Clean || res.SHA256 != digest(data) || res.Size != int64(len(data)) {
			t.Errorf("%s: mode %s, outcome %s, sha %s, size %d; want a walk of the whole stream with its digest", name, res.Mode, res.Outcome, res.SHA256, res.Size)
		}
	}

	// A zip of unknown size cannot be read by range requests: it is staged on, up to the total limit, and has its digest.
	zipped := zipOf(t, ent{name: "x.bin", data: filler(20 << 10)}, ent{name: "lib/payload.bin", data: marker()})
	f.serve("/zip", zipped)
	res := f.run("/zip")
	wantInfected(t, res, "lodash!lib/payload.bin")
	if res.SHA256 != digest(zipped) {
		t.Fatalf("a staged zip has its digest: %q", res.SHA256)
	}
}

// The room an artefact of unknown size holds is given back as soon as it is known what it is: at once when the body ends within
// the largest file, and when the staged start has been read when it is walked as a stream.
func TestUnknownSizeGivesItsReservationBack(t *testing.T) {
	f, _ := streamFixture(t, nil)
	ledger := scratch.New(1 << 40)
	for name, data := range map[string][]byte{"small": tarOf(t, ent{name: "a", data: filler(2 << 10)}), "big": tarOf(t, smallEnts(8)...)} {
		res := ledger.NewReservation()
		var atHeaders int64
		f.serve("/"+name, data)
		job := Job{Key: "k1", ArtefactURL: f.srv.URL + "/" + name, Name: "lodash", Scratch: res, OnHeaders: func(int64) error { atHeaders = res.Held(); return nil }}
		if _, err := f.p.Run(context.Background(), job); err != nil {
			t.Fatal(err)
		}
		if atHeaders != f.p.Cfg.MaxTotalBytes {
			t.Errorf("%s: reserved %d at the headers, want the total size limit", name, atHeaders)
		}
		// Within the largest file its own size is held; walked as a stream, nothing is: it is never staged.
		want := int64(len(data))
		if name == "big" {
			want = 0
		}
		if got := res.Held(); got != want {
			t.Errorf("%s: held %d at the end, want %d", name, got, want)
		}
		res.Close()
	}
	if ledger.Reserved() != 0 {
		t.Fatalf("%d left reserved", ledger.Reserved())
	}
}

// With a spool, a worker hands an archive over to an unpacker when it has found one above the largest file, and downloads no more;
// with none alive, or no spool, it scans the archive itself. A staged start of an artefact of unknown size is discarded.
func TestWorkerHandsAnArchiveOver(t *testing.T) {
	big := tarOf(t, smallEnts(8)...)
	for name, tc := range map[string]struct {
		unknown bool
		data    []byte
	}{
		"known size": {false, big}, "unknown size": {true, big}, "a zip": {false, zipOf(t, ent{name: "x", data: filler(20 << 10)})},
		"a gzip of unknown size": {true, gz(big)},
	} {
		t.Run(name, func(t *testing.T) {
			f, probe := streamFixture(t, nil)
			if tc.unknown {
				f.serve("/a", tc.data)
			} else {
				f.serveSized("/a", tc.data)
			}
			var handed atomic.Int32
			job := Job{Key: "k1", ArtefactURL: f.srv.URL + "/a", Name: "lodash", Handover: func(context.Context) (bool, error) { handed.Add(1); return true, nil }}
			_, err := f.p.Run(context.Background(), job)
			if !errors.Is(err, ErrHandedOver) || handed.Load() != 1 {
				t.Fatalf("err = %v, handed over %d times", err, handed.Load())
			}
			if m, _ := filepath.Glob(filepath.Join(f.p.Cfg.WorkDir, "*")); len(m) != 0 {
				t.Fatalf("left behind: %v", m)
			}
			_ = probe
			// No unpacker alive: the worker scans it itself.
			job.Handover = func(context.Context) (bool, error) { return false, nil }
			if res, err := f.p.Run(context.Background(), job); err != nil || res.Outcome != Clean {
				t.Fatalf("inline: %v %s", err, res.Outcome)
			}
		})
	}
	// Nothing is handed over that is not an archive above the largest file, or when archives are skipped.
	f, _ := streamFixture(t, nil)
	var calls atomic.Int32
	hand := func(context.Context) (bool, error) { calls.Add(1); return true, nil }
	f.serveSized("/small", tarOf(t, ent{name: "a", data: filler(1 << 10)}))
	f.serveSized("/plain", filler(40<<10))
	for _, path := range []string{"/small", "/plain"} {
		if res, err := f.p.Run(context.Background(), Job{Key: "k1", ArtefactURL: f.srv.URL + path, Name: "lodash", Handover: hand}); err != nil || res.Outcome != Clean {
			t.Fatalf("%s: %v %s", path, err, res.Outcome)
		}
	}
	f.serveSized("/big", big)
	if res, err := f.p.Run(context.Background(), Job{Key: "k1", ArtefactURL: f.srv.URL + "/big", Name: "lodash", Handover: hand, Options: Options{Archives: config.ArchivesSkip}}); err != nil || res.Outcome != Clean {
		t.Fatalf("skip: %v %s", err, res.Outcome)
	}
	if calls.Load() != 0 {
		t.Fatalf("handed over %d jobs that were not archives above the largest file", calls.Load())
	}
}
