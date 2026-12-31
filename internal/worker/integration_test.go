//go:build integration

package worker

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/google/uuid"
	"github.com/klauspost/compress/zstd"
	"github.com/redis/go-redis/v9"

	"github.com/chitonscan/chitonscan/internal/cache"
	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/db/dbtest"
	"github.com/chitonscan/chitonscan/internal/engine"
	"github.com/chitonscan/chitonscan/internal/inspect"
	"github.com/chitonscan/chitonscan/internal/pipeline"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/records"
	"github.com/chitonscan/chitonscan/internal/store"
)

// boundary is the compose stack's test pattern.
const boundary = "CHITONSCAN-TEST-BOUNDARY-PATTERN"

// eicar is the standard test string; the compose stack's test signature is its MD5.
const eicar = `X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`

// valkeyDB is this package's Valkey database: its task server must take only its own tasks (see queue's testValkey).
const valkeyDB = 15

// testStore is a Store on a bucket of its own at CHITOND_TEST_S3, removed after the test.
func testStore(t *testing.T) *store.Store {
	t.Helper()
	addr := os.Getenv("CHITOND_TEST_S3")
	if addr == "" {
		t.Skip("CHITOND_TEST_S3 is not set")
	}
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	bucket := "worker-" + hex.EncodeToString(b)
	target, err := config.ParseS3URL(addr + "/" + bucket)
	if err != nil {
		t.Fatal(err)
	}
	creds := filepath.Join(t.TempDir(), "s3.json")
	if err := os.WriteFile(creds, []byte(`{"accessKey":"chitonscan","secretKey":"chitonscan-test-secret"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	dep := &config.Deployment{S3Target: target}
	dep.S3.CredentialsFile = creds
	s, err := store.New(dep)
	if err != nil {
		t.Fatal(err)
	}
	c := s3.New(s3.Options{BaseEndpoint: aws.String(addr), Region: "us-east-1", UsePathStyle: true,
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: "chitonscan", SecretAccessKey: "chitonscan-test-secret"}, nil
		})})
	if _, err := c.CreateBucket(t.Context(), &s3.CreateBucketInput{Bucket: &bucket}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		out, err := c.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: &bucket})
		if err == nil {
			for _, o := range out.Contents {
				_, _ = c.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &bucket, Key: o.Key})
			}
		}
		_, _ = c.DeleteBucket(ctx, &s3.DeleteBucketInput{Bucket: &bucket})
	})
	return s
}

// textInspector names every artefact text; the real inspector runs in its own container.
type textInspector struct{}

func (textInspector) Detect(context.Context, inspect.DetectInput) (inspect.Detection, error) {
	return inspect.Detection{Type: "text", Magic: "text"}, nil
}
func (textInspector) Versions() map[string]string { return map[string]string{} }
func (textInspector) RARVersion(context.Context, string, int64) (string, error) {
	return "", errors.New("no RAR command")
}
func (textInspector) Ping(context.Context) error { return nil }
func (textInspector) ListContainer(context.Context, io.Reader, inspect.Container) (inspect.Listing, error) {
	return inspect.Listing{}, errors.New("not in these tests")
}
func (textInspector) OpenContainer(context.Context, io.Reader, inspect.Container) (inspect.Entries, error) {
	return nil, errors.New("not in these tests")
}

// archiveInspector names ZIPs, GZIPs, XZ and Zstandard streams by their first bytes, and everything else text.
type archiveInspector struct{ textInspector }

func (archiveInspector) Detect(_ context.Context, in inspect.DetectInput) (inspect.Detection, error) {
	var head []byte
	if in.Head != nil {
		head = in.Head
	} else if in.Stream != nil {
		b, err := io.ReadAll(in.Stream)
		if err != nil {
			return inspect.Detection{}, err
		}
		head = b
	}
	typ := "text"
	var reasons []string
	switch {
	case bytes.HasPrefix(head, []byte("ODD")): // flagged, to have a caution
		reasons = []string{inspect.ReasonTypeDisagreement}
	case bytes.HasPrefix(head, []byte("PK\x03\x04")):
		typ = "zip"
	case bytes.HasPrefix(head, []byte("\x1f\x8b")):
		typ = "gzip"
	case bytes.HasPrefix(head, []byte("\xfd7zXZ\x00")):
		typ = "xz"
	case bytes.HasPrefix(head, []byte("\x28\xb5\x2f\xfd")):
		typ = "zstd"
	}
	return inspect.Detection{Type: typ, Magic: typ, Reasons: reasons}, nil
}

func zipped(t *testing.T, name, data string) string {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	w, err := z.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(w, data); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// walkedZip is a ZIP of the entry and of one compressed with Zstandard, which clamd does not open: a ZIP holding it is
// walked, and so is it.
func walkedZip(t *testing.T, name, data string) string {
	t.Helper()
	enc, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for _, e := range [][2]string{{name, data}, {"note.zst", string(enc.EncodeAll([]byte("an ordinary note\n"), nil))}} {
		w, err := z.Create(e[0])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, e[1]); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// The test file compressed with Zstandard, and that compressed again with XZ. Neither holds it as it is, and the test
// signature is of the whole file, so it is found only by decompressing.
const (
	eicarZstd = "KLUv/QRYIQIAWDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9JEVJQ0FSLVNUQU5EQVJELUFOVElWSVJVUy1URVNULUZJTEUhJEgr" +
		"SCr9sYlB"
	eicarZstdXZ = "/Td6WFoAAATm1rRGBMBVUSEBHAAAAAAAAAAAACHuyrQBAFAotS/9BFghAgBYNU8hUCVAQVBbNFxQWlg1NChQXik3Q0MpN30kRUlD" +
		"QVItU1RBTkRBUkQtQU5USVZJUlVTLVRFU1QtRklMRSEkSCtIKv2xiUEAAAAAiIMRzw3It6MAAXFR/pzOCh+2830BAAAAAARZWg=="
)

func decoded(t *testing.T, s string) string {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// noHashes matches nothing.
type noHashes struct{}

func (noHashes) Engine(int64, pipeline.Hashes) (string, bool, bool) { return "", false, false }
func (noHashes) Blocklist(int64, string) (string, bool)             { return "", false }

// completed waits for the scan's row to be completed and its job record done, and returns the row.
func completed(t *testing.T, rows *records.Store, qc *queue.Client, id string) *records.Scan {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for {
		row, err := rows.Get(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		// The row is completed first, and the job record last.
		job, err := qc.Job(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		if row.State == "completed" && job != nil && job.Phase == queue.PhaseDone {
			return row
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: not completed, state %s", id, row.State)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// Uploads, stored and queued as ingress does, end with their result in the row, through the real queue, store,
// records and clamd.
func TestUploadsToTheirResult(t *testing.T) {
	addr, socket := os.Getenv("CHITOND_TEST_VALKEY"), os.Getenv("CHITOND_TEST_CLAMD")
	if addr == "" || socket == "" {
		t.Skip("CHITOND_TEST_VALKEY or CHITOND_TEST_CLAMD is not set")
	}
	database := dbtest.Migrated(t)
	objects := testStore(t)
	vk := redis.NewClient(&redis.Options{Addr: addr, Password: "valkey", DB: valkeyDB})
	if err := vk.FlushDB(t.Context()).Err(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = vk.FlushDB(context.Background()).Err()
		_ = vk.Close()
	})
	log := slog.New(slog.NewTextHandler(t.Output(), nil))
	snap := &config.Snapshot{Settings: config.Defaults()}
	// Small enough for a test to be scanned in chunks.
	snap.Settings.ScanMaxFileBytes, snap.Settings.ScanChunkSize, snap.Settings.ScanChunkOverlap = 100<<10, 40<<10, 4<<10
	settings := func() config.Settings { return snap.Settings }

	qc := queue.NewClient(vk)
	eng := engine.New(socket, 2, 150*time.Second)
	sig := NewSignatures(eng)
	sig.check(t.Context())
	if err := sig.Ready(); err != nil {
		t.Fatal(err)
	}
	rows := records.New(dbtest.Open(t, "chitond_worker", database))
	w := New(Deps{Queue: qc, Store: objects, Records: rows,
		Pipeline:  pipeline.New(archiveInspector{}, eng, noHashes{}, Parts{Store: objects}, 2, settings),
		Inspector: archiveInspector{}, Engine: eng, Signatures: sig,
		Cache: cache.New(vk, func() cache.Settings {
			return cache.Settings{Enabled: true, CleanTTL: time.Hour, InfectedTTL: time.Hour}
		}),
		Config: func() *config.Snapshot { return snap }, Log: log})
	srv := queue.NewServer(vk, w.Handlers(), 2, 1, time.Second, log)
	ctx, stop := context.WithCancel(context.Background())
	stopped := make(chan error, 1)
	go func() { stopped <- srv.Run(ctx) }()
	t.Cleanup(func() {
		stop()
		if err := <-stopped; err != nil {
			t.Error(err)
		}
	})

	ingress := records.New(dbtest.Open(t, "chitond_ingress", database))
	bodies := map[string]string{}
	upload := func(body string) string {
		t.Helper()
		ctx := t.Context()
		id := uuid.NewString()
		if err := ingress.Insert(ctx, &records.Scan{ID: id, Via: "api", Submitter: "test", ReceivedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
		err := qc.Reserve(ctx, queue.Reservation{ScanID: id, Owner: "o", QueueLimit: 100, OwnerShare: 100,
			Record: queue.Job{Via: "api", Submitter: "test", QueuedUntil: time.Now().Add(time.Hour).Unix()}})
		if err != nil {
			t.Fatal(err)
		}
		h, err := objects.Put(ctx, originalKey(id), bytes.NewReader([]byte(body)), 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		err = qc.SetPhase(ctx, id, queue.PhaseChange{From: queue.PhaseReserved, To: queue.PhaseActive,
			SHA256: hex.EncodeToString(h.SHA256), SHA1: hex.EncodeToString(h.SHA1), MD5: hex.EncodeToString(h.MD5),
			Size: h.Size, Set: queue.Job{Stage: queue.StagePrepare, Task: queue.KindPrepare}})
		if err != nil {
			t.Fatal(err)
		}
		if err := qc.Enqueue(ctx, queue.Task{Kind: queue.KindPrepare, ScanID: id}); err != nil {
			t.Fatal(err)
		}
		bodies[id] = body
		return id
	}
	infected, clean := upload(eicar), upload("an ordinary file\n")
	// Above the limit: the pattern starts before the second chunk and ends past the first, so only the overlap of the
	// two, and the second chunk itself, hold it whole.
	large := bytes.Repeat([]byte("ordinary text\n"), 12<<10)
	cleanLarge := upload(string(large))
	copy(large[44<<10-len(boundary)/2:], boundary)
	infectedLarge := upload(string(large))

	// Walked, for the Zstandard file in the archive inside them. The test file is found in the nested archive, which is scanned as a file too.
	walkedClean := upload(zipped(t, "inner.zip", walkedZip(t, "a.txt", "an ordinary file\n")))
	walkedInfected := upload(zipped(t, "inner.zip", walkedZip(t, "eicar.com", eicar)))

	// clamd does not open Zstandard, so it is walked, as is the XZ that holds it.
	walkedZstd, walkedXZ := upload(decoded(t, eicarZstd)), upload(decoded(t, eicarZstdXZ))
	formats := map[string]string{walkedClean: "zip", walkedInfected: "zip", walkedZstd: "zstd", walkedXZ: "xz"}

	// An entry's name is the file's own bytes, and may hold what the database's text does not. Compressed with
	// Zstandard, the test file is found only in the entry, so the finding has its name.
	named := map[string][]string{}
	for _, name := range []string{"ei\x00car.zst", "ei\xffcar.zst"} {
		id := upload(zipped(t, name, decoded(t, eicarZstd)))
		named[id], formats[id] = []string{"ei\uFFFDcar.zst"}, "zip"
	}
	// So is a caution's path.
	flagged := upload(zipped(t, "inner.zip", walkedZip(t, "od\x00d.txt", "ODD but clean\n")))
	row := completed(t, rows, qc, flagged)
	var cautions pipeline.Cautions
	if row.Outcome == nil || *row.Outcome != queue.OutcomeClean || !row.Caution ||
		json.Unmarshal(row.Cautions, &cautions) != nil || cautions.Total != 1 ||
		!slices.Equal(cautions.Items[0].Location, []string{"inner.zip", "od\uFFFDd.txt"}) {
		t.Errorf("a caution under a name with a NUL: outcome %v, cautions %s", row.Outcome, row.Cautions)
	}

	for id, location := range named {
		row := completed(t, rows, qc, id)
		if row.Outcome == nil || *row.Outcome != queue.OutcomeInfected || len(row.Findings) != 1 ||
			!slices.Equal(row.Findings[0].Location, location) {
			t.Errorf("an entry named %q: outcome %v, findings %+v", location, row.Outcome, row.Findings)
		}
	}

	for id, want := range map[string]string{walkedClean: queue.OutcomeClean, walkedInfected: queue.OutcomeInfected,
		walkedZstd: queue.OutcomeInfected, walkedXZ: queue.OutcomeInfected,
		infected: queue.OutcomeInfected, clean: queue.OutcomeClean,
		infectedLarge: queue.OutcomeInfected, cleanLarge: queue.OutcomeClean} {
		mode, coverage := pipeline.ModeWhole, pipeline.CoverageFull
		if id == infectedLarge || id == cleanLarge {
			mode, coverage = pipeline.ModeChunked, pipeline.CoverageChunked
		}
		format := "text"
		if walked, ok := formats[id]; ok {
			mode, format = pipeline.ModeArchive, walked
		}
		row := completed(t, rows, qc, id)
		if row.Outcome == nil || *row.Outcome != want || row.Mode == nil || *row.Mode != mode ||
			row.Coverage == nil || *row.Coverage != coverage ||
			row.DetectedType == nil || *row.DetectedType != format || row.SHA256 == nil || row.Size == nil {
			t.Errorf("%s: row %+v", want, row)
		}
		if found := len(row.Findings) > 0; found != (want == queue.OutcomeInfected) {
			t.Errorf("%s: findings %+v", want, row.Findings)
		}
		if id == infectedLarge && (len(row.Findings) != 1 ||
			!slices.Equal(row.Findings[0].Location, []string{"bytes=40960-86015"})) {
			t.Errorf("found across the boundary: %+v", row.Findings)
		}
		// The scan is decided by whichever part finds the test file first: the nested archive, scanned as a file, at
		// "inner.zip", or its entry, at "inner.zip", "eicar.com". Either is the finding, and the design allows both.
		if id == walkedInfected && !slices.ContainsFunc(row.Findings, func(f records.Finding) bool {
			return f.Signature == "ChitonScan.Test.EICAR.UNOFFICIAL" && len(f.Location) > 0 && f.Location[0] == "inner.zip"
		}) {
			t.Errorf("found in the walk: %+v", row.Findings)
		}
		if _, err := objects.Get(t.Context(), originalKey(id)); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("%s: the artefact is deleted: %v", want, err)
		}
		job, err := qc.Job(t.Context(), id)
		if err != nil || job == nil || job.Phase != queue.PhaseDone || job.Format != format || job.Deadline == 0 {
			t.Errorf("%s: job %+v, %v", want, job, err)
		}
	}

	// The same content again is answered from the cache, as it was found: the same outcome, findings and coverage,
	// with the mode cached; the detected type is the first scan's.
	for _, first := range []string{infected, clean, infectedLarge, cleanLarge, walkedInfected, walkedZstd} {
		was := completed(t, rows, qc, first)
		again := completed(t, rows, qc, upload(bodies[first]))
		if again.Outcome == nil || *again.Outcome != *was.Outcome || again.Mode == nil || *again.Mode != pipeline.ModeCached ||
			again.Coverage == nil || *again.Coverage != *was.Coverage || again.DetectedType == nil ||
			*again.DetectedType != *was.DetectedType || len(again.Findings) != len(was.Findings) {
			t.Errorf("%s again: %+v, was %+v", *was.Outcome, again, was)
		}
		for n := range was.Findings {
			if n < len(again.Findings) && (again.Findings[n].Signature != was.Findings[n].Signature ||
				!slices.Equal(again.Findings[n].Location, was.Findings[n].Location)) {
				t.Errorf("finding %d: %+v, was %+v", n, again.Findings[n], was.Findings[n])
			}
		}
	}
}
