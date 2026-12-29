//go:build integration

package storage

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/store"
)

// bucketEnv is an env with a bucket of its own at CHITOND_TEST_S3.
type bucketEnv struct {
	*env
	bucket string
	s3     *s3Client
	raw    *s3.Client
	store  config.Storage // the bucket, under the prefix "pre"
}

var nextBucket atomic.Int32

// newEnv is an env with a bucket, removed after the test. The test is skipped when CHITOND_TEST_S3 is not set.
func newEnv(t *testing.T) *bucketEnv {
	t.Helper()
	e := &bucketEnv{env: newVolumeEnv(t)}
	addr := os.Getenv("CHITOND_TEST_S3")
	if addr == "" {
		t.Skip("CHITOND_TEST_S3 is not set")
	}
	e.bucket = "storage-" + strconv.FormatInt(time.Now().UnixNano(), 36) + "-" + strconv.Itoa(int(nextBucket.Add(1)))
	e.store = config.Storage{URL: addr + "/" + e.bucket + "/pre", Credentials: "keys"}
	c, err := e.l.client(e.store)
	if err != nil {
		t.Fatal(err)
	}
	e.s3, e.raw = c, c.api.(*s3.Client)
	if _, err := e.raw.CreateBucket(t.Context(), &s3.CreateBucketInput{Bucket: &e.bucket}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		_ = os.WriteFile(e.creds, []byte(testCreds), 0o600)
		out, err := e.raw.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{Bucket: &e.bucket})
		if err == nil {
			for _, o := range out.Versions {
				_, _ = e.raw.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &e.bucket, Key: o.Key, VersionId: o.VersionId})
			}
			for _, o := range out.DeleteMarkers {
				_, _ = e.raw.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &e.bucket, Key: o.Key, VersionId: o.VersionId})
			}
		}
		_, _ = e.raw.DeleteBucket(ctx, &s3.DeleteBucketInput{Bucket: &e.bucket})
	})
	return e
}

// tagLocation is a tag location over the env's bucket.
func (e *bucketEnv) tagLocation() config.Location {
	return config.Location{Name: "tagged", Group: "g1", Flow: config.FlowTag, Store: &e.store}
}

// readAll reads what an Open or an OpenRange gave.
func readAll(t *testing.T) func(io.ReadCloser, error) []byte {
	return func(r io.ReadCloser, err error) []byte {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = r.Close() }()
		b, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
}

// Store: the hashes match, the object has no tag, an existing one is left as it was, and a failed or oversized body
// leaves none.
func TestStore(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	loc := e.tagLocation()
	data := pattern(1<<20, 1)
	at, h, err := e.l.Store(ctx, loc, "a/app.tar.gz", "s1", bytes.NewReader(data), 2<<20)
	if err != nil {
		t.Fatal(err)
	}
	if at.Name != "a/app.tar.gz" || at.URL != e.store.URL || at.Credentials != "keys" || at.ETag == "" {
		t.Errorf("at %+v", at)
	}
	if h.Size != int64(len(data)) || hex.EncodeToString(h.SHA256) != hashesOf(data).SHA256 {
		t.Errorf("hashes %d %x", h.Size, h.SHA256)
	}
	if got := e.tags("pre/a/app.tar.gz", ""); len(got) != 0 {
		t.Errorf("tags: %v", got)
	}
	other := pattern(1<<20, 9)
	at2, _, err := e.l.Store(ctx, loc, "a/app.tar.gz", "s2", bytes.NewReader(other), 2<<20)
	if err != nil || at2.Name != "a/app.tar-s2.gz" {
		t.Fatalf("a taken name: %+v %v", at2, err)
	}
	if got, _ := e.get("pre/a/app.tar.gz"); !bytes.Equal(got, data) {
		t.Error("an existing object was replaced")
	}
	if _, _, err := e.l.Store(ctx, loc, "a/app.tar.gz", "s2", bytes.NewReader(other), 2<<20); !errors.Is(err, ErrTargetExists) {
		t.Errorf("both names taken: %v", err)
	}
	if at, _, err := e.l.Store(ctx, loc, "", "s3", strings.NewReader("x"), 10); err != nil || at.Name != "s3" {
		t.Errorf("no name: %+v %v", at, err)
	}
	if _, _, err := e.l.Store(ctx, loc, "big", "s", bytes.NewReader(data), 100); !errors.Is(err, store.ErrTooLarge) {
		t.Errorf("an oversized body: %v", err)
	}
	body := io.MultiReader(bytes.NewReader(pattern(minPart+10, 3)), errReader{})
	if _, _, err := e.l.Store(ctx, loc, "broken", "s", body, 2*minPart); !Retryable(err) {
		t.Errorf("a failing body: %v", err)
	}
	for _, key := range []string{"pre/big", "pre/broken"} {
		if _, err := e.get(key); err == nil {
			t.Errorf("%s was left", key)
		}
	}
	out, err := e.raw.ListMultipartUploads(ctx, &s3.ListMultipartUploadsInput{Bucket: &e.bucket})
	if err != nil || len(out.Uploads) != 0 {
		t.Errorf("uploads left: %v %d", err, len(out.Uploads))
	}
}

// An object overwritten after it was stored is ErrGone, whole and ranged.
func TestReader(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	data := pattern(5000, 1)
	at, _, err := e.l.Store(ctx, e.tagLocation(), "f", "s", bytes.NewReader(data), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	r := e.l.Reader(at, int64(len(data)))
	if r.Size() != 5000 || !bytes.Equal(readAll(t)(r.Open(ctx)), data) {
		t.Error("read")
	}
	if got := readAll(t)(r.OpenRange(ctx, 10, 20)); !bytes.Equal(got, data[10:30]) {
		t.Error("ranged read")
	}
	e.put("pre/f", pattern(5000, 2))
	if _, err := r.Open(ctx); !errors.Is(err, ErrGone) {
		t.Errorf("a changed object was read: %v", err)
	}
	if _, err := r.OpenRange(ctx, 0, 1); !errors.Is(err, ErrGone) {
		t.Errorf("a changed object was read in a range: %v", err)
	}
	missing := at
	missing.Name = "missing"
	if _, err := e.l.Reader(missing, 1).Open(ctx); !errors.Is(err, ErrGone) {
		t.Errorf("a missing object: %v", err)
	}
}

// The four tags are set, an unsure result and cut signatures among them; a changed object is origin_changed and is
// left.
func TestTagAndDelete(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	at, _, err := e.l.Store(ctx, e.tagLocation(), "f", "s1", strings.NewReader("data"), 100)
	if err != nil {
		t.Fatal(err)
	}
	cut := strings.Repeat("Win.Trojan.Sample-0000 ", 10) + "+12 more"
	tags := Tags{Outcome: ResultUnsure, ScanID: "s1", SHA256: "ab", Signatures: cut}
	if err := e.l.Tag(ctx, at, tags); err != nil {
		t.Fatal(err)
	}
	got := e.tags("pre/f", "")
	want := map[string]string{"chitonscan:outcome": "unsure", "chitonscan:scan": "s1", "chitonscan:sha256": "ab",
		"chitonscan:signatures": cut}
	if len(got) != len(want) {
		t.Fatalf("tags: %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	// A value beyond 256 characters is refused by the store.
	long := tags
	long.Signatures = strings.Repeat("x", 257)
	if err := e.l.Tag(ctx, at, long); reason(err) != ReasonRecordFailed {
		t.Errorf("a long value: %v", err)
	}

	e.put("pre/f", []byte("other"))
	if err := e.l.Tag(ctx, at, tags); reason(err) != ReasonOriginChanged {
		t.Errorf("a changed object: %v", err)
	}
	if got := e.tags("pre/f", ""); len(got) != 0 {
		t.Errorf("tagged: %v", got)
	}
	if err := e.l.Delete(ctx, at); reason(err) != ReasonOriginChanged {
		t.Errorf("deleting a changed object: %v", err)
	}
	if _, err := e.get("pre/f"); err != nil {
		t.Errorf("a changed object was deleted: %v", err)
	}
	missing := at
	missing.Name = "missing"
	if err := e.l.Tag(ctx, missing, tags); reason(err) != ReasonOriginChanged {
		t.Errorf("a missing object: %v", err)
	}
	if err := e.l.Delete(ctx, missing); err != nil {
		t.Errorf("deleting one already gone: %v", err)
	}
}

// On a versioned bucket the version that was stored is the one tagged and deleted.
func TestTagAndDeleteAVersion(t *testing.T) {
	e := newEnv(t)
	e.versioned()
	ctx := t.Context()
	at, _, err := e.l.Store(ctx, e.tagLocation(), "f", "s1", strings.NewReader("data"), 100)
	if err != nil || at.VersionID == "" {
		t.Fatalf("%+v %v", at, err)
	}
	e.put("pre/f", []byte("newer"))
	if err := e.l.Tag(ctx, at, Tags{Outcome: ResultInfected, ScanID: "s1"}); err != nil {
		t.Fatal(err)
	}
	if got := e.tags("pre/f", at.VersionID); got["chitonscan:outcome"] != "infected" {
		t.Errorf("the stored version: %v", got)
	}
	if latest := e.tags("pre/f", ""); len(latest) != 0 {
		t.Errorf("the newer version was tagged: %v", latest)
	}
	if err := e.l.Delete(ctx, at); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.get("pre/f"); string(got) != "newer" {
		t.Errorf("the newer version: %q", got)
	}
	out, err := e.raw.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{Bucket: &e.bucket})
	if err != nil || len(out.Versions) != 1 || len(out.DeleteMarkers) != 0 {
		t.Errorf("versions left: %v %+v", err, out)
	}
}

func TestMoveS3(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	small := pattern(1<<20, 1)

	at, err := e.l.Move(ctx, source(small), e.store, "a/small.bin", "s1", hashesOf(small))
	if err != nil {
		t.Fatal(err)
	}
	if at.Name != "a/small.bin" || at.URL != e.store.URL || at.ETag == "" {
		t.Errorf("at %+v", at)
	}
	if got, err := e.get("pre/a/small.bin"); err != nil || !bytes.Equal(got, small) {
		t.Fatalf("object: %v", err)
	}
	// The same bytes again: an earlier attempt that got there.
	if again, err := e.l.Move(ctx, source(small), e.store, "a/small.bin", "s1", hashesOf(small)); err != nil || again != at {
		t.Errorf("identical object: %+v %v", again, err)
	}
	// Other bytes of the same size at the same name.
	other := pattern(1<<20, 9)
	at, err = e.l.Move(ctx, source(other), e.store, "a/small.bin", "s2", hashesOf(other))
	if err != nil || at.Name != "a/small-s2.bin" {
		t.Errorf("a taken name: %+v %v", at, err)
	}
	if got, _ := e.get("pre/a/small.bin"); !bytes.Equal(got, small) {
		t.Error("an existing object was replaced")
	}
	// A source that is not what the scan recorded is refused by the store, and leaves nothing.
	if _, err := e.l.Move(ctx, source(other), e.store, "bad.bin", "s", hashesOf(small)); reason(err) != ReasonVerifyFailed {
		t.Errorf("wrong bytes: %v", err)
	}
	if _, err := e.l.Move(ctx, failing(small[:1000]), e.store, "part.bin", "s", hashesOf(small)); !Retryable(err) {
		t.Errorf("a failing source: %v", err)
	}
	for _, key := range []string{"pre/bad.bin", "pre/part.bin"} {
		if _, err := e.get(key); err == nil {
			t.Errorf("%s was left", key)
		}
	}
}

func TestMoveS3Multipart(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	big := pattern(2*minPart+12345, 3) // three parts

	if _, err := e.l.Move(ctx, source(big), e.store, "big.bin", "s1", hashesOf(big)); err != nil {
		t.Fatal(err)
	}
	if got, err := e.get("pre/big.bin"); err != nil || !bytes.Equal(got, big) {
		t.Fatalf("object: %v", err)
	}
	// Our own earlier attempt: its combined checksum is the one this write would give.
	if at, err := e.l.Move(ctx, source(big), e.store, "big.bin", "s1", hashesOf(big)); err != nil || at.Name != "big.bin" {
		t.Errorf("identical multipart object: %+v %v", at, err)
	}
	// Same size, other bytes.
	other := pattern(len(big), 7)
	if at, err := e.l.Move(ctx, source(other), e.store, "big.bin", "s2", hashesOf(other)); err != nil || at.Name != "big-s2.bin" {
		t.Errorf("a different object: %+v %v", at, err)
	}
	// What is sent is not what the scan recorded: aborted, with no final object and no upload left.
	if _, err := e.l.Move(ctx, source(other), e.store, "wrong.bin", "s", hashesOf(big)); reason(err) != ReasonVerifyFailed {
		t.Errorf("a source that differs: %v", err)
	}
	if _, err := e.get("pre/wrong.bin"); err == nil {
		t.Error("an object was left after the upload was aborted")
	}
	out, err := e.raw.ListMultipartUploads(ctx, &s3.ListMultipartUploadsInput{Bucket: &e.bucket})
	if err != nil || len(out.Uploads) != 0 {
		t.Errorf("uploads left: %v %d", err, len(out.Uploads))
	}
}

// An object written some other way, in one request, is not our earlier attempt when the file is larger than a part:
// its checksum is not the combined one.
func TestMoveS3ObjectWrittenElsewhere(t *testing.T) {
	e := newEnv(t)
	big := pattern(minPart+10, 5)
	e.put("pre/other.bin", big)
	at, err := e.l.Move(t.Context(), source(big), e.store, "other.bin", "s1", hashesOf(big))
	if err != nil || at.Name != "other-s1.bin" {
		t.Errorf("an object written another way: %+v %v", at, err)
	}
}

// The condition on completing a multipart upload is the guard against an object that appears after the HeadObject.
func TestMultipartCompleteIsConditional(t *testing.T) {
	e := newEnv(t)
	big := pattern(minPart+10, 5)
	h := hashesOf(big)
	e.put("pre/race.bin", []byte("x")) // appears after the HeadObject has found none
	_, _, err := e.s3.putParts(t.Context(), source(big), e.s3.key("race.bin"), mustHex(t, h.SHA256), h.Size,
		partSize(h.Size), true)
	if !preconditionFailed(err) { // the compose store, SeaweedFS, enforces If-None-Match on CompleteMultipartUpload
		t.Fatalf("not refused as a precondition failure: %v", err)
	}
	if got, _ := e.get("pre/race.bin"); string(got) != "x" {
		t.Error("the existing object was replaced")
	}
}

// The same for an object that fits in one part.
func TestPutOneIsConditional(t *testing.T) {
	e := newEnv(t)
	small := pattern(1000, 4)
	e.put("pre/race1.bin", []byte("x"))
	h := hashesOf(small)
	_, _, err := e.s3.putOne(t.Context(), source(small), e.s3.key("race1.bin"), mustHex(t, h.SHA256), h.Size, true)
	if !preconditionFailed(err) {
		t.Fatalf("not refused as a precondition failure: %v", err)
	}
	if got, _ := e.get("pre/race1.bin"); string(got) != "x" {
		t.Error("the existing object was replaced")
	}
}

// A store that rejects the condition is written to without it.
func TestMoveS3StoreRejectsCondition(t *testing.T) {
	e := newEnv(t)
	e.s3.api = noCondition{e.s3.api}
	small := pattern(1000, 2)
	if _, err := e.l.Move(t.Context(), source(small), e.store, "nc.bin", "s", hashesOf(small)); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.get("pre/nc.bin"); !bytes.Equal(got, small) {
		t.Error("not written")
	}
}

// A location is up when its credentials file can be read and each of its storages answers. A probe of S3 leaves volumes
// out and a probe of volumes S3 storages; a location with both kinds is in both answers, each judging its own.
func TestProbe(t *testing.T) {
	e := newEnv(t)
	to := config.Setting{To: &e.store}
	vol := config.Setting{To: &config.Storage{Path: e.dir}}
	del := config.Setting{Delete: true}
	mixed := config.Location{Name: "mixed", Flow: config.FlowMove, Clean: to, PUA: vol, Infected: del, Unsure: del}
	disk := config.Location{Name: "disk", Flow: config.FlowMove, Clean: vol, PUA: del, Infected: del, Unsure: del}
	e.cfg.Locations = map[string]config.Location{"tagged": e.tagLocation(), "mixed": mixed, "disk": disk}
	probe := func(volumes bool, want map[string]bool) {
		t.Helper()
		if got := e.l.Probe(t.Context(), volumes); !maps.Equal(got, want) {
			t.Errorf("probe of volumes %v: %v, want %v", volumes, got, want)
		}
	}
	probe(false, map[string]bool{"tagged": true, "mixed": true})
	probe(true, map[string]bool{"mixed": true, "disk": true})

	// A volume directory that is missing.
	gone := config.Setting{To: &config.Storage{Path: filepath.Join(e.dir, "nowhere")}}
	mixed.PUA, disk.Clean = gone, gone
	e.cfg.Locations = map[string]config.Location{"tagged": e.tagLocation(), "mixed": mixed, "disk": disk}
	probe(false, map[string]bool{"tagged": true, "mixed": true})
	probe(true, map[string]bool{"mixed": false, "disk": false})

	// A bucket that is missing.
	elsewhere := e.store
	elsewhere.URL = strings.Replace(elsewhere.URL, e.bucket, "no-such-bucket-"+e.bucket, 1)
	mixed.PUA, mixed.Clean = vol, config.Setting{To: &elsewhere}
	e.cfg.Locations = map[string]config.Location{"tagged": {Name: "tagged", Flow: config.FlowTag, Store: &elsewhere}, "mixed": mixed}
	probe(false, map[string]bool{"tagged": false, "mixed": false})
	probe(true, map[string]bool{"mixed": true})

	// No credentials file.
	if err := os.Remove(e.creds); err != nil {
		t.Fatal(err)
	}
	e.cfg.Locations = map[string]config.Location{"tagged": e.tagLocation()}
	probe(false, map[string]bool{"tagged": false})
}

// The credentials file is read for each request: a changed one is used by the next, and a missing one is
// storage_unavailable with no request made.
func TestCredentialsFile(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	data := []byte("x")
	move := func(name string) error {
		_, err := e.l.Move(ctx, source(data), e.store, name, "s", hashesOf(data))
		return err
	}
	if err := move("one"); err != nil {
		t.Fatal(err)
	}
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(e.creds, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// A rotation is a new key pair: the SDK's signer keeps its signing key per access key for the UTC day.
	write(`{"accessKey":"rotated","secretKey":"other"}`)
	if err := move("two"); !Retryable(err) {
		t.Errorf("the old credentials were still used: %v", err)
	}
	write(testCreds)
	if err := move("two"); err != nil {
		t.Errorf("the restored credentials: %v", err)
	}

	// A missing file, even where the environment holds credentials of its own.
	t.Setenv("AWS_ACCESS_KEY_ID", "chitonscan")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "chitonscan-test-secret")
	if err := os.Remove(e.creds); err != nil {
		t.Fatal(err)
	}
	if err := move("three"); !Retryable(err) {
		t.Errorf("a missing credentials file: %v", err)
	}
	if _, _, err := e.l.Store(ctx, e.tagLocation(), "four", "s", strings.NewReader("x"), 10); !Retryable(err) {
		t.Errorf("storing: %v", err)
	}
	// No request is made without them.
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	to := config.Storage{URL: srv.URL + "/bucket", Credentials: "keys"}
	if _, err := e.l.Move(ctx, source(data), to, "five", "s", hashesOf(data)); reason(err) != ReasonStorageUnavailable {
		t.Errorf("a missing credentials file: %v", err)
	}
	if n := requests.Load(); n != 0 {
		t.Errorf("%d requests made without credentials", n)
	}
	write(testCreds)
	for _, key := range []string{"pre/three", "pre/four"} {
		if _, err := e.get(key); err == nil {
			t.Errorf("%s was written", key)
		}
	}
}

type noCondition struct{ s3API }

func (n noCondition) PutObject(ctx context.Context, in *s3.PutObjectInput, o ...func(*s3.Options)) (*s3.PutObjectOutput, error) {
	if in.IfNoneMatch != nil {
		return nil, &smithy.GenericAPIError{Code: "NotImplemented", Message: "no conditional writes"}
	}
	return n.s3API.PutObject(ctx, in, o...)
}

func (e *bucketEnv) put(key string, b []byte) string {
	e.t.Helper()
	out, err := e.raw.PutObject(e.t.Context(), &s3.PutObjectInput{Bucket: &e.bucket, Key: aws.String(key), Body: bytes.NewReader(b)})
	if err != nil {
		e.t.Fatal(err)
	}
	return aws.ToString(out.VersionId)
}

func (e *bucketEnv) tags(key, version string) map[string]string {
	e.t.Helper()
	in := &s3.GetObjectTaggingInput{Bucket: &e.bucket, Key: aws.String(key)}
	if version != "" {
		in.VersionId = &version
	}
	out, err := e.raw.GetObjectTagging(e.t.Context(), in)
	if err != nil {
		e.t.Fatal(err)
	}
	m := map[string]string{}
	for _, t := range out.TagSet {
		m[*t.Key] = *t.Value
	}
	return m
}

func (e *bucketEnv) versioned() {
	e.t.Helper()
	_, err := e.raw.PutBucketVersioning(e.t.Context(), &s3.PutBucketVersioningInput{Bucket: &e.bucket,
		VersioningConfiguration: &types.VersioningConfiguration{Status: types.BucketVersioningStatusEnabled}})
	if err != nil {
		e.t.Fatal(err)
	}
}

func (e *bucketEnv) get(key string) ([]byte, error) {
	out, err := e.raw.GetObject(e.t.Context(), &s3.GetObjectInput{Bucket: &e.bucket, Key: aws.String(key)})
	if err != nil {
		return nil, err
	}
	defer func() { _ = out.Body.Close() }()
	return io.ReadAll(out.Body)
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
