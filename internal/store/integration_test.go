//go:build integration

package store

import (
	"bytes"
	"context"
	"crypto/md5"  //nolint:gosec // checking the reported hash
	"crypto/rand" //nolint:gosec // test data
	"crypto/sha1" //nolint:gosec // checking the reported hash
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/inspect"
)

// The compose stack's SeaweedFS identity (deploy/compose/seaweedfs/s3.json).
const testCreds = `{"accessKey":"chitonscan","secretKey":"chitonscan-test-secret"}` //nolint:gosec // the compose stack's test credential

var nextBucket atomic.Int32

// testStore is a Store on a bucket of its own at CHITOND_TEST_S3, under prefix, removed after the test. The test is
// skipped when the variable is not set. It also returns the credentials file, so a test can change it.
func testStore(t *testing.T, prefix string) (*Store, string) {
	t.Helper()
	addr := os.Getenv("CHITOND_TEST_S3")
	if addr == "" {
		t.Skip("CHITOND_TEST_S3 is not set")
	}
	bucket := "store-" + strconv.FormatInt(time.Now().UnixNano(), 36) + "-" + strconv.Itoa(int(nextBucket.Add(1)))
	u := addr + "/" + bucket
	if prefix != "" {
		u += "/" + prefix
	}
	target, err := config.ParseS3URL(u)
	if err != nil {
		t.Fatal(err)
	}
	creds := filepath.Join(t.TempDir(), "s3.json")
	if err := os.WriteFile(creds, []byte(testCreds), 0o600); err != nil {
		t.Fatal(err)
	}
	dep := &config.Deployment{S3Target: target}
	dep.S3.CredentialsFile = creds
	s, err := New(dep)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.c.CreateBucket(t.Context(), &s3.CreateBucketInput{Bucket: &bucket}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		_ = os.WriteFile(creds, []byte(testCreds), 0o600)
		pages := s3.NewListObjectsV2Paginator(s.c, &s3.ListObjectsV2Input{Bucket: &bucket})
		for pages.HasMorePages() {
			page, err := pages.NextPage(ctx)
			if err != nil {
				break
			}
			for _, o := range page.Contents {
				_, _ = s.c.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &bucket, Key: o.Key})
			}
		}
		_, _ = s.c.DeleteBucket(ctx, &s3.DeleteBucketInput{Bucket: &bucket})
	})
	return s, creds
}

// openUploads is the bucket's multipart uploads not completed or aborted.
func openUploads(t *testing.T, s *Store) int {
	t.Helper()
	out, err := s.c.ListMultipartUploads(t.Context(), &s3.ListMultipartUploadsInput{Bucket: &s.bucket})
	if err != nil {
		t.Fatal(err)
	}
	return len(out.Uploads)
}

func exists(t *testing.T, s *Store, key string) bool {
	t.Helper()
	_, _, err := s.Head(t.Context(), key)
	if err != nil && !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	return err == nil
}

func tags(t *testing.T, s *Store, key string) map[string]string {
	t.Helper()
	k := s.key(key)
	out, err := s.c.GetObjectTagging(t.Context(), &s3.GetObjectTaggingInput{Bucket: &s.bucket, Key: &k})
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]string{}
	for _, tg := range out.TagSet {
		m[aws.ToString(tg.Key)] = aws.ToString(tg.Value)
	}
	return m
}

func random(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func TestPut(t *testing.T) {
	s, _ := testStore(t, "pre/fix")
	ctx := t.Context()
	for _, size := range []int{0, 1024, minPartSize, minPartSize + 1, 40 << 20} {
		body := random(t, size)
		key := "artefacts/s" + strconv.Itoa(size) + "/original"
		h, err := s.Put(ctx, key, bytes.NewReader(body), int64(size))
		if err != nil {
			t.Fatalf("%d bytes: %v", size, err)
		}
		s256, s1, s5 := sha256.Sum256(body), sha1.Sum(body), md5.Sum(body) //nolint:gosec // checking
		if h.Size != int64(size) || !bytes.Equal(h.SHA256, s256[:]) || !bytes.Equal(h.SHA1, s1[:]) ||
			!bytes.Equal(h.MD5, s5[:]) {
			t.Errorf("%d bytes: hashes or size do not match the body", size)
		}
		var m inspect.Meter
		_, _ = m.Write(body)
		if h.Entropy != m.Highest() || (size >= 1024 && h.Entropy < inspect.OpaqueThreshold) {
			t.Errorf("%d bytes: entropy %v, want %v of random bytes", size, h.Entropy, m.Highest())
		}
		r, err := s.Get(ctx, key)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(r)
		_ = r.Close()
		if err != nil || !bytes.Equal(got, body) {
			t.Errorf("%d bytes: read back %d bytes, %v", size, len(got), err)
		}
		if tg := tags(t, s, key); tg["chitonscan"] != "working" {
			t.Errorf("%d bytes: tags %v, want chitonscan=working", size, tg)
		}
		// The prefix is the store's, not the caller's.
		k := "pre/fix/" + key
		if _, err := s.c.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &s.bucket, Key: &k}); err != nil {
			t.Errorf("%d bytes: not under the prefix: %v", size, err)
		}
	}
	if n := openUploads(t, s); n != 0 {
		t.Errorf("%d multipart uploads left open", n)
	}
}

// failingReader gives n random bytes, then calls at, then gives more bytes or fails with err.
type failingReader struct {
	n   int
	at  func()
	err error
}

func (f *failingReader) Read(p []byte) (int, error) {
	if f.n <= 0 {
		if f.at != nil {
			f.at()
			f.at = nil
		}
		if f.err != nil {
			return 0, f.err
		}
	}
	m := len(p)
	if f.n > 0 && m > f.n {
		m = f.n
	}
	f.n -= m
	return m, nil
}

// TestPutFailures checks that every failure leaves no object and no open multipart upload.
func TestPutFailures(t *testing.T) {
	s, _ := testStore(t, "")
	read := errors.New("the body failed")
	for _, tc := range []struct {
		name string
		body func(cancel func()) io.Reader
		max  int64
		want func(error) bool
	}{
		{"over max in one part", func(func()) io.Reader { return bytes.NewReader(make([]byte, 11)) }, 10,
			func(err error) bool { return errors.Is(err, ErrTooLarge) }},
		{"over max after parts", func(func()) io.Reader { return bytes.NewReader(make([]byte, 40<<20+1)) }, 40 << 20,
			func(err error) bool { return errors.Is(err, ErrTooLarge) }},
		{"body error after a part", func(func()) io.Reader { return &failingReader{n: 20 << 20, err: read} }, 1 << 30,
			func(err error) bool { return errors.Is(err, read) }},
		{"cancelled after a part", func(cancel func()) io.Reader {
			return io.LimitReader(&failingReader{n: 20 << 20, at: cancel}, 40<<20)
		}, 1 << 30, func(err error) bool { return errors.Is(err, context.Canceled) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			key := "artefacts/f/original"
			_, err := s.Put(ctx, key, tc.body(cancel), tc.max)
			if !tc.want(err) {
				t.Errorf("Put: %v", err)
			}
			if exists(t, s, key) {
				t.Error("an object was left")
			}
			if n := openUploads(t, s); n != 0 {
				t.Errorf("%d multipart uploads left open", n)
			}
		})
	}
}

// generator gives n pseudo-random bytes without holding them.
type generator struct{ n int64 }

func (g *generator) Read(p []byte) (int, error) {
	if g.n <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > g.n {
		p = p[:g.n]
	}
	for i := range p {
		p[i] = byte(g.n&0xff) ^ byte(i&0xff)
	}
	g.n -= int64(len(p))
	return len(p), nil
}

func TestPutMemory(t *testing.T) {
	s, _ := testStore(t, "")
	runtime.GC()
	var peak atomic.Uint64
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		var m runtime.MemStats
		for {
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
			}
			runtime.ReadMemStats(&m)
			if m.HeapInuse > peak.Load() {
				peak.Store(m.HeapInuse)
			}
		}
	})
	const size = 1 << 30
	h, err := s.Put(t.Context(), "artefacts/m/original", &generator{n: size}, size)
	close(stop)
	wg.Wait()
	if err != nil || h.Size != size {
		t.Fatalf("Put: %v, %d bytes", err, h.Size)
	}
	if p := peak.Load(); p > 40<<20 {
		t.Errorf("heap in use peaked at %d MiB, want under 40 MiB", p>>20)
	}
}

func TestGetRange(t *testing.T) {
	s, _ := testStore(t, "")
	ctx := t.Context()
	body := random(t, 1000)
	if _, err := s.Put(ctx, "artefacts/r/original", bytes.NewReader(body), 1000); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ off, n int64 }{{0, 10}, {500, 100}, {990, 10}, {990, 50}} {
		r, err := s.GetRange(ctx, "artefacts/r/original", tc.off, tc.n)
		if err != nil {
			t.Fatalf("%+v: %v", tc, err)
		}
		got, _ := io.ReadAll(r)
		_ = r.Close()
		end := min(tc.off+tc.n, 1000)
		if !bytes.Equal(got, body[tc.off:end]) {
			t.Errorf("%+v: got %d bytes, want bytes %d to %d", tc, len(got), tc.off, end)
		}
	}
	_, err := s.GetRange(ctx, "artefacts/r/original", 1000, 10)
	if err == nil || errors.Is(err, ErrNotFound) || Unavailable(err) {
		t.Errorf("past the end: %v, want a plain error", err)
	}
	if _, err := s.Get(ctx, "artefacts/none"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a missing object: %v, want ErrNotFound", err)
	}
}

func TestHold(t *testing.T) {
	s, _ := testStore(t, "")
	ctx := t.Context()
	if _, err := s.Put(ctx, "artefacts/h/original", bytes.NewReader([]byte("x")), 1); err != nil {
		t.Fatal(err)
	}
	expires, err := s.Hold(ctx, "artefacts/h/original")
	if err != nil {
		t.Fatal(err)
	}
	if tg := tags(t, s, "artefacts/h/original"); tg["chitonscan"] != "held" {
		t.Errorf("tags %v, want chitonscan=held", tg)
	}
	// SeaweedFS does not send x-amz-expiration; where a store does, expiry is parsed from it (TestExpiry).
	if !expires.IsZero() && expires.Before(time.Now()) {
		t.Errorf("expires %v", expires)
	}
	if _, err := s.Hold(ctx, "artefacts/none"); !errors.Is(err, ErrNotFound) {
		t.Errorf("holding a missing object: %v, want ErrNotFound", err)
	}
}

func TestDeleteScan(t *testing.T) {
	s, _ := testStore(t, "p")
	ctx := t.Context()
	put := func(key string) {
		k := s.key(key)
		if _, err := s.c.PutObject(ctx, &s3.PutObjectInput{Bucket: &s.bucket, Key: &k,
			Body: bytes.NewReader(nil)}); err != nil {
			t.Fatal(err)
		}
	}
	put("artefacts/a/original")
	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)
	for n := range 1001 {
		sem <- struct{}{}
		wg.Go(func() { defer func() { <-sem }(); put("artefacts/a/parts/" + strconv.Itoa(n)) })
	}
	wg.Wait()
	put("artefacts/ab/original") // another scan whose id starts the same
	if err := s.DeleteScan(ctx, "a", true); err != nil {
		t.Fatal(err)
	}
	if !exists(t, s, "artefacts/a/original") || exists(t, s, "artefacts/a/parts/1000") || exists(t, s, "artefacts/a/parts/0") {
		t.Error("keepOriginal keeps original and deletes the parts, more than 1000 of them")
	}
	if err := s.DeleteScan(ctx, "a", false); err != nil {
		t.Fatal(err)
	}
	if exists(t, s, "artefacts/a/original") {
		t.Error("original is deleted without keepOriginal")
	}
	if !exists(t, s, "artefacts/ab/original") {
		t.Error("another scan's object was deleted")
	}
}

func TestCheckLifecycle(t *testing.T) {
	s, _ := testStore(t, "p")
	ctx := t.Context()
	if err := s.CheckLifecycle(ctx, time.Hour); err == nil {
		t.Error("a bucket without rules passed")
	}
	p := s.key("artefacts/")
	set := func(rules ...types.LifecycleRule) {
		for i := range rules {
			rules[i].ID = aws.String("r" + strconv.Itoa(i))
		}
		_, err := s.c.PutBucketLifecycleConfiguration(ctx, &s3.PutBucketLifecycleConfigurationInput{Bucket: &s.bucket,
			LifecycleConfiguration: &types.BucketLifecycleConfiguration{Rules: rules}})
		if err != nil {
			t.Fatal(err)
		}
	}
	all := &types.LifecycleRuleFilter{Prefix: aws.String(p)}
	set(rule(2, true, tagged(p, "working")), rule(30, true, tagged(p, "held")), rule(30, true, all))
	if err := s.CheckLifecycle(ctx, 25*time.Hour); err != nil {
		t.Errorf("the three rules: %v", err)
	}
	if err := s.CheckLifecycle(ctx, 3*24*time.Hour); err == nil {
		t.Error("a working rule shorter than minWorking passed")
	}
	set(rule(2, true, tagged(p, "working")), rule(30, true, all))
	if err := s.CheckLifecycle(ctx, time.Hour); err == nil {
		t.Error("a missing held rule passed")
	}
}

func TestSetLifecycle(t *testing.T) {
	s, _ := testStore(t, "p")
	ctx := t.Context()
	other := types.LifecycleRule{ID: aws.String("operators"), Status: types.ExpirationStatusEnabled,
		Filter: &types.LifecycleRuleFilter{Prefix: aws.String("elsewhere/")}, Expiration: &types.LifecycleExpiration{Days: aws.Int32(9)}}
	_, err := s.c.PutBucketLifecycleConfiguration(ctx, &s3.PutBucketLifecycleConfigurationInput{Bucket: &s.bucket,
		LifecycleConfiguration: &types.BucketLifecycleConfiguration{Rules: []types.LifecycleRule{other}}})
	if err != nil {
		t.Fatal(err)
	}
	for run := 1; run <= 2; run++ {
		if err := s.SetLifecycle(ctx, 2, 30); err != nil {
			t.Fatalf("run %d: %v", run, err)
		}
		if err := s.CheckLifecycle(ctx, 25*time.Hour); err != nil {
			t.Errorf("run %d: the rules were written but the check refuses them: %v", run, err)
		}
		out, err := s.c.GetBucketLifecycleConfiguration(ctx, &s3.GetBucketLifecycleConfigurationInput{Bucket: &s.bucket})
		if err != nil {
			t.Fatal(err)
		}
		ids := map[string]int{}
		for _, r := range out.Rules {
			ids[aws.ToString(r.ID)]++
		}
		days := map[string]int32{}
		for _, r := range out.Rules {
			if r.Expiration != nil {
				days[aws.ToString(r.ID)] = aws.ToInt32(r.Expiration.Days)
			}
		}
		for id, d := range map[string]int32{"chitonscan-working": 2, "chitonscan-held": 30, "chitonscan-all": 30, "operators": 9} {
			if days[id] != d {
				t.Errorf("run %d: rule %s expires after %d days, want %d", run, id, days[id], d)
			}
		}
		for _, r := range out.Rules {
			if aws.ToString(r.ID) == "chitonscan-multipart" && (r.AbortIncompleteMultipartUpload == nil || aws.ToInt32(r.AbortIncompleteMultipartUpload.DaysAfterInitiation) != 1) {
				t.Errorf("run %d: the multipart rule does not abort after 1 day", run)
			}
		}
		want := map[string]int{"operators": 1, "chitonscan-working": 1, "chitonscan-held": 1, "chitonscan-all": 1, "chitonscan-multipart": 1}
		for id, n := range want {
			if ids[id] != n {
				t.Errorf("run %d: rule %s is there %d times, want %d (%v)", run, id, ids[id], n, ids)
			}
		}
		if len(ids) != len(want) {
			t.Errorf("run %d: rules %v", run, ids)
		}
	}
	if err := s.SetLifecycle(ctx, 5, 2); err == nil {
		t.Error("held days shorter than the working days were accepted")
	}
}

func TestCredentialsReread(t *testing.T) {
	s, creds := testStore(t, "")
	ctx := t.Context()
	// A rotation is a new key pair. (The SDK's signer keeps its signing key per access key for the UTC day, so a
	// new secret under the same access key would not be used until the next day.)
	if err := os.WriteFile(creds, []byte(`{"accessKey":"rotated","secretKey":"other"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Head(ctx, "artefacts/x"); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("credentials the store does not know: %v, want refused", err)
	}
	if err := os.WriteFile(creds, []byte(testCreds), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Head(ctx, "artefacts/x"); !errors.Is(err, ErrNotFound) {
		t.Errorf("after the file changed: %v, want the request answered (not found)", err)
	}
}

// TestUnavailable5xx checks that a 5xx answer is Unavailable and a missing object is ErrNotFound, against a server
// that answers so.
func TestUnavailable5xx(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/b/missing" {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `<Error><Code>NoSuchKey</Code></Error>`)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	target, err := config.ParseS3URL(srv.URL + "/b")
	if err != nil {
		t.Fatal(err)
	}
	creds := filepath.Join(t.TempDir(), "s3.json")
	if err := os.WriteFile(creds, []byte(testCreds), 0o600); err != nil {
		t.Fatal(err)
	}
	dep := &config.Deployment{S3Target: target}
	dep.S3.CredentialsFile = creds
	s, err := New(dep)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(t.Context(), "x"); !Unavailable(err) {
		t.Errorf("503: %v, want Unavailable", err)
	}
	if _, err := s.Get(t.Context(), "missing"); !errors.Is(err, ErrNotFound) || Unavailable(err) {
		t.Errorf("NoSuchKey: %v, want ErrNotFound", err)
	}
}

// PutNew writes an untagged object where nothing is, and never over one that is there; IfMatch refuses a read of an
// object that has changed.
func TestPutNewAndIfMatch(t *testing.T) {
	s, _ := testStore(t, "pre")
	ctx := t.Context()
	for name, size := range map[string]int{"small": 1000, "parts": minPartSize + 10} {
		first := bytes.Repeat([]byte("a"), size)
		h, etag, _, err := s.PutNew(ctx, name, bytes.NewReader(first), int64(size))
		if err != nil || etag == "" || h.Size != int64(size) {
			t.Fatalf("%s: %v %q %d", name, err, etag, h.Size)
		}
		client, bucket, key := s.API(name)
		tags, err := client.GetObjectTagging(ctx, &s3.GetObjectTaggingInput{Bucket: &bucket, Key: &key})
		if err != nil || len(tags.TagSet) != 0 {
			t.Errorf("%s: tags %v %v", name, tags, err)
		}
		if _, _, _, err := s.PutNew(ctx, name, bytes.NewReader([]byte("b")), 10); !errors.Is(err, ErrExists) {
			t.Errorf("%s: over an existing object: %v", name, err)
		}
		pinned := s.IfMatch(etag)
		if _, _, err := pinned.Head(ctx, name); err != nil {
			t.Errorf("%s: head: %v", name, err)
		}
		if _, err := s.Put(ctx, name, bytes.NewReader([]byte("other")), 10); err != nil {
			t.Fatal(err)
		}
		if _, err := pinned.Get(ctx, name); !errors.Is(err, ErrChanged) {
			t.Errorf("%s: a changed object was read: %v", name, err)
		}
		if _, err := pinned.GetRange(ctx, name, 0, 1); !errors.Is(err, ErrChanged) {
			t.Errorf("%s: a changed object was read in a range: %v", name, err)
		}
	}
	if n := openUploads(t, s); n != 0 {
		t.Errorf("%d multipart uploads left open", n)
	}
}
