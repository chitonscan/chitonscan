package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/chitonscan/chitonscan/internal/config"
)

// The compose stack's SeaweedFS identity (deploy/compose/seaweedfs/s3.json).
const testCreds = `{"accessKey":"chitonscan","secretKey":"chitonscan-test-secret"}` //nolint:gosec // the compose stack's test credential

var nextBucket atomic.Int32

// env is Locations over a configuration the test sets, with an s3 location on a bucket of its own at
// CHITOND_TEST_S3 (skipped when it is not set) and a volume on a temporary directory.
type env struct {
	t      *testing.T
	l      *Locations
	cfg    *config.Snapshot
	bucket string
	s3     *s3Client
	raw    *s3.Client
	dir    string
}

func newEnv(t *testing.T, needS3 bool) *env {
	t.Helper()
	e := &env{t: t, cfg: &config.Snapshot{Locations: map[string]config.Location{}}, dir: t.TempDir()}
	e.l = New(Deps{Config: func() *config.Snapshot { return e.cfg }, Decrypt: func(b []byte) ([]byte, error) { return b, nil }})
	e.cfg.Locations["vol"] = config.Location{Name: "vol", Type: "volume", Path: e.dir, Deliver: true, Reference: true,
		Record: "move", OutcomePaths: &struct {
			Clean    string `json:"clean"`
			PUA      string `json:"pua"`
			Infected string `json:"infected"`
			Unsure   string `json:"unsure"`
		}{Clean: "clean", PUA: "pua", Infected: "infected", Unsure: "unsure"}}
	for _, d := range []string{"clean", "pua", "infected", "unsure"} {
		if err := os.Mkdir(e.dir+"/"+d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	if !needS3 {
		return e
	}
	addr := os.Getenv("CHITOND_TEST_S3")
	if addr == "" {
		t.Skip("CHITOND_TEST_S3 is not set")
	}
	e.bucket = "storage-" + strconv.FormatInt(time.Now().UnixNano(), 36) + "-" + strconv.Itoa(int(nextBucket.Add(1)))
	e.cfg.Locations["s3"] = config.Location{Name: "s3", Type: "s3", URL: addr + "/" + e.bucket + "/pre", Deliver: true,
		Reference: true, Record: "tag", Credentials: []byte(testCreds)}
	c, err := e.l.client(e.cfg.Locations["s3"])
	if err != nil {
		t.Fatal(err)
	}
	e.s3, e.raw = c, c.api.(*s3.Client)
	if _, err := e.raw.CreateBucket(t.Context(), &s3.CreateBucketInput{Bucket: &e.bucket}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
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

func (e *env) loc(name string) config.Location { return e.cfg.Locations[name] }

// versioned turns versioning on for the bucket.
func hashesOf(b []byte) Hashes {
	sum := sha256.Sum256(b)
	return Hashes{SHA256: hex.EncodeToString(sum[:]), Size: int64(len(b))}
}

func source(b []byte) Source {
	return func(context.Context) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b)), nil }
}

func pattern(n int, seed byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = seed + byte(i%251)
	}
	return b
}

func reason(err error) string {
	r, _ := ReasonOf(err)
	return r
}

func hexDecode(s string) ([]byte, error) { return hex.DecodeString(s) }
