package spool_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"strings"
	"testing"

	"github.com/chitonscan/chitonscan/internal/spool"
	"github.com/chitonscan/chitonscan/internal/spool/spooltest"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/minio/minio-go/v7/pkg/lifecycle"
)

// The S3 implementation, against a real S3-compatible store: set CHITOND_TEST_S3 to its host:port, and
// CHITOND_TEST_S3_KEY and CHITOND_TEST_S3_SECRET to credentials that may make a bucket. Each test makes a bucket of its own.
func s3Env(t *testing.T) (endpoint string, creds spool.Credentials) {
	t.Helper()
	endpoint = os.Getenv("CHITOND_TEST_S3")
	if endpoint == "" {
		t.Skip("CHITOND_TEST_S3 is not set")
	}
	return endpoint, spool.Credentials{AccessKey: os.Getenv("CHITOND_TEST_S3_KEY"), SecretKey: os.Getenv("CHITOND_TEST_S3_SECRET")}
}

// newBucket makes a bucket with the lifecycle rules the service wants of it, and returns the spool on it.
func newBucket(t *testing.T, lifecycleRules bool) (*spool.S3, *minio.Client, string) {
	t.Helper()
	endpoint, creds := s3Env(t)
	cli, err := minio.New(endpoint, &minio.Options{Creds: credentials.NewStaticV4(creds.AccessKey, creds.SecretKey, "")})
	if err != nil {
		t.Fatal(err)
	}
	var rnd [6]byte
	_, _ = rand.Read(rnd[:])
	bucket := "spool-" + hex.EncodeToString(rnd[:])
	ctx := context.Background()
	if err := cli.MakeBucket(ctx, bucket, minio.MakeBucketOptions{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for o := range cli.ListObjects(ctx, bucket, minio.ListObjectsOptions{Recursive: true}) {
			_ = cli.RemoveObject(ctx, bucket, o.Key, minio.RemoveObjectOptions{})
		}
		for u := range cli.ListIncompleteUploads(ctx, bucket, "", true) {
			_ = cli.RemoveIncompleteUpload(ctx, bucket, u.Key)
		}
		_ = cli.RemoveBucket(ctx, bucket)
	})
	if lifecycleRules {
		cfg := lifecycle.NewConfiguration()
		cfg.Rules = []lifecycle.Rule{{
			ID: "spool", Status: "Enabled", RuleFilter: lifecycle.Filter{Prefix: "area/"},
			Expiration:                     lifecycle.Expiration{Days: 3},
			AbortIncompleteMultipartUpload: lifecycle.AbortIncompleteMultipartUpload{DaysAfterInitiation: 3},
		}}
		if err := cli.SetBucketLifecycle(ctx, bucket, cfg); err != nil {
			t.Fatal(err)
		}
	}
	s, err := spool.OpenS3(spool.S3Config{Endpoint: endpoint, Bucket: bucket, Prefix: "area", TLS: false, Path: true}, creds)
	if err != nil {
		t.Fatal(err)
	}
	return s, cli, bucket
}

func TestS3MeetsTheContract(t *testing.T) {
	spooltest.Run(t, func(t *testing.T) spool.Store {
		s, _, _ := newBucket(t, true)
		s.SetPartSize(5 << 20) // the smallest the API allows, so that the tests' writes are in several parts
		return s
	})
}

func TestS3NamesAreUnderThePrefix(t *testing.T) {
	s, cli, bucket := newBucket(t, true)
	ctx := context.Background()
	w, _ := s.Put(ctx, "job/1/0")
	_, _ = w.Write([]byte("hello"))
	if _, err := w.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var keys []string
	for o := range cli.ListObjects(ctx, bucket, minio.ListObjectsOptions{Recursive: true}) {
		keys = append(keys, o.Key)
	}
	if len(keys) != 1 || keys[0] != "area/job/1/0" {
		t.Fatalf("keys = %v, want the item under the service's prefix", keys)
	}
}

// A worker's check passes only with credentials that cannot write; these can, so it must say so. An unpacker's check wants
// the bucket's lifecycle rules, and names what is missing.
func TestS3Checks(t *testing.T) {
	ctx := context.Background()
	s, _, _ := newBucket(t, true)
	if err := s.Check(ctx, false); err == nil || !strings.Contains(err.Error(), "PutObject") {
		t.Fatalf("a worker's check with credentials that can write: %v", err)
	}
	bare, _, _ := newBucket(t, false)
	if err := bare.Check(ctx, true); err == nil || !strings.Contains(err.Error(), "lifecycle") {
		t.Fatalf("an unpacker's check on a bucket with no lifecycle rules: %v", err)
	}
}
