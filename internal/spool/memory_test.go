package spool_test

import (
	"context"
	"errors"
	"github.com/minio/minio-go/v7"
	"testing"

	"github.com/chitonscan/chitonscan/internal/spool"
	"github.com/chitonscan/chitonscan/internal/spool/spooltest"
)

func TestMemoryMeetsTheContract(t *testing.T) {
	spooltest.Run(t, func(*testing.T) spool.Store { return spool.NewMemory() })
}

func TestMemoryReadOnlyAndDown(t *testing.T) {
	m := spool.NewMemory()
	ctx := context.Background()
	if err := m.Check(ctx, true); err != nil {
		t.Fatal(err)
	}
	if err := m.Check(ctx, false); err == nil {
		t.Fatal("a worker's check passed with credentials that can write")
	}
	m.ReadOnly = true
	if _, err := m.Put(ctx, "x"); !errors.Is(err, spool.ErrDenied) {
		t.Fatalf("a read-only put: %v", err)
	}
	if err := m.Check(ctx, false); err != nil {
		t.Fatal(err)
	}
	m.Down = true
	if _, err := m.List(ctx, ""); err == nil {
		t.Fatal("an unreachable store answered")
	}
}

func TestParseS3(t *testing.T) {
	c, err := spool.ParseS3("s3://minio.example:9000/bucket/area/sub?tls=false&region=eu&addressing=virtual&ca=/x/ca.pem")
	if err != nil || c.Endpoint != "minio.example:9000" || c.Bucket != "bucket" || c.Prefix != "area/sub" || c.TLS || c.Path || c.Region != "eu" || c.CAFile != "/x/ca.pem" {
		t.Fatalf("%+v %v", c, err)
	}
	if c, err := spool.ParseS3("s3://h/b"); err != nil || !c.TLS || !c.Path || c.Prefix != "" {
		t.Fatalf("defaults: %+v %v", c, err)
	}
	for _, bad := range []string{"", "http://h/b", "s3:///b", "s3://h", "s3://h/b?tls=maybe", "s3://h/b?addressing=x", "s3://h/b?bogus=1"} {
		if _, err := spool.ParseS3(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

// A store that refuses with Forbidden (Garage does, for what only the bucket's owner may do) is a refusal, not a failure of the store.
func TestForbiddenIsARefusal(t *testing.T) {
	if err := spool.MapErrForTest(minio.ErrorResponse{Code: "Forbidden", Message: "Operation is not allowed for this key."}); !errors.Is(err, spool.ErrDenied) {
		t.Fatalf("err = %v", err)
	}
	if err := spool.MapErrForTest(minio.ErrorResponse{Code: "NoSuchKey"}); !errors.Is(err, spool.ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
}
