//go:build integration

package frontdoor

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/redis/go-redis/v9"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/crypt"
	"github.com/chitonscan/chitonscan/internal/db/dbtest"
	"github.com/chitonscan/chitonscan/internal/identity"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/records"
	"github.com/chitonscan/chitonscan/internal/store"
)

// testStore is a Store on a bucket of its own at CHITOND_TEST_S3, removed after the test.
func testStore(t *testing.T) *store.Store {
	t.Helper()
	addr := os.Getenv("CHITOND_TEST_S3")
	if addr == "" {
		t.Skip("CHITOND_TEST_S3 is not set")
	}
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	bucket := "frontdoor-" + hex.EncodeToString(b)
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

// An upload, through the real identity, queue, records and store, reaches prepare in a worker; a worker that completes
// it answers the synchronous request with the result.
func TestAnUploadReachesPrepare(t *testing.T) {
	addr := os.Getenv("CHITOND_TEST_VALKEY")
	if addr == "" {
		t.Skip("CHITOND_TEST_VALKEY is not set")
	}
	database := dbtest.Migrated(t)
	objects := testStore(t)
	vk := redis.NewClient(&redis.Options{Addr: addr, Password: "valkey"})
	t.Cleanup(func() { _ = vk.Close() })
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte("1:"+base64.StdEncoding.EncodeToString(key)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	snap := &config.Snapshot{Settings: config.Defaults()}
	// Shared with other packages' tests, whose reservations must not refuse this one.
	snap.Settings.AdmissionQueueLimit = 1_000_000
	cfg := func() *config.Snapshot { return snap }

	// A user with a session and a personal token, made as web would.
	user := make([]byte, 6)
	_, _ = rand.Read(user)
	username := "u" + hex.EncodeToString(user)
	admin := dbtest.Open(t, "postgres", database)
	var userID string
	if err := admin.QueryRow(t.Context(), `INSERT INTO users (id, username, display_name)
		VALUES (gen_random_uuid(), $1, $1) RETURNING id`, username).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	webIdentity := identity.New(identity.Deps{Pool: dbtest.Open(t, "chitond_web", database), Valkey: vk,
		Crypt: crypt.New(keyFile), Role: config.RoleWeb, Config: cfg})
	token, _, err := webIdentity.CreatePersonalToken(t.Context(), userID, "test", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}

	qc := queue.NewClient(vk)
	ingress := New(Deps{
		Auth: identity.New(identity.Deps{Pool: dbtest.Open(t, "chitond_ingress", database), Valkey: vk,
			Crypt: crypt.New(keyFile), Role: config.RoleIngress, Config: cfg}),
		Queue: qc, Records: records.New(dbtest.Open(t, "chitond_ingress", database)), Store: objects,
		Config: cfg, UploadsMax: 1, Log: slog.New(slog.NewTextHandler(t.Output(), nil)),
	})
	srv := httptest.NewServer(ingress.Handler())
	t.Cleanup(srv.Close)

	// The worker: prepare completes the scan as finish would.
	workerRecords := records.New(dbtest.Open(t, "chitond_worker", database))
	prepared := make(chan queue.Job, 10)
	worker := queue.NewServer(vk, queue.Handlers{Prepare: func(ctx context.Context, job *queue.Job) error {
		id := job.ID
		if err := qc.Decide(ctx, id, queue.OutcomeClean, ""); err != nil {
			return err
		}
		if _, err := workerRecords.Complete(ctx, id, records.Completion{Outcome: queue.OutcomeClean, Mode: "whole",
			Coverage: "full", SHA256: job.SHA256, Size: &job.Size}); err != nil {
			return err
		}
		prepared <- *job
		if err := qc.Complete(ctx, id); err != nil {
			return err
		}
		return qc.Finished(ctx, id)
	}}, 2, 1, time.Second, quiet)
	workerCtx, stopWorker := context.WithCancel(context.Background())
	stopped := make(chan error, 1)
	go func() { stopped <- worker.Run(workerCtx) }()
	t.Cleanup(func() {
		stopWorker()
		if err := <-stopped; err != nil {
			t.Error(err)
		}
	})

	r := multipartOf(token, "", part{name: "file", file: "hello.txt", value: "hello"})
	start := time.Now()
	a := send(r.build(srv.URL))
	if took := time.Since(start); took > 30*time.Second {
		t.Errorf("answered after %v: the end of the scan was not heard", took)
	}
	if a.status != 200 {
		t.Fatalf("%d %s", a.status, a.body)
	}
	checkContract(t, r.build("https://scan.test"), a)
	got := a.scan(t)
	if got.State != "completed" || *got.Outcome != "clean" || *got.Name != "hello.txt" || *got.Size != 5 {
		t.Errorf("%s", a.body)
	}
	job := receive(t, "prepare", prepared)
	if job.Stage != queue.StagePrepare || job.Size != 5 || job.Submitter == "" || job.Via != "api" || job.Owner != userID {
		t.Errorf("job: %+v", job)
	}
	var via, submitter string
	if err := admin.QueryRow(t.Context(), "SELECT via, submitter FROM scans WHERE id = $1", got.ScanID).
		Scan(&via, &submitter); err != nil || via != "api" || submitter == "" {
		t.Errorf("row: via %q, submitter %q, %v", via, submitter, err)
	}
	hashes, err := objects.Put(t.Context(), "compare", bytes.NewReader([]byte("hello")), 10)
	if err != nil || hex.EncodeToString(hashes.SHA256) != *got.SHA256 {
		t.Errorf("sha256 %q, %v", *got.SHA256, err)
	}

	// The result is there to be read again, and a session reads it too.
	get, err := http.NewRequestWithContext(t.Context(), "GET", srv.URL+"/v1/scans/"+got.ScanID, nil)
	if err != nil {
		t.Fatal(err)
	}
	get.Header.Set("Authorization", "Bearer "+token)
	if a := send(get); a.status != 200 || a.scan(t).State != "completed" {
		t.Errorf("GET: %d %s", a.status, a.body)
	}
}
