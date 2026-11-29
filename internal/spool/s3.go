package spool

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

// S3 is a spool on an S3-compatible store: an item is an object, written by a multipart upload, which is not visible until it
// is completed; a range is a ranged GET; and the writes begun and never completed are the incomplete multipart uploads of
// the prefix. Its form of CHITOND_SPOOL is
//
//	s3://host[:port]/bucket[/prefix][?tls=true&region=R&addressing=path|virtual&ca=FILE]
//
// where tls defaults to true, addressing to path (stores that an operator runs usually need it), and ca is the file of
// certificates that the store's certificate is checked against, when it is not one the system knows.
type S3 struct {
	cli     *minio.Client
	bucket  string
	prefix  string // the service's area, with its trailing slash, or empty
	where   string // for the log: no credential
	part    uint64 // the size of a part of an upload
	warning string
}

// DefaultPartSize is the size of an upload's part. The S3 API takes at most 10,000 parts, so with 16 MiB an item up to about
// 156 GiB fits, far more than the largest item the service writes.
const DefaultPartSize = 16 << 20

// Credentials are the access key and secret of a role, as the credentials file holds them: JSON with accessKey and
// secretKey. The file is never logged.
type Credentials struct {
	AccessKey string `json:"accessKey"`
	SecretKey string `json:"secretKey"`
}

// ReadCredentials reads a credentials file.
func ReadCredentials(path string) (Credentials, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Credentials{}, errors.New("spool credentials file cannot be read")
	}
	var c Credentials
	if err := json.Unmarshal(b, &c); err != nil || c.AccessKey == "" || c.SecretKey == "" {
		return Credentials{}, errors.New("spool credentials file must be JSON with accessKey and secretKey")
	}
	return c, nil
}

// ParseS3 reads the form of CHITOND_SPOOL for an S3-compatible store.
func ParseS3(spec string) (S3Config, error) {
	u, err := url.Parse(spec)
	if err != nil || u.Scheme != "s3" || u.Host == "" {
		return S3Config{}, errors.New("CHITOND_SPOOL must be s3://host[:port]/bucket[/prefix][?tls=...&region=...&addressing=...&ca=...]")
	}
	bucket, prefix, _ := strings.Cut(strings.TrimPrefix(u.Path, "/"), "/")
	if bucket == "" {
		return S3Config{}, errors.New("CHITOND_SPOOL names no bucket")
	}
	c := S3Config{Endpoint: u.Host, Bucket: bucket, Prefix: strings.Trim(prefix, "/"), TLS: true, Path: true, Region: u.Query().Get("region"), CAFile: u.Query().Get("ca")}
	q := u.Query()
	for k := range q {
		switch k {
		case "tls", "region", "addressing", "ca":
		default:
			return S3Config{}, fmt.Errorf("CHITOND_SPOOL has an unknown parameter %q", k)
		}
	}
	switch v := q.Get("tls"); v {
	case "", "true":
	case "false":
		c.TLS = false
	default:
		return S3Config{}, errors.New("CHITOND_SPOOL: tls must be true or false")
	}
	switch v := q.Get("addressing"); v {
	case "", "path":
	case "virtual":
		c.Path = false
	default:
		return S3Config{}, errors.New("CHITOND_SPOOL: addressing must be path or virtual")
	}
	return c, nil
}

// S3Config is what CHITOND_SPOOL carries for an S3-compatible store.
type S3Config struct {
	Endpoint string
	Bucket   string
	Prefix   string
	Region   string
	TLS      bool
	Path     bool
	CAFile   string
}

// OpenS3 opens a spool on an S3-compatible store.
func OpenS3(cfg S3Config, creds Credentials) (*S3, error) {
	tr, err := minio.DefaultTransport(cfg.TLS)
	if err != nil {
		return nil, err
	}
	if cfg.TLS && cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, errors.New("the spool's trust file cannot be read")
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("the spool's trust file holds no certificate")
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	lookup := minio.BucketLookupPath
	if !cfg.Path {
		lookup = minio.BucketLookupDNS
	}
	cli, err := minio.New(cfg.Endpoint, &minio.Options{
		Creds: credentials.NewStaticV4(creds.AccessKey, creds.SecretKey, ""), Secure: cfg.TLS, Region: cfg.Region,
		BucketLookup: lookup, Transport: tr,
	})
	if err != nil {
		return nil, err
	}
	prefix := cfg.Prefix
	if prefix != "" {
		prefix += "/"
	}
	scheme := "https"
	if !cfg.TLS {
		scheme = "http"
	}
	return &S3{cli: cli, bucket: cfg.Bucket, prefix: prefix, part: DefaultPartSize,
		where: fmt.Sprintf("%s://%s/%s/%s", scheme, cfg.Endpoint, cfg.Bucket, prefix)}, nil
}

// SetPartSize changes the part size of uploads. The S3 API needs at least 5 MiB for every part but the last.
func (s *S3) SetPartSize(n uint64) { s.part = n }

// Describe implements Store.
func (s *S3) Describe() string { return s.where }

func (s *S3) key(name string) string { return s.prefix + name }

func (s *S3) rel(key string) string { return strings.TrimPrefix(key, s.prefix) }

// mapErr turns the store's errors into the package's.
func mapErr(err error) error {
	if err == nil {
		return nil
	}
	switch minio.ToErrorResponse(err).Code {
	case "NoSuchKey", "NoSuchUpload":
		return ErrNotFound
	case "AccessDenied", "Forbidden", "AllAccessDisabled", "InvalidAccessKeyId", "SignatureDoesNotMatch":
		return ErrDenied
	}
	return err
}

type s3Writer struct {
	s      *S3
	wrote  atomic.Int64
	key    string
	pw     *io.PipeWriter
	res    chan s3Result
	cancel context.CancelFunc
	done   bool
}

type s3Result struct {
	size int64
	err  error
}

var errAborted = errors.New("spool: write aborted")

// Put implements Store: a multipart upload, fed through a pipe, with one part of memory.
func (s *S3) Put(ctx context.Context, name string) (Writer, error) {
	uctx, cancel := context.WithCancel(ctx)
	pr, pw := io.Pipe()
	w := &s3Writer{s: s, key: s.key(name), pw: pw, res: make(chan s3Result, 1), cancel: cancel}
	go func() {
		info, err := s.cli.PutObject(uctx, s.bucket, w.key, pr, -1, minio.PutObjectOptions{PartSize: s.part, ContentType: "application/octet-stream"})
		if err != nil && w.wrote.Load() == 0 && uctx.Err() == nil {
			// An item of no bytes: a stream of unknown size that ends at once is refused by some stores (Garage says "Empty body"),
			// and is sent as a plain empty put.
			info, err = s.cli.PutObject(uctx, s.bucket, w.key, strings.NewReader(""), 0, minio.PutObjectOptions{ContentType: "application/octet-stream"})
		}
		err = mapErr(err)
		_ = pr.CloseWithError(err) // a writer blocked on the pipe finds out
		w.res <- s3Result{size: info.Size, err: err}
	}()
	return w, nil
}

func (w *s3Writer) Write(p []byte) (int, error) {
	n, err := w.pw.Write(p)
	w.wrote.Add(int64(n))
	return n, err
}

func (w *s3Writer) Commit(ctx context.Context) (int64, error) {
	if w.done {
		return 0, errors.New("spool: committed or aborted")
	}
	w.done = true
	_ = w.pw.Close()
	select {
	case r := <-w.res:
		w.cancel()
		return r.size, r.err
	case <-ctx.Done():
		w.cancel()
		w.abortUpload()
		return 0, ctx.Err()
	}
}

func (w *s3Writer) Abort() {
	if w.done {
		return
	}
	w.done = true
	w.cancel()
	_ = w.pw.CloseWithError(errAborted)
	<-w.res
	w.abortUpload()
}

// abortUpload removes the multipart upload of this item that the store may still hold, since cancelling the request does
// not always tell it.
func (w *s3Writer) abortUpload() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_ = w.s.cli.RemoveIncompleteUpload(ctx, w.s.bucket, w.key)
}

type mapReader struct{ io.ReadCloser }

func (m mapReader) Read(p []byte) (int, error) {
	n, err := m.ReadCloser.Read(p)
	if err != nil && err != io.EOF {
		err = mapErr(err)
	}
	return n, err
}

// Get implements Store.
func (s *S3) Get(ctx context.Context, name string) (io.ReadCloser, error) {
	o, err := s.cli.GetObject(ctx, s.bucket, s.key(name), minio.GetObjectOptions{})
	if err != nil {
		return nil, mapErr(err)
	}
	// The request is made at the first read: find out now that the item exists.
	if _, err := o.Stat(); err != nil {
		_ = o.Close()
		return nil, mapErr(err)
	}
	return mapReader{o}, nil
}

// GetRange implements Store.
func (s *S3) GetRange(ctx context.Context, name string, offset, length int64) (io.ReadCloser, error) {
	if length <= 0 {
		return io.NopCloser(strings.NewReader("")), nil
	}
	var opts minio.GetObjectOptions
	if err := opts.SetRange(offset, offset+length-1); err != nil {
		return nil, err
	}
	o, err := s.cli.GetObject(ctx, s.bucket, s.key(name), opts)
	if err != nil {
		return nil, mapErr(err)
	}
	if _, err := o.Stat(); err != nil {
		_ = o.Close()
		return nil, mapErr(err)
	}
	return mapReader{o}, nil
}

// Delete implements Store.
func (s *S3) Delete(ctx context.Context, names ...string) error {
	for _, n := range names {
		if err := s.cli.RemoveObject(ctx, s.bucket, s.key(n), minio.RemoveObjectOptions{}); err != nil {
			if e := mapErr(err); !errors.Is(e, ErrNotFound) {
				return e
			}
		}
	}
	return nil
}

// List implements Store.
func (s *S3) List(ctx context.Context, prefix string) ([]Item, error) {
	var out []Item
	for o := range s.cli.ListObjects(ctx, s.bucket, minio.ListObjectsOptions{Prefix: s.key(prefix), Recursive: true}) {
		if o.Err != nil {
			return nil, mapErr(o.Err)
		}
		out = append(out, Item{Name: s.rel(o.Key), Size: o.Size, Modified: o.LastModified})
	}
	return out, nil
}

// ListIncomplete implements Store.
func (s *S3) ListIncomplete(ctx context.Context, prefix string) ([]Incomplete, error) {
	// The store is asked for every upload in the bucket and the prefix is applied here: stores differ in how they treat a prefix
	// when they list uploads (MinIO returns none for one that runs deeper than a directory), and the set of writes in
	// progress is small.
	var out []Incomplete
	want := s.key(prefix)
	for u := range s.cli.ListIncompleteUploads(ctx, s.bucket, "", true) {
		if u.Err != nil {
			return nil, mapErr(u.Err)
		}
		if strings.HasPrefix(u.Key, want) {
			out = append(out, Incomplete{Name: s.rel(u.Key), Initiated: u.Initiated})
		}
	}
	return out, nil
}

// Abort implements Store.
func (s *S3) Abort(ctx context.Context, w Incomplete) error {
	return mapErr(s.cli.RemoveIncompleteUpload(ctx, s.bucket, s.key(w.Name)))
}

// Check implements Store.
func (s *S3) Check(ctx context.Context, write bool) error {
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	name := "check/" + hex.EncodeToString(rnd[:])
	probe := []byte("chitonscan spool check")
	put := func() error {
		_, err := s.cli.PutObject(ctx, s.bucket, s.key(name), strings.NewReader(string(probe)), int64(len(probe)), minio.PutObjectOptions{})
		return mapErr(err)
	}
	if !write {
		// A worker reads, and its credentials refuse a write.
		if _, err := s.List(ctx, "check/"); err != nil {
			return fmt.Errorf("spool: the worker cannot list under its prefix (ListObjectsV2): %w", err)
		}
		switch err := put(); {
		case err == nil:
			_ = s.Delete(ctx, name)
			return errors.New("spool: the worker's credentials allow a write (PutObject); they must be read-only")
		case !errors.Is(err, ErrDenied):
			return fmt.Errorf("spool: the worker's test write failed in a way that is not a refusal (PutObject): %w", err)
		}
		return nil
	}
	if err := put(); err != nil {
		return fmt.Errorf("spool: the unpacker cannot write under its prefix (PutObject): %w", err)
	}
	defer func() { _ = s.Delete(context.Background(), name) }()
	r, err := s.Get(ctx, name)
	if err != nil {
		return fmt.Errorf("spool: the unpacker cannot read back what it wrote (GetObject): %w", err)
	}
	got, err := io.ReadAll(r)
	_ = r.Close()
	if err != nil || string(got) != string(probe) {
		return errors.New("spool: what the unpacker read back is not what it wrote (GetObject)")
	}
	items, err := s.List(ctx, "check/")
	if err != nil || len(items) == 0 {
		return fmt.Errorf("spool: the unpacker cannot list under its prefix (ListObjectsV2): %v", err)
	}
	if _, err := s.ListIncomplete(ctx, "check/"); err != nil {
		return fmt.Errorf("spool: the unpacker cannot list incomplete writes (ListMultipartUploads): %w", err)
	}
	if err := s.Delete(ctx, name); err != nil {
		return fmt.Errorf("spool: the unpacker cannot delete (DeleteObject): %w", err)
	}
	if err := s.checkLifecycle(ctx); err != nil {
		return err
	}
	return nil
}

// checkLifecycle checks that the bucket expires what nothing else removed, and discards incomplete uploads, as the last resort
// of the cleaning up.
func (s *S3) checkLifecycle(ctx context.Context) error {
	cfg, err := s.cli.GetBucketLifecycle(ctx, s.bucket)
	if err != nil {
		if e := mapErr(err); errors.Is(e, ErrDenied) {
			// Some stores (Garage) let only the bucket's owner read its lifecycle rules, and an unpacker's key should not be one: the
			// rules are the operator's to set, and the janitor removes what is left, so this is a warning and not a failure.
			s.warning = "the bucket's lifecycle rules cannot be read with these credentials, so they were not checked; the operator is to have set a rule that expires items under the service's prefix"
			return nil
		} else {
			return fmt.Errorf("spool: the bucket's lifecycle rules cannot be read (GetBucketLifecycle): %w", e)
		}
	}
	var expires, aborts bool
	for _, r := range cfg.Rules {
		if r.Status != "Enabled" {
			continue
		}
		if p := r.RuleFilter.Prefix; p != "" && !strings.HasPrefix(s.prefix, p) && !strings.HasPrefix(p, s.prefix) {
			continue
		}
		if !r.Expiration.IsNull() {
			expires = true
		}
		if r.AbortIncompleteMultipartUpload.DaysAfterInitiation > 0 {
			aborts = true
		}
	}
	if !expires {
		return errors.New("spool: the bucket has no enabled lifecycle rule that expires items under the service's prefix")
	}
	if !aborts {
		// Not every store can say it (MinIO does not keep the rule, and clears stale uploads itself): this is a warning, not a failure.
		s.warning = "the bucket has no lifecycle rule that aborts incomplete uploads under the service's prefix; the janitor removes them, and the store may as well"
	}
	return nil
}

// Warning is what the last check found that does not stop the service, or "".
func (s *S3) Warning() string { return s.warning }
