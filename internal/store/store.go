// Package store is the working bucket in S3: the artefacts and parts of scans in progress, and held uploads.
package store

import (
	"bytes"
	"context"
	"crypto/md5"  //nolint:gosec // MD5 is one of the artefact's reported hashes, not a protection
	"crypto/sha1" //nolint:gosec // SHA-1 is one of the artefact's reported hashes, not a protection
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	"github.com/chitonscan/chitonscan/internal/inspect"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/obs"
)

// Errors callers tell apart.
var (
	ErrNotFound = errors.New("store: not found")
	ErrTooLarge = errors.New("store: too large")
	// ErrExists is a conditional write that found an object at its key.
	ErrExists = errors.New("store: an object is there")
	// ErrChanged is a read that found another object than the one IfMatch named.
	ErrChanged = errors.New("store: the object has changed")
)

const (
	tagKey      = "chitonscan"
	tagWorking  = tagKey + "=working"
	minPartSize = 16 << 20 // the system design's part size
	maxParts    = 10_000   // S3's limit on the parts of one upload
	mib         = 1 << 20
	// abortTimeout bounds AbortMultipartUpload, which runs on a context of its own so that it still goes out after
	// the caller's context is cancelled.
	abortTimeout = 30 * time.Second
)

// Store is a bucket in S3, under a prefix: the working bucket, or the S3 storage of a location.
type Store struct {
	c       *s3.Client
	bucket  string
	prefix  string // with a trailing slash; empty for none
	ifMatch string // the ETag every read requires; empty for none
	working bool   // the working bucket, whose calls report to dependency_up{s3}
}

// New is the working bucket of s3.url, with the credentials of s3.credentials_file.
func New(dep *config.Deployment) (*Store, error) {
	s, err := Open(dep.S3Target, dep.S3.CredentialsFile)
	if err != nil {
		return nil, fmt.Errorf("s3.url's %w", err)
	}
	s.working = true
	return s, nil
}

// Open is the bucket at u, with the keys in credentialsFile, which is read for each request. No other source of
// credentials is consulted.
func Open(u config.S3URL, credentialsFile string) (*Store, error) {
	scheme := "http"
	if u.TLS {
		scheme = "https"
	}
	endpoint := scheme + "://" + u.Host
	if u.Port != 0 {
		endpoint = scheme + "://" + net.JoinHostPort(u.Host, strconv.Itoa(u.Port))
	}
	client := awshttp.NewBuildableClient()
	if u.CA != "" {
		pem, err := os.ReadFile(u.CA)
		if err != nil {
			return nil, fmt.Errorf("ca: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("ca: no certificate found")
		}
		client = client.WithTransportOptions(func(tr *http.Transport) {
			tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
		})
	}
	c := s3.New(s3.Options{
		BaseEndpoint: aws.String(endpoint),
		Region:       u.Region,
		UsePathStyle: u.Addressing != "virtual",
		HTTPClient:   client,
		// The SDK's default integrity checksums are refused by some S3-compatible stores.
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired,
		// Credentials that expire at once, so the SDK's cache reads the file again for the next request.
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return readCredentials(credentialsFile)
		}),
	})
	s := &Store{c: c, bucket: u.Bucket}
	if u.Prefix != "" {
		s.prefix = u.Prefix + "/"
	}
	return s, nil
}

func readCredentials(file string) (aws.Credentials, error) {
	b, err := os.ReadFile(file) //nolint:gosec // s3.credentials_file, from the deployment file
	if err != nil {
		return aws.Credentials{}, fmt.Errorf("s3.credentials_file: %w", err)
	}
	var f struct {
		AccessKey string `json:"accessKey"`
		SecretKey string `json:"secretKey"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return aws.Credentials{}, errors.New("s3.credentials_file: not JSON with accessKey and secretKey")
	}
	return aws.Credentials{AccessKeyID: f.AccessKey, SecretAccessKey: f.SecretKey, CanExpire: true,
		Expires: time.Now()}, nil
}

func (s *Store) key(k string) string { return s.prefix + k }

// API is the client, the bucket and the key of k under the prefix, for a caller that makes its own calls of the bucket.
func (s *Store) API(k string) (client *s3.Client, bucket, key string) { return s.c, s.bucket, s.key(k) }

// IfMatch is s with every read requiring the ETag: another object is ErrChanged.
func (s *Store) IfMatch(etag string) *Store {
	c := *s
	c.ifMatch = etag
	return &c
}

func (s *Store) match() *string {
	if s.ifMatch == "" {
		return nil
	}
	return &s.ifMatch
}

// Hashes are an object's hashes and size, computed as it was written.
type Hashes struct {
	SHA256, SHA1, MD5 []byte
	Size              int64
	// Entropy is the highest entropy of any window of the content, from a Meter fed in the same pass.
	Entropy float64
}

// partSize is the size of every part but the last when putting at most limit bytes: 16 MiB, or more when limit would
// otherwise need more than S3's 10,000 parts, in whole MiB.
func partSize(limit int64) int64 {
	need := (limit + 1 + maxParts - 1) / maxParts // limit + 1, so that the byte past it still fits
	need = (need + mib - 1) / mib * mib
	return max(minPartSize, need)
}

// Hash reads r and returns its hashes as Put would, storing nothing. More than max bytes fails with ErrTooLarge.
func Hash(r io.Reader, max int64) (Hashes, error) {
	h256, h1, h5 := sha256.New(), sha1.New(), md5.New() //nolint:gosec // reported hashes
	var meter inspect.Meter
	n, err := io.Copy(io.MultiWriter(h256, h1, h5, &meter), io.LimitReader(r, max+1))
	if err != nil {
		return Hashes{}, fmt.Errorf("store: hash: %w", err)
	}
	if n > max {
		return Hashes{}, ErrTooLarge
	}
	return Hashes{SHA256: h256.Sum(nil), SHA1: h1.Sum(nil), MD5: h5.Sum(nil), Size: n, Entropy: meter.Highest()}, nil
}

// Put streams r to key, tagged chitonscan=working, hashing as it goes, and returns the hashes. More than max bytes
// fails with ErrTooLarge, and the upload is aborted. A body that fits in one part is a single PutObject; a larger one
// is a multipart upload, one part at a time from one buffer, aborted on any error.
func (s *Store) Put(ctx context.Context, key string, r io.Reader, max int64) (Hashes, error) {
	h, _, _, err := s.put(ctx, key, r, max, aws.String(tagWorking), false)
	return h, err
}

// PutNew is Put with no tag, and only where nothing is: an object at key is ErrExists. A store that rejects the
// condition is written to without it. It returns the new object's ETag, and its version on a versioned bucket.
func (s *Store) PutNew(ctx context.Context, key string, r io.Reader, max int64) (h Hashes, etag, version string,
	err error) {
	return s.put(ctx, key, r, max, nil, true)
}

func (s *Store) put(ctx context.Context, key string, r io.Reader, max int64, tagging *string, once bool) (Hashes,
	string, string, error) {
	h256, h1, h5 := sha256.New(), sha1.New(), md5.New() //nolint:gosec // reported hashes
	var n int64
	var meter inspect.Meter
	in := io.TeeReader(io.LimitReader(r, max+1), io.MultiWriter(h256, h1, h5, &meter, (*counter)(&n)))
	sum := func() Hashes {
		return Hashes{SHA256: h256.Sum(nil), SHA1: h1.Sum(nil), MD5: h5.Sum(nil), Size: n, Entropy: meter.Highest()}
	}
	failed := func(err error) (Hashes, string, string, error) {
		return Hashes{}, "", "", fmt.Errorf("store: put %s: %w", key, err)
	}
	var condition *string
	if once {
		condition = aws.String("*")
	}

	buf := make([]byte, partSize(max))
	k := s.key(key)
	got, eof, err := fill(in, buf)
	if err != nil {
		return failed(err)
	}
	if n > max {
		return Hashes{}, "", "", ErrTooLarge
	}
	if eof {
		write := func(condition *string) (*s3.PutObjectOutput, error) {
			return s.c.PutObject(ctx, &s3.PutObjectInput{Bucket: &s.bucket, Key: &k, Body: bytes.NewReader(buf[:got]),
				ContentLength: aws.Int64(int64(got)), Tagging: tagging, IfNoneMatch: condition})
		}
		out, err := write(condition)
		if once && rejected(err) {
			out, err = write(nil)
		}
		if err := s.done(err); err != nil {
			return failed(err)
		}
		return sum(), aws.ToString(out.ETag), aws.ToString(out.VersionId), nil
	}

	up, err := s.c.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{Bucket: &s.bucket, Key: &k,
		Tagging: tagging})
	if err := s.done(err); err != nil {
		return failed(err)
	}
	out, err := s.parts(ctx, k, up.UploadId, in, buf, got, eof, &n, max, condition)
	if err != nil {
		s.abort(ctx, k, up.UploadId)
		if errors.Is(err, ErrTooLarge) {
			return Hashes{}, "", "", ErrTooLarge
		}
		return failed(err)
	}
	return sum(), aws.ToString(out.ETag), aws.ToString(out.VersionId), nil
}

// parts uploads buf[:got] as the first part, then fills and uploads buf again until in ends, and completes the
// upload.
func (s *Store) parts(ctx context.Context, k string, id *string, in io.Reader, buf []byte, got int, eof bool,
	n *int64, max int64, condition *string) (*s3.CompleteMultipartUploadOutput, error) {
	var done []types.CompletedPart
	for num := int32(1); ; num++ {
		out, err := s.c.UploadPart(ctx, &s3.UploadPartInput{Bucket: &s.bucket, Key: &k, UploadId: id,
			PartNumber: aws.Int32(num), Body: bytes.NewReader(buf[:got]), ContentLength: aws.Int64(int64(got))})
		if err := s.done(err); err != nil {
			return nil, err
		}
		done = append(done, types.CompletedPart{ETag: out.ETag, PartNumber: aws.Int32(num)})
		if eof {
			break
		}
		if got, eof, err = fill(in, buf); err != nil {
			return nil, err
		}
		if *n > max {
			return nil, ErrTooLarge
		}
		if got == 0 { // the body ended exactly at a part boundary
			break
		}
	}
	complete := func(condition *string) (*s3.CompleteMultipartUploadOutput, error) {
		return s.c.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{Bucket: &s.bucket, Key: &k,
			UploadId: id, MultipartUpload: &types.CompletedMultipartUpload{Parts: done}, IfNoneMatch: condition})
	}
	out, err := complete(condition)
	if condition != nil && rejected(err) {
		out, err = complete(nil)
	}
	return out, s.done(err)
}

// rejected is a store that does not take a condition on a write.
func rejected(err error) bool { return statusOf(err) == http.StatusNotImplemented }

// statusOf is the HTTP status of err's response, or 0.
func statusOf(err error) int {
	var resp *awshttp.ResponseError
	if errors.As(err, &resp) {
		return resp.HTTPStatusCode()
	}
	var api smithy.APIError
	if errors.As(err, &api) && api.ErrorCode() == "NotImplemented" {
		return http.StatusNotImplemented
	}
	return 0
}

// abort aborts a multipart upload on a context of its own, so it goes out even when ctx has been cancelled.
func (s *Store) abort(ctx context.Context, k string, id *string) {
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), abortTimeout)
	defer cancel()
	_, err := s.c.AbortMultipartUpload(actx, &s3.AbortMultipartUploadInput{Bucket: &s.bucket, Key: &k, UploadId: id})
	_ = s.done(err) // what is left is aborted by the bucket's rule for incomplete uploads
}

// fill reads into buf until it is full or in ends; eof reports the end.
func fill(in io.Reader, buf []byte) (n int, eof bool, err error) {
	n, err = io.ReadFull(in, buf)
	switch {
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return n, true, nil
	case err != nil:
		return n, false, err
	}
	return n, false, nil
}

type counter int64

func (c *counter) Write(p []byte) (int, error) {
	*c += counter(len(p))
	return len(p), nil
}

// Get reads key.
func (s *Store) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	k := s.key(key)
	out, err := s.c.GetObject(ctx, &s3.GetObjectInput{Bucket: &s.bucket, Key: &k, IfMatch: s.match()})
	if err := s.done(err); err != nil {
		return nil, fmt.Errorf("store: get %s: %w", key, err)
	}
	return out.Body, nil
}

// GetRange reads n bytes of key from off. A range that starts past the end is an error: pipeline computes ranges from
// the size, so only a bug asks for one.
func (s *Store) GetRange(ctx context.Context, key string, off, n int64) (io.ReadCloser, error) {
	k := s.key(key)
	rng := fmt.Sprintf("bytes=%d-%d", off, off+n-1)
	out, err := s.c.GetObject(ctx, &s3.GetObjectInput{Bucket: &s.bucket, Key: &k, Range: &rng, IfMatch: s.match()})
	if err := s.done(err); err != nil {
		return nil, fmt.Errorf("store: get %s %s: %w", key, rng, err)
	}
	return out.Body, nil
}

// Head is key's size, and when the bucket's lifecycle rules will remove it, if the store says (zero otherwise).
func (s *Store) Head(ctx context.Context, key string) (size int64, expires time.Time, err error) {
	k := s.key(key)
	out, err := s.c.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &s.bucket, Key: &k, IfMatch: s.match()})
	if err := s.done(err); err != nil {
		return 0, time.Time{}, fmt.Errorf("store: head %s: %w", key, err)
	}
	return aws.ToInt64(out.ContentLength), expiry(aws.ToString(out.Expiration)), nil
}

var expiryDate = regexp.MustCompile(`expiry-date="([^"]+)"`)

// expiry reads x-amz-expiration's expiry-date; zero when there is none.
func expiry(h string) time.Time {
	m := expiryDate.FindStringSubmatch(h)
	if m == nil {
		return time.Time{}
	}
	t, err := http.ParseTime(m[1])
	if err != nil {
		return time.Time{}
	}
	return t
}

// Hold retags key chitonscan=held and returns when the bucket's held rule will remove it, if the store says (zero
// otherwise), for the caller to record as held_until.
func (s *Store) Hold(ctx context.Context, key string) (time.Time, error) {
	k := s.key(key)
	_, err := s.c.PutObjectTagging(ctx, &s3.PutObjectTaggingInput{Bucket: &s.bucket, Key: &k,
		Tagging: &types.Tagging{TagSet: []types.Tag{{Key: aws.String(tagKey), Value: aws.String("held")}}}})
	if err := s.done(err); err != nil {
		return time.Time{}, fmt.Errorf("store: hold %s: %w", key, err)
	}
	_, expires, err := s.Head(ctx, key)
	return expires, err
}

// DeleteScan deletes everything under artefacts/{scanID}/, except original when keepOriginal.
func (s *Store) DeleteScan(ctx context.Context, scanID string, keepOriginal bool) error {
	dir := s.key("artefacts/" + scanID + "/")
	pages := s3.NewListObjectsV2Paginator(s.c, &s3.ListObjectsV2Input{Bucket: &s.bucket, Prefix: &dir})
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err := s.done(err); err != nil {
			return fmt.Errorf("store: delete scan %s: %w", scanID, err)
		}
		var ids []types.ObjectIdentifier
		for _, o := range page.Contents {
			if keepOriginal && aws.ToString(o.Key) == dir+"original" {
				continue
			}
			ids = append(ids, types.ObjectIdentifier{Key: o.Key})
		}
		if len(ids) == 0 {
			continue
		}
		out, err := s.c.DeleteObjects(ctx, &s3.DeleteObjectsInput{Bucket: &s.bucket,
			Delete: &types.Delete{Objects: ids, Quiet: aws.Bool(true)}})
		if err := s.done(err); err != nil {
			return fmt.Errorf("store: delete scan %s: %w", scanID, err)
		}
		if len(out.Errors) > 0 {
			e := out.Errors[0]
			return fmt.Errorf("store: delete scan %s: %d objects not deleted, the first %s: %s", scanID,
				len(out.Errors), aws.ToString(e.Key), aws.ToString(e.Code))
		}
	}
	return nil
}

// done reports err to dependency_up{s3} and maps a missing object to ErrNotFound.
func (s *Store) done(err error) error {
	if s.working {
		obs.Observe("s3", err)
	}
	if err == nil {
		return nil
	}
	switch statusOf(err) {
	case http.StatusPreconditionFailed:
		if s.ifMatch != "" {
			return fmt.Errorf("%w: %w", ErrChanged, err)
		}
		return fmt.Errorf("%w: %w", ErrExists, err)
	}
	var api smithy.APIError
	if errors.As(err, &api) && (api.ErrorCode() == "NoSuchKey" || api.ErrorCode() == "NotFound") {
		return fmt.Errorf("%w: %w", ErrNotFound, err)
	}
	return err
}

// Unavailable reports an error that means the store could not be reached or failed itself: a network error or a 5xx
// response. A handler that gets one waits, then returns queue's "not yet possible".
func Unavailable(err error) bool {
	var resp *awshttp.ResponseError
	if errors.As(err, &resp) {
		return resp.HTTPStatusCode() >= 500
	}
	var op *net.OpError
	var dns *net.DNSError
	var ne net.Error
	return errors.As(err, &op) || errors.As(err, &dns) || errors.As(err, &ne) && ne.Timeout()
}
