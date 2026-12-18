package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"

	"github.com/chitonscan/chitonscan/internal/config"
)

const (
	minPart  = 16 << 20 // the part size of store, and so of a delivery
	maxParts = 10_000   // S3's limit on the parts of one upload
	mib      = 1 << 20
	// abortTimeout bounds AbortMultipartUpload, which runs on a context of its own so that it still goes out when
	// the caller's context is cancelled.
	abortTimeout = 30 * time.Second
	// versionedFor is how long a bucket's versioning is believed.
	versionedFor = time.Hour
	// tagPrefix is the namespace of the tags the service writes.
	tagPrefix = "chitonscan:"
	// S3's limits on tags, which the system design applies.
	maxTags     = 10
	maxTagValue = 256
)

// s3API is the calls made of S3.
type s3API interface {
	HeadObject(context.Context, *s3.HeadObjectInput, ...func(*s3.Options)) (*s3.HeadObjectOutput, error)
	GetObject(context.Context, *s3.GetObjectInput, ...func(*s3.Options)) (*s3.GetObjectOutput, error)
	PutObject(context.Context, *s3.PutObjectInput, ...func(*s3.Options)) (*s3.PutObjectOutput, error)
	CreateMultipartUpload(context.Context, *s3.CreateMultipartUploadInput, ...func(*s3.Options)) (
		*s3.CreateMultipartUploadOutput, error)
	UploadPart(context.Context, *s3.UploadPartInput, ...func(*s3.Options)) (*s3.UploadPartOutput, error)
	CompleteMultipartUpload(context.Context, *s3.CompleteMultipartUploadInput, ...func(*s3.Options)) (
		*s3.CompleteMultipartUploadOutput, error)
	AbortMultipartUpload(context.Context, *s3.AbortMultipartUploadInput, ...func(*s3.Options)) (
		*s3.AbortMultipartUploadOutput, error)
	GetObjectTagging(context.Context, *s3.GetObjectTaggingInput, ...func(*s3.Options)) (
		*s3.GetObjectTaggingOutput, error)
	PutObjectTagging(context.Context, *s3.PutObjectTaggingInput, ...func(*s3.Options)) (
		*s3.PutObjectTaggingOutput, error)
	HeadBucket(context.Context, *s3.HeadBucketInput, ...func(*s3.Options)) (*s3.HeadBucketOutput, error)
	GetBucketVersioning(context.Context, *s3.GetBucketVersioningInput, ...func(*s3.Options)) (
		*s3.GetBucketVersioningOutput, error)
}

// s3Client is the client of one s3 location, made from the row it had when it was made.
type s3Client struct {
	api    s3API
	bucket string
	prefix string // with a trailing slash; empty for none
	// made is what the client was made from, so that a reload that changes either drops it.
	url   string
	creds string
}

func (c *s3Client) key(path string) string { return c.prefix + path }

type versionCheck struct {
	enabled bool
	at      time.Time
}

// client is the location's client, made on first use and again when its row has changed.
func (l *Locations) client(loc config.Location) (*s3Client, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	creds := string(loc.Credentials)
	if c, ok := l.clients[loc.Name]; ok && c.url == loc.URL && c.creds == creds {
		return c, nil
	}
	delete(l.clients, loc.Name)
	delete(l.versioned, loc.Name)
	c, err := l.newClient(loc)
	if err != nil {
		return nil, fail(ReasonStorageUnavailable, err)
	}
	l.clients[loc.Name] = c
	return c, nil
}

func (l *Locations) newClient(loc config.Location) (*s3Client, error) {
	if l.Decrypt == nil || len(loc.Credentials) == 0 {
		// The SDK's own sources of credentials, such as the pod's identity, are never used.
		return nil, errors.New("the location has no credentials")
	}
	plain, err := l.Decrypt(loc.Credentials)
	if err != nil {
		return nil, fmt.Errorf("the location's credentials: %w", err)
	}
	var f struct {
		AccessKey string `json:"accessKey"`
		SecretKey string `json:"secretKey"`
	}
	if err := json.Unmarshal(plain, &f); err != nil || f.AccessKey == "" || f.SecretKey == "" {
		return nil, errors.New("the location's credentials are not JSON with accessKey and secretKey")
	}
	u, err := config.ParseS3URL(loc.URL)
	if err != nil {
		return nil, fmt.Errorf("the location's url: %w", err)
	}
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
			return nil, fmt.Errorf("the location's ca: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("the location's ca: no certificate found")
		}
		client = client.WithTransportOptions(func(tr *http.Transport) {
			tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
		})
	}
	api := s3.New(s3.Options{
		BaseEndpoint: aws.String(endpoint),
		Region:       u.Region,
		UsePathStyle: u.Addressing != "virtual",
		HTTPClient:   client,
		// The SDK's default integrity checksums are refused by some S3-compatible stores.
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired,
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: f.AccessKey, SecretAccessKey: f.SecretKey}, nil
		}),
	})
	c := &s3Client{api: api, bucket: u.Bucket, url: loc.URL, creds: string(loc.Credentials)}
	if u.Prefix != "" {
		c.prefix = u.Prefix + "/"
	}
	return c, nil
}

// code is the S3 error code of err, or "".
func code(err error) string {
	var api smithy.APIError
	if errors.As(err, &api) {
		return api.ErrorCode()
	}
	return ""
}

// status is the HTTP status of err's response, or 0.
func status(err error) int {
	var re *awshttp.ResponseError
	if errors.As(err, &re) {
		return re.HTTPStatusCode()
	}
	return 0
}

func notFound(err error) bool {
	switch code(err) {
	case "NoSuchKey", "NoSuchVersion", "NotFound", "NoSuchBucket":
		return true
	}
	return status(err) == http.StatusNotFound
}

func preconditionFailed(err error) bool {
	return code(err) == "PreconditionFailed" || status(err) == http.StatusPreconditionFailed
}

func notImplemented(err error) bool {
	return code(err) == "NotImplemented" || status(err) == http.StatusNotImplemented
}

func badDigest(err error) bool {
	switch code(err) {
	case "BadDigest", "XAmzContentSHA256Mismatch", "InvalidDigest":
		return true
	}
	return false
}

// transient is whether err is the store or the network failing, which may pass.
func transient(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var ne net.Error
	if errors.As(err, &ne) {
		return true
	}
	if s := status(err); s >= 500 || s == http.StatusTooManyRequests {
		return true
	}
	switch code(err) {
	case "SlowDown", "RequestTimeout", "InternalError", "ServiceUnavailable":
		return true
	}
	return false
}

// unavailable is err as storage_unavailable: for a delivery, whatever stops the location being written is that.
func unavailable(err error) *Error { return fail(ReasonStorageUnavailable, err) }

// partSize is the size of every part but the last of an upload of size bytes: 16 MiB, or more when that would need
// more than S3's 10,000 parts, in whole MiB. It is a function of the size, so a retry makes the same parts.
func partSize(size int64) int64 {
	need := (size + maxParts - 1) / maxParts
	need = (need + mib - 1) / mib * mib
	return max(minPart, need)
}

func b64(sum []byte) string { return base64.StdEncoding.EncodeToString(sum) }

// deliverS3 writes the working copy to the location, as the system design says: a HeadObject first, then the write
// with If-None-Match, verified against the scan's SHA-256.
func (l *Locations) deliverS3(ctx context.Context, src Source, loc config.Location, name string, h Hashes) error {
	sum, err := hex.DecodeString(h.SHA256)
	if err != nil || len(sum) != sha256.Size {
		return fail(ReasonVerifyFailed, errors.New("the scan has no SHA-256 to verify against"))
	}
	c, err := l.client(loc)
	if err != nil {
		return err
	}
	key := c.key(name)
	if done, err := c.earlierAttempt(ctx, src, key, sum, h.Size); done || err != nil {
		return err
	}
	size := partSize(h.Size)
	var werr error
	if h.Size <= size {
		werr = c.putOne(ctx, src, key, sum, h.Size, true)
	} else {
		werr = c.putParts(ctx, src, key, sum, h.Size, size, true)
	}
	if notImplemented(werr) { // a store that rejects the header: the HeadObject is then the only guard
		if h.Size <= size {
			werr = c.putOne(ctx, src, key, sum, h.Size, false)
		} else {
			werr = c.putParts(ctx, src, key, sum, h.Size, size, false)
		}
	}
	switch {
	case werr == nil:
		return nil
	case preconditionFailed(werr):
		// An object appeared meanwhile: judged as the HeadObject was.
		if done, err := c.earlierAttempt(ctx, src, key, sum, h.Size); done || err != nil {
			return err
		}
		return fail(ReasonTargetExists, errors.New("an object appeared at the destination"))
	}
	var e *Error
	if errors.As(werr, &e) {
		return werr
	}
	if badDigest(werr) {
		return fail(ReasonVerifyFailed, werr)
	}
	return unavailable(werr)
}

// earlierAttempt looks at the destination. done is true when an object with the size and checksum this write would
// give is there: an earlier attempt got there. Any other object is target_exists; none is (false, nil).
func (c *s3Client) earlierAttempt(ctx context.Context, src Source, key string, sum []byte, size int64) (bool, error) {
	head, err := c.api.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &c.bucket, Key: &key,
		ChecksumMode: types.ChecksumModeEnabled})
	switch {
	case err == nil:
	case notFound(err):
		return false, nil
	default:
		return false, unavailable(err)
	}
	exists := fail(ReasonTargetExists, errors.New("an object is at the destination"))
	if aws.ToInt64(head.ContentLength) != size {
		return false, exists
	}
	want := b64(sum)
	if size > partSize(size) { // the checksum S3 gives a multipart object combines its parts'
		var err error
		if want, err = combined(ctx, src, size); err != nil {
			return false, err
		}
	}
	if aws.ToString(head.ChecksumSHA256) != want {
		return false, exists
	}
	return true, nil
}

// combined is the SHA-256 checksum S3 gives an object that this service uploaded in parts: the hash of the parts'
// hashes, and their number. It reads the working copy.
func combined(ctx context.Context, src Source, size int64) (string, error) {
	body, err := src(ctx)
	if err != nil {
		return "", unavailable(err)
	}
	defer func() { _ = body.Close() }()
	per := partSize(size)
	digests := sha256.New()
	var n int
	for {
		h := sha256.New()
		got, err := io.CopyN(h, body, per)
		if got > 0 {
			digests.Write(h.Sum(nil))
			n++
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", unavailable(err)
		}
	}
	return b64(digests.Sum(nil)) + "-" + strconv.Itoa(n), nil
}

// putOne writes an object that fits in one part, with its SHA-256 as the store is to check it.
func (c *s3Client) putOne(ctx context.Context, src Source, key string, sum []byte, size int64, once bool) error {
	body, err := src(ctx)
	if err != nil {
		return unavailable(err)
	}
	defer func() { _ = body.Close() }()
	buf, err := io.ReadAll(io.LimitReader(body, size+1))
	if err != nil {
		return unavailable(err)
	}
	if int64(len(buf)) != size {
		return fail(ReasonVerifyFailed, fmt.Errorf("the working copy is %d bytes, not %d", len(buf), size))
	}
	in := &s3.PutObjectInput{Bucket: &c.bucket, Key: &key, Body: bytes.NewReader(buf),
		ContentLength: aws.Int64(size), ChecksumSHA256: aws.String(b64(sum))}
	if once {
		in.IfNoneMatch = aws.String("*")
	}
	_, err = c.api.PutObject(ctx, in)
	return err
}

// putParts writes a larger object as a multipart upload. S3's checksum of such an object combines its parts', so the
// check is made here: each part carries its own SHA-256 for the store to check, and the upload is completed only when
// the hash of everything sent is the scan's.
func (c *s3Client) putParts(ctx context.Context, src Source, key string, sum []byte, size, per int64, once bool) error {
	body, err := src(ctx)
	if err != nil {
		return unavailable(err)
	}
	defer func() { _ = body.Close() }()
	up, err := c.api.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{Bucket: &c.bucket, Key: &key,
		ChecksumAlgorithm: types.ChecksumAlgorithmSha256})
	if err != nil {
		return err
	}
	abort := func() {
		actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), abortTimeout)
		defer cancel()
		_, _ = c.api.AbortMultipartUpload(actx, &s3.AbortMultipartUploadInput{Bucket: &c.bucket, Key: &key,
			UploadId: up.UploadId})
	}
	whole := sha256.New()
	var total int64
	var done []types.CompletedPart
	buf := make([]byte, per)
	for num := int32(1); ; num++ {
		n, err := io.ReadFull(body, buf)
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			abort()
			return unavailable(err)
		}
		if n == 0 {
			break
		}
		whole.Write(buf[:n])
		total += int64(n)
		part := sha256.Sum256(buf[:n])
		out, uerr := c.api.UploadPart(ctx, &s3.UploadPartInput{Bucket: &c.bucket, Key: &key, UploadId: up.UploadId,
			PartNumber: aws.Int32(num), Body: bytes.NewReader(buf[:n]), ContentLength: aws.Int64(int64(n)),
			ChecksumAlgorithm: types.ChecksumAlgorithmSha256, ChecksumSHA256: aws.String(b64(part[:]))})
		if uerr != nil {
			abort()
			return uerr
		}
		done = append(done, types.CompletedPart{ETag: out.ETag, PartNumber: aws.Int32(num),
			ChecksumSHA256: aws.String(b64(part[:]))})
		if n < len(buf) {
			break
		}
	}
	if total != size || !bytes.Equal(whole.Sum(nil), sum) {
		abort()
		return fail(ReasonVerifyFailed, errors.New("what was sent is not what the scan recorded"))
	}
	in := &s3.CompleteMultipartUploadInput{Bucket: &c.bucket, Key: &key, UploadId: up.UploadId,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: done}}
	if once {
		in.IfNoneMatch = aws.String("*")
	}
	if _, err := c.api.CompleteMultipartUpload(ctx, in); err != nil {
		abort()
		return err
	}
	return nil
}

// s3Reader reads one object at the version, or the ETag, it was found at.
type s3Reader struct {
	c         *s3Client
	key       string
	versionID string
	etag      string
	size      int64
}

func (r s3Reader) Size() int64 { return r.size }

func (r s3Reader) Open(ctx context.Context) (io.ReadCloser, error) { return r.get(ctx, nil) }

func (r s3Reader) OpenRange(ctx context.Context, off, n int64) (io.ReadCloser, error) {
	rng := fmt.Sprintf("bytes=%d-%d", off, off+n-1)
	return r.get(ctx, &rng)
}

func (r s3Reader) get(ctx context.Context, rng *string) (io.ReadCloser, error) {
	in := &s3.GetObjectInput{Bucket: &r.c.bucket, Key: &r.key, Range: rng}
	if r.versionID != "" {
		in.VersionId = &r.versionID
	} else {
		in.IfMatch = &r.etag // not versioned: the object must still be the one that was found
	}
	out, err := r.c.api.GetObject(ctx, in)
	switch {
	case err == nil:
		return out.Body, nil
	case notFound(err) || preconditionFailed(err):
		return nil, fmt.Errorf("%w: %w", ErrGone, err)
	}
	return nil, unavailable(err)
}

// openS3 finds the object and reads its version or ETag. In place when the bucket is versioned.
func (l *Locations) openS3(ctx context.Context, loc config.Location, path string) (Reader, Origin, error) {
	c, err := l.client(loc)
	if err != nil {
		return nil, Origin{}, err
	}
	key := c.key(path)
	head, err := c.api.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &c.bucket, Key: &key})
	switch {
	case err == nil:
	case notFound(err):
		return nil, Origin{}, fmt.Errorf("%w: %w", ErrGone, err)
	default:
		return nil, Origin{}, unavailable(err)
	}
	o := Origin{ETag: aws.ToString(head.ETag), Size: aws.ToInt64(head.ContentLength)}
	r := s3Reader{c: c, key: key, etag: o.ETag, size: o.Size}
	versioned, err := l.Versioned(ctx, loc)
	if err != nil {
		return nil, Origin{}, err
	}
	if versioned && head.VersionId != nil && *head.VersionId != "" {
		o.VersionID, r.versionID = *head.VersionId, *head.VersionId
	}
	return r, o, nil
}

// pinnedS3 is the reader of an object that was found in place, for a worker that did not find it.
func (l *Locations) pinnedS3(loc config.Location, path string, o Origin) (Reader, error) {
	c, err := l.client(loc)
	if err != nil {
		return nil, err
	}
	return s3Reader{c: c, key: c.key(path), versionID: o.VersionID, etag: o.ETag, size: o.Size}, nil
}

// Versioned is whether the location's bucket has versioning enabled, believed for an hour. An answer that cannot be
// had, a bucket that is suspended, or one that denies the question, is not versioned: the artefact is then copied,
// which is always safe.
func (l *Locations) Versioned(ctx context.Context, loc config.Location) (bool, error) {
	if loc.Type != "s3" {
		return false, nil
	}
	l.mu.Lock()
	v, ok := l.versioned[loc.Name]
	l.mu.Unlock()
	if ok && l.Now().Sub(v.at) < versionedFor {
		return v.enabled, nil
	}
	c, err := l.client(loc)
	if err != nil {
		return false, err
	}
	out, err := c.api.GetBucketVersioning(ctx, &s3.GetBucketVersioningInput{Bucket: &c.bucket})
	if err != nil {
		if transient(err) {
			return false, unavailable(err)
		}
		l.Log.Warn("storage: versioning not known, the location is treated as unversioned", "location", loc.Name,
			"error", err)
		return false, nil
	}
	enabled := out.Status == types.BucketVersioningStatusEnabled
	l.mu.Lock()
	l.versioned[loc.Name] = versionCheck{enabled: enabled, at: l.Now()}
	l.mu.Unlock()
	return enabled, nil
}

// tagS3 records the outcome as tags on the object, against its version when the bucket is versioned.
func (l *Locations) tagS3(ctx context.Context, loc config.Location, path string, o Origin, r Outcome) error {
	c, err := l.client(loc)
	if err != nil {
		return err
	}
	key := c.key(path)
	var version *string
	if o.VersionID != "" {
		version = &o.VersionID
	} else {
		// Without versioning the ETag is checked just before, which narrows the race and does not close it.
		head, err := c.api.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &c.bucket, Key: &key})
		switch {
		case err == nil && aws.ToString(head.ETag) != o.ETag:
			return fail(ReasonOriginChanged, errors.New("the object has changed"))
		case err == nil:
		case notFound(err):
			return fail(ReasonOriginChanged, errors.New("the object is gone"))
		default:
			return unavailable(err)
		}
	}
	got, err := c.api.GetObjectTagging(ctx, &s3.GetObjectTaggingInput{Bucket: &c.bucket, Key: &key, VersionId: version})
	switch {
	case err == nil:
	case notFound(err):
		return fail(ReasonOriginChanged, errors.New("the object is gone"))
	case transient(err):
		return unavailable(err)
	default:
		return fail(ReasonRecordFailed, err)
	}
	set := make([]types.Tag, 0, len(got.TagSet)+4)
	mine := map[string]string{
		tagPrefix + "outcome": r.Result, tagPrefix + "scan": r.ScanID,
		tagPrefix + "signatures": r.Signatures, tagPrefix + "sha256": r.SHA256,
	}
	for _, t := range got.TagSet {
		if _, ok := mine[aws.ToString(t.Key)]; !ok {
			set = append(set, t)
		}
	}
	for k, v := range mine {
		if len(v) > maxTagValue {
			return fail(ReasonRecordFailed, fmt.Errorf("the value of %s is longer than %d characters", k, maxTagValue))
		}
		set = append(set, types.Tag{Key: aws.String(k), Value: aws.String(v)})
	}
	if len(set) > maxTags {
		return fail(ReasonRecordFailed, fmt.Errorf("the object would have %d tags, and S3 allows %d", len(set), maxTags))
	}
	_, err = c.api.PutObjectTagging(ctx, &s3.PutObjectTaggingInput{Bucket: &c.bucket, Key: &key, VersionId: version,
		Tagging: &types.Tagging{TagSet: set}})
	switch {
	case err == nil:
		return nil
	case notFound(err):
		return fail(ReasonOriginChanged, errors.New("the object is gone"))
	case transient(err):
		return unavailable(err)
	}
	return fail(ReasonRecordFailed, err)
}

// probeS3 is whether the bucket answers.
func (l *Locations) probeS3(ctx context.Context, loc config.Location) bool {
	c, err := l.client(loc)
	if err != nil {
		return false
	}
	_, err = c.api.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: &c.bucket})
	return err == nil
}
