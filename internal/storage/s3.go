package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/store"
)

const (
	minPart  = 16 << 20 // the part size of store, and so of a move
	maxParts = 10_000   // S3's limit on the parts of one upload
	mib      = 1 << 20
	// abortTimeout bounds AbortMultipartUpload, which runs on a context of its own so that it still goes out when
	// the caller's context is cancelled.
	abortTimeout = 30 * time.Second
	// tagPrefix is the namespace of the tags the service writes.
	tagPrefix = "chitonscan:"
)

// s3API is the calls made of S3.
type s3API interface {
	HeadObject(context.Context, *s3.HeadObjectInput, ...func(*s3.Options)) (*s3.HeadObjectOutput, error)
	PutObject(context.Context, *s3.PutObjectInput, ...func(*s3.Options)) (*s3.PutObjectOutput, error)
	CreateMultipartUpload(context.Context, *s3.CreateMultipartUploadInput, ...func(*s3.Options)) (
		*s3.CreateMultipartUploadOutput, error)
	UploadPart(context.Context, *s3.UploadPartInput, ...func(*s3.Options)) (*s3.UploadPartOutput, error)
	CompleteMultipartUpload(context.Context, *s3.CompleteMultipartUploadInput, ...func(*s3.Options)) (
		*s3.CompleteMultipartUploadOutput, error)
	AbortMultipartUpload(context.Context, *s3.AbortMultipartUploadInput, ...func(*s3.Options)) (
		*s3.AbortMultipartUploadOutput, error)
	PutObjectTagging(context.Context, *s3.PutObjectTaggingInput, ...func(*s3.Options)) (
		*s3.PutObjectTaggingOutput, error)
	DeleteObject(context.Context, *s3.DeleteObjectInput, ...func(*s3.Options)) (*s3.DeleteObjectOutput, error)
	HeadBucket(context.Context, *s3.HeadBucketInput, ...func(*s3.Options)) (*s3.HeadBucketOutput, error)
}

// s3Client is the client of one S3 storage.
type s3Client struct {
	st     *store.Store // the hashing writer and the reads
	api    s3API
	bucket string
	prefix string // with a trailing slash; empty for none
}

func (c *s3Client) key(name string) string { return c.prefix + name }

// client is the client of an S3 storage, made on first use. The credentials file is read for each request.
func (l *Locations) client(to config.Storage) (*s3Client, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if c, ok := l.clients[to]; ok {
		return c, nil
	}
	if l.CredentialsDir == "" {
		// The SDK's own sources of credentials, such as the pod's identity, are never used.
		return nil, unavailable(errors.New("storage.credentials_dir is not set"))
	}
	u, err := config.ParseS3URL(to.URL)
	if err != nil {
		return nil, unavailable(fmt.Errorf("the storage's url: %w", err))
	}
	st, err := store.Open(u, filepath.Join(l.CredentialsDir, to.Credentials))
	if err != nil {
		return nil, unavailable(fmt.Errorf("the storage's %w", err))
	}
	api, bucket, prefix := st.API("")
	c := &s3Client{st: st, api: api, bucket: bucket, prefix: prefix}
	l.clients[to] = c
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

// refused is err as the reason of a change the store was asked to make: an answer that refuses it is record_failed,
// and anything else, such as no answer at all, is storage_unavailable.
func refused(err error) *Error {
	if status(err) == 0 || transient(err) {
		return unavailable(err)
	}
	return fail(ReasonRecordFailed, err)
}

// partSize is the size of every part but the last of an upload of size bytes: 16 MiB, or more when that would need
// more than S3's 10,000 parts, in whole MiB. It is a function of the size, so a retry makes the same parts.
func partSize(size int64) int64 {
	need := (size + maxParts - 1) / maxParts
	need = (need + mib - 1) / mib * mib
	return max(minPart, need)
}

func b64(sum []byte) string { return base64.StdEncoding.EncodeToString(sum) }

// Store writes an upload to a tag location, under its name or, when that is taken, its name with the scan id added,
// with no tag, and never over an object. It hashes as it goes, as store.Put does; more than max bytes is
// store.ErrTooLarge. A failed body leaves no object.
func (l *Locations) Store(ctx context.Context, loc config.Location, name, scanID string, body io.Reader, max int64) (
	At, store.Hashes, error) {
	none := func(err error) (At, store.Hashes, error) { return At{}, store.Hashes{}, err }
	if loc.Store == nil {
		return none(unavailable(fmt.Errorf("location %s has no store", loc.Name)))
	}
	candidates, err := names(name, scanID)
	if err != nil {
		return none(err)
	}
	c, err := l.client(*loc.Store)
	if err != nil {
		return none(err)
	}
	for _, name := range candidates {
		key := c.key(name)
		_, err := c.api.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &c.bucket, Key: &key})
		switch {
		case err == nil:
			continue
		case !notFound(err):
			return none(unavailable(err))
		}
		h, etag, version, err := c.st.PutNew(ctx, name, body, max)
		switch {
		case errors.Is(err, store.ErrExists): // the body is used up: no other name can be tried
			return none(ErrTargetExists)
		case errors.Is(err, store.ErrTooLarge):
			return none(err)
		case err != nil:
			return none(unavailable(err))
		}
		return At{URL: loc.Store.URL, Credentials: loc.Store.Credentials, Name: name, ETag: etag, VersionID: version},
			h, nil
	}
	return none(ErrTargetExists)
}

// s3Reader reads one object while it has the ETag it was stored with.
type s3Reader struct {
	l    *Locations
	at   At
	size int64
}

// Reader reads the upload at at, of size bytes. An object that is gone or changed is ErrGone.
func (l *Locations) Reader(at At, size int64) Reader { return s3Reader{l: l, at: at, size: size} }

func (r s3Reader) Size() int64 { return r.size }

func (r s3Reader) Open(ctx context.Context) (io.ReadCloser, error) {
	c, err := r.l.client(r.at.storage())
	if err != nil {
		return nil, err
	}
	return read(c.st.IfMatch(r.at.ETag).Get(ctx, r.at.Name))
}

func (r s3Reader) OpenRange(ctx context.Context, off, n int64) (io.ReadCloser, error) {
	c, err := r.l.client(r.at.storage())
	if err != nil {
		return nil, err
	}
	return read(c.st.IfMatch(r.at.ETag).GetRange(ctx, r.at.Name, off, n))
}

func read(body io.ReadCloser, err error) (io.ReadCloser, error) {
	switch {
	case err == nil:
		return body, nil
	case errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrChanged):
		return nil, fmt.Errorf("%w: %w", ErrGone, err)
	}
	return nil, unavailable(err)
}

func (a At) storage() config.Storage {
	return config.Storage{URL: a.URL, Credentials: a.Credentials, Path: a.Path}
}

func (a At) version() *string {
	if a.VersionID == "" {
		return nil
	}
	return &a.VersionID
}

// check is that the object at at, at its version on a versioned bucket, is still the one that was stored.
func (c *s3Client) check(ctx context.Context, at At) error {
	key := c.key(at.Name)
	head, err := c.api.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &c.bucket, Key: &key, VersionId: at.version()})
	switch {
	case notFound(err):
		return ErrGone
	case err != nil:
		return unavailable(err)
	case aws.ToString(head.ETag) != at.ETag:
		return fail(ReasonOriginChanged, errors.New("the object has changed"))
	}
	return nil
}

// Tag sets the four chitonscan: tags of the upload at at, against its version on a versioned bucket. A changed or
// missing object is origin_changed, and is left; a refused tagging is record_failed.
func (l *Locations) Tag(ctx context.Context, at At, t Tags) error {
	c, err := l.client(at.storage())
	if err != nil {
		return err
	}
	if err := c.check(ctx, at); errors.Is(err, ErrGone) {
		return fail(ReasonOriginChanged, errors.New("the object is gone"))
	} else if err != nil {
		return err
	}
	key := c.key(at.Name)
	var set []types.Tag
	for _, kv := range [][2]string{{"outcome", t.Outcome}, {"scan", t.ScanID}, {"sha256", t.SHA256},
		{"signatures", t.Signatures}} {
		set = append(set, types.Tag{Key: aws.String(tagPrefix + kv[0]), Value: aws.String(kv[1])})
	}
	_, err = c.api.PutObjectTagging(ctx, &s3.PutObjectTaggingInput{Bucket: &c.bucket, Key: &key,
		VersionId: at.version(), Tagging: &types.Tagging{TagSet: set}})
	switch {
	case err == nil:
		return nil
	case notFound(err):
		return fail(ReasonOriginChanged, errors.New("the object is gone"))
	}
	return refused(err)
}

// Delete removes the upload at at, by its version on a versioned bucket. One already gone is deleted; a changed one
// is origin_changed, and is left.
func (l *Locations) Delete(ctx context.Context, at At) error {
	if at.Path != "" {
		return deleteVolume(at)
	}
	c, err := l.client(at.storage())
	if err != nil {
		return err
	}
	if err := c.check(ctx, at); errors.Is(err, ErrGone) {
		return nil
	} else if err != nil {
		return err
	}
	key := c.key(at.Name)
	_, err = c.api.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &c.bucket, Key: &key, VersionId: at.version()})
	if err != nil && !notFound(err) {
		return refused(err)
	}
	return nil
}

// Move writes the working copy to the destination, under name and, when that holds something else, under the name with
// the scan id added, verified against h and never over anything. What this write would give, already there, is an
// earlier attempt that got there, and is done.
func (l *Locations) Move(ctx context.Context, src Source, to config.Storage, name, scanID string, h Hashes) (At,
	error) {
	candidates, err := names(name, scanID)
	if err != nil {
		return At{}, unavailable(err)
	}
	if to.Path != "" {
		return moveVolume(ctx, src, to, candidates, h)
	}
	return l.moveS3(ctx, src, to, candidates, h)
}

func (l *Locations) moveS3(ctx context.Context, src Source, to config.Storage, candidates []string, h Hashes) (At,
	error) {
	sum, err := hex.DecodeString(h.SHA256)
	if err != nil || len(sum) != sha256.Size {
		return At{}, fail(ReasonVerifyFailed, errors.New("the scan has no SHA-256 to verify against"))
	}
	c, err := l.client(to)
	if err != nil {
		return At{}, err
	}
	for _, name := range candidates {
		key := c.key(name)
		at := At{URL: to.URL, Credentials: to.Credentials, Name: name}
		done := func() (bool, error) {
			state, etag, version, err := c.earlierAttempt(ctx, src, key, sum, h.Size)
			at.ETag, at.VersionID = etag, version
			return state == there, err
		}
		state, etag, version, err := c.earlierAttempt(ctx, src, key, sum, h.Size)
		switch {
		case err != nil:
			return At{}, err
		case state == there:
			at.ETag, at.VersionID = etag, version
			return at, nil
		case state == taken:
			continue
		}
		etag, version, err = c.write(ctx, src, key, sum, h.Size)
		var e *Error
		switch {
		case err == nil:
			at.ETag, at.VersionID = etag, version
			return at, nil
		case preconditionFailed(err):
			// An object appeared meanwhile: judged as the HeadObject was.
			if ok, err := done(); ok || err != nil {
				return at, err
			}
			continue
		case errors.As(err, &e):
			return At{}, err
		case badDigest(err):
			return At{}, fail(ReasonVerifyFailed, err)
		}
		return At{}, unavailable(err)
	}
	return At{}, fail(ReasonVerifyFailed, errors.New("other objects are at the destination"))
}

// write puts the working copy at key, with If-None-Match, and without it where the store rejects the header: the
// HeadObject is then the only guard.
func (c *s3Client) write(ctx context.Context, src Source, key string, sum []byte, size int64) (etag, version string,
	err error) {
	per := partSize(size)
	put := func(once bool) (string, string, error) {
		if size <= per {
			return c.putOne(ctx, src, key, sum, size, once)
		}
		return c.putParts(ctx, src, key, sum, size, per, once)
	}
	etag, version, err = put(true)
	if notImplemented(err) {
		etag, version, err = put(false)
	}
	return etag, version, err
}

// What is at a destination.
const (
	free  = iota // nothing
	there        // what this write would give: an earlier attempt
	taken        // something else
)

// earlierAttempt looks at the destination: there when an object with the size and checksum this write would give is
// there, with its ETag and version.
func (c *s3Client) earlierAttempt(ctx context.Context, src Source, key string, sum []byte, size int64) (state int,
	etag, version string, err error) {
	head, err := c.api.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &c.bucket, Key: &key,
		ChecksumMode: types.ChecksumModeEnabled})
	switch {
	case notFound(err):
		return free, "", "", nil
	case err != nil:
		return taken, "", "", unavailable(err)
	case aws.ToInt64(head.ContentLength) != size:
		return taken, "", "", nil
	}
	want := b64(sum)
	if size > partSize(size) { // the checksum S3 gives a multipart object combines its parts'
		if want, err = combined(ctx, src, size); err != nil {
			return taken, "", "", err
		}
	}
	if aws.ToString(head.ChecksumSHA256) != want {
		return taken, "", "", nil
	}
	return there, aws.ToString(head.ETag), aws.ToString(head.VersionId), nil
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
func (c *s3Client) putOne(ctx context.Context, src Source, key string, sum []byte, size int64, once bool) (
	etag, version string, err error) {
	body, err := src(ctx)
	if err != nil {
		return "", "", unavailable(err)
	}
	defer func() { _ = body.Close() }()
	buf, err := io.ReadAll(io.LimitReader(body, size+1))
	if err != nil {
		return "", "", unavailable(err)
	}
	if int64(len(buf)) != size {
		return "", "", fail(ReasonVerifyFailed, fmt.Errorf("the working copy is %d bytes, not %d", len(buf), size))
	}
	in := &s3.PutObjectInput{Bucket: &c.bucket, Key: &key, Body: bytes.NewReader(buf),
		ContentLength: aws.Int64(size), ChecksumSHA256: aws.String(b64(sum))}
	if once {
		in.IfNoneMatch = aws.String("*")
	}
	out, err := c.api.PutObject(ctx, in)
	if err != nil {
		return "", "", err
	}
	return aws.ToString(out.ETag), aws.ToString(out.VersionId), nil
}

// putParts writes a larger object as a multipart upload. S3's checksum of such an object combines its parts', so the
// check is made here: each part carries its own SHA-256 for the store to check, and the upload is completed only when
// the hash of everything sent is the scan's.
func (c *s3Client) putParts(ctx context.Context, src Source, key string, sum []byte, size, per int64, once bool) (
	etag, version string, err error) {
	body, err := src(ctx)
	if err != nil {
		return "", "", unavailable(err)
	}
	defer func() { _ = body.Close() }()
	up, err := c.api.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{Bucket: &c.bucket, Key: &key,
		ChecksumAlgorithm: types.ChecksumAlgorithmSha256})
	if err != nil {
		return "", "", err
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
			return "", "", unavailable(err)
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
			return "", "", uerr
		}
		done = append(done, types.CompletedPart{ETag: out.ETag, PartNumber: aws.Int32(num),
			ChecksumSHA256: aws.String(b64(part[:]))})
		if n < len(buf) {
			break
		}
	}
	if total != size || !bytes.Equal(whole.Sum(nil), sum) {
		abort()
		return "", "", fail(ReasonVerifyFailed, errors.New("what was sent is not what the scan recorded"))
	}
	in := &s3.CompleteMultipartUploadInput{Bucket: &c.bucket, Key: &key, UploadId: up.UploadId,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: done}}
	if once {
		in.IfNoneMatch = aws.String("*")
	}
	out, err := c.api.CompleteMultipartUpload(ctx, in)
	if err != nil {
		abort()
		return "", "", err
	}
	return aws.ToString(out.ETag), aws.ToString(out.VersionId), nil
}

// probeS3 is whether the bucket answers, with the credentials in the storage's file.
func (l *Locations) probeS3(ctx context.Context, to config.Storage) bool {
	c, err := l.client(to)
	if err != nil {
		return false
	}
	_, err = c.api.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: &c.bucket})
	return err == nil
}

// Probe says which locations are up: of their volumes when volumes is true, and otherwise of their S3 storages, each
// prober asking about what it can see. A location with no storage of that kind is not in the answer. An S3 storage is
// up when its credentials file can be read and its bucket answers; a volume when its directory is there.
func (l *Locations) Probe(ctx context.Context, volumes bool) map[string]bool {
	out := map[string]bool{}
	for name, loc := range l.Config().Locations {
		for _, s := range []*config.Storage{loc.Store, loc.Clean.To, loc.PUA.To, loc.Infected.To, loc.Unsure.To} {
			if s == nil || (s.Path != "") != volumes {
				continue
			}
			up, seen := out[name]
			if !seen {
				up = true
			}
			if volumes {
				out[name] = up && probeVolume(*s)
			} else {
				out[name] = up && l.probeS3(ctx, *s)
			}
		}
	}
	return out
}
