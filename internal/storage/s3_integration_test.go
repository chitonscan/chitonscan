//go:build integration

package storage

import (
	"bytes"
	"context"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
)

func TestDeliverS3(t *testing.T) {
	e := newEnv(t, true)
	ctx := t.Context()
	loc := e.loc("s3")
	small := pattern(1<<20, 1)

	if err := e.l.Deliver(ctx, source(small), loc, "a/small.bin", hashesOf(small)); err != nil {
		t.Fatal(err)
	}
	if got, err := e.get("pre/a/small.bin"); err != nil || !bytes.Equal(got, small) {
		t.Fatalf("object: %v", err)
	}
	// The same bytes again: an earlier attempt that got there.
	if err := e.l.Deliver(ctx, source(small), loc, "a/small.bin", hashesOf(small)); err != nil {
		t.Errorf("identical object: %v", err)
	}
	// Other bytes of the same size at the same name.
	other := pattern(1<<20, 9)
	if err := e.l.Deliver(ctx, source(other), loc, "a/small.bin", hashesOf(other)); reason(err) != ReasonTargetExists {
		t.Errorf("a different object: %v", err)
	}
	if got, _ := e.get("pre/a/small.bin"); !bytes.Equal(got, small) {
		t.Error("an existing object was replaced")
	}
	// A source that is not what the scan recorded is refused by the store, and leaves nothing.
	if err := e.l.Deliver(ctx, source(other), loc, "bad.bin", hashesOf(small)); reason(err) != ReasonVerifyFailed {
		t.Errorf("wrong bytes: %v", err)
	}
	if _, err := e.get("pre/bad.bin"); err == nil {
		t.Error("an object was left after a failed verification")
	}
}

func TestDeliverS3Multipart(t *testing.T) {
	e := newEnv(t, true)
	ctx := t.Context()
	loc := e.loc("s3")
	big := pattern(2*minPart+12345, 3) // three parts

	if err := e.l.Deliver(ctx, source(big), loc, "big.bin", hashesOf(big)); err != nil {
		t.Fatal(err)
	}
	if got, err := e.get("pre/big.bin"); err != nil || !bytes.Equal(got, big) {
		t.Fatalf("object: %v", err)
	}
	// Our own earlier attempt: its combined checksum is the one this write would give.
	if err := e.l.Deliver(ctx, source(big), loc, "big.bin", hashesOf(big)); err != nil {
		t.Errorf("identical multipart object: %v", err)
	}
	// Same size, other bytes.
	other := pattern(len(big), 7)
	if err := e.l.Deliver(ctx, source(other), loc, "big.bin", hashesOf(other)); reason(err) != ReasonTargetExists {
		t.Errorf("a different object: %v", err)
	}
	// What is sent is not what the scan recorded: aborted, with no final object and no upload left.
	if err := e.l.Deliver(ctx, source(other), loc, "wrong.bin", hashesOf(big)); reason(err) != ReasonVerifyFailed {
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

func TestDeliverS3ObjectWrittenElsewhere(t *testing.T) {
	e := newEnv(t, true)
	big := pattern(minPart+10, 5)
	key := "pre/other.bin"
	if _, err := e.raw.PutObject(t.Context(), &s3.PutObjectInput{Bucket: &e.bucket, Key: &key, Body: bytes.NewReader(big)}); err != nil {
		t.Fatal(err)
	}
	if err := e.l.Deliver(t.Context(), source(big), e.loc("s3"), "other.bin", hashesOf(big)); reason(err) != ReasonTargetExists {
		t.Errorf("an object written another way: %v", err)
	}
}

func TestMultipartCompleteIsConditional(t *testing.T) {
	e := newEnv(t, true)
	ctx := t.Context()
	big := pattern(minPart+10, 5)
	h := hashesOf(big)
	sum := mustHex(t, h.SHA256)
	key := e.s3.key("race.bin")
	// An object appears at the destination after the HeadObject has found none.
	if _, err := e.raw.PutObject(ctx, &s3.PutObjectInput{Bucket: &e.bucket, Key: &key, Body: bytes.NewReader([]byte("x"))}); err != nil {
		t.Fatal(err)
	}
	err := e.s3.putParts(ctx, source(big), key, sum, h.Size, partSize(h.Size), true)
	if !preconditionFailed(err) { // the compose store, SeaweedFS, enforces If-None-Match on CompleteMultipartUpload
		t.Fatalf("not refused as a precondition failure: %v", err)
	}
	if got, _ := e.get("pre/race.bin"); string(got) != "x" {
		t.Error("the existing object was replaced")
	}
}

// The same for an object that fits in one part.
func TestPutOneIsConditional(t *testing.T) {
	e := newEnv(t, true)
	ctx := t.Context()
	small := pattern(1000, 4)
	key := e.s3.key("race1.bin")
	if _, err := e.raw.PutObject(ctx, &s3.PutObjectInput{Bucket: &e.bucket, Key: &key, Body: bytes.NewReader([]byte("x"))}); err != nil {
		t.Fatal(err)
	}
	h := hashesOf(small)
	err := e.s3.putOne(ctx, source(small), key, mustHex(t, h.SHA256), h.Size, true)
	if !preconditionFailed(err) {
		t.Fatalf("not refused as a precondition failure: %v", err)
	}
	if got, _ := e.get("pre/race1.bin"); string(got) != "x" {
		t.Error("the existing object was replaced")
	}
}

func TestDeliverS3StoreRejectsCondition(t *testing.T) {
	e := newEnv(t, true)
	e.s3.api = noCondition{e.s3.api}
	small := pattern(1000, 2)
	if err := e.l.Deliver(t.Context(), source(small), e.loc("s3"), "nc.bin", hashesOf(small)); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.get("pre/nc.bin"); !bytes.Equal(got, small) {
		t.Error("not written")
	}
}

type noCondition struct{ s3API }

func (n noCondition) PutObject(ctx context.Context, in *s3.PutObjectInput, o ...func(*s3.Options)) (*s3.PutObjectOutput, error) {
	if in.IfNoneMatch != nil {
		return nil, &smithy.GenericAPIError{Code: "NotImplemented", Message: "no conditional writes"}
	}
	return n.s3API.PutObject(ctx, in, o...)
}

func TestOpenInPlace(t *testing.T) {
	e := newEnv(t, true)
	e.versioned()
	ctx := t.Context()
	loc := e.loc("s3")
	first := pattern(100_000, 1)
	e.put("pre/ref.bin", first)

	r, o, err := e.l.Open(ctx, loc, "ref.bin")
	if err != nil {
		t.Fatal(err)
	}
	if !o.InPlace() || o.Size != int64(len(first)) {
		t.Fatalf("origin: %+v", o)
	}
	e.put("pre/ref.bin", pattern(100_000, 2)) // overwritten during the scan

	if got := readAll(t)(r.Open(ctx)); !bytes.Equal(got, first) {
		t.Error("the read followed the overwrite")
	}
	if got := readAll(t)(r.OpenRange(ctx, 10, 20)); !bytes.Equal(got, first[10:30]) {
		t.Error("a ranged read followed the overwrite")
	}
	// Another worker reads the same version from the origin.
	p, err := e.l.Pinned(loc, "ref.bin", o)
	if err != nil {
		t.Fatal(err)
	}
	if got := readAll(t)(p.OpenRange(ctx, 0, 100)); !bytes.Equal(got, first[:100]) {
		t.Error("the pinned reader did not read the version")
	}
}

func TestOpenUnversioned(t *testing.T) {
	e := newEnv(t, true)
	loc := e.loc("s3")
	e.put("pre/ref.bin", pattern(5000, 1))
	r, o, err := e.l.Open(t.Context(), loc, "ref.bin")
	if err != nil {
		t.Fatal(err)
	}
	if o.InPlace() || o.ETag == "" {
		t.Fatalf("origin: %+v", o)
	}
	if got := readAll(t)(r.Open(t.Context())); len(got) != 5000 {
		t.Error("read")
	}
	e.put("pre/ref.bin", pattern(5000, 2))
	if _, err := r.Open(t.Context()); !errorsIs(err, ErrGone) {
		t.Errorf("a changed object was read: %v", err)
	}
	if _, _, err := e.l.Open(t.Context(), loc, "missing.bin"); !errorsIs(err, ErrGone) {
		t.Errorf("a missing object: %v", err)
	}
}

func TestVersionedIsRememberedForAnHour(t *testing.T) {
	e := newEnv(t, true)
	loc := e.loc("s3")
	if v, err := e.l.Versioned(t.Context(), loc); err != nil || v {
		t.Fatalf("a new bucket: %v %v", v, err)
	}
	e.versioned()
	if v, _ := e.l.Versioned(t.Context(), loc); v {
		t.Error("the answer was not remembered")
	}
	now := e.l.Now()
	e.l.Now = func() time.Time { return now.Add(61 * time.Minute) }
	if v, _ := e.l.Versioned(t.Context(), loc); !v {
		t.Error("the answer was not asked again after an hour")
	}
}

func TestRecordTags(t *testing.T) {
	e := newEnv(t, true)
	e.versioned()
	ctx := t.Context()
	loc := e.loc("s3")
	version := e.put("pre/ref.bin", []byte("data"))
	_, err := e.raw.PutObjectTagging(ctx, &s3.PutObjectTaggingInput{Bucket: &e.bucket, Key: aws.String("pre/ref.bin"),
		VersionId: &version, Tagging: &types.Tagging{TagSet: []types.Tag{
			{Key: aws.String("team"), Value: aws.String("blue")}, {Key: aws.String("chitonscan:outcome"), Value: aws.String("old")}}}})
	if err != nil {
		t.Fatal(err)
	}
	o := Origin{VersionID: version, Size: 4}
	out := Outcome{Result: "infected", ScanID: "s1", Signatures: "Eicar-Test-Signature", SHA256: "ab"}
	if err := e.l.Record(ctx, loc, "ref.bin", o, out); err != nil {
		t.Fatal(err)
	}
	got := e.tags("pre/ref.bin", version)
	want := map[string]string{"team": "blue", "chitonscan:outcome": "infected", "chitonscan:scan": "s1",
		"chitonscan:signatures": "Eicar-Test-Signature", "chitonscan:sha256": "ab"}
	if len(got) != len(want) {
		t.Fatalf("tags: %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	// The recording is against the version scanned: a newer one is not tagged.
	e.put("pre/ref.bin", []byte("newer"))
	if err := e.l.Record(ctx, loc, "ref.bin", o, out); err != nil {
		t.Fatal(err)
	}
	if latest := e.tags("pre/ref.bin", ""); len(latest) != 0 {
		t.Errorf("the newer version was tagged: %v", latest)
	}
}

// An unsure result is tagged, and a signatures value cut at a whole signature, ending in the count, is accepted.
func TestRecordTagsUnsureAndCutSignatures(t *testing.T) {
	e := newEnv(t, true)
	e.versioned()
	loc := e.loc("s3")
	version := e.put("pre/ref.bin", []byte("data"))
	cut := strings.Repeat("Win.Trojan.Sample-0000 ", 10) + "+12 more"
	out := Outcome{Result: "unsure", ScanID: "s1", Signatures: cut, SHA256: "ab"}
	if err := e.l.Record(t.Context(), loc, "ref.bin", Origin{VersionID: version, Size: 4}, out); err != nil {
		t.Fatal(err)
	}
	got := e.tags("pre/ref.bin", version)
	if got["chitonscan:outcome"] != "unsure" || got["chitonscan:signatures"] != cut {
		t.Errorf("tags: %v", got)
	}
}

func TestRecordTagLimits(t *testing.T) {
	e := newEnv(t, true)
	e.versioned()
	ctx := t.Context()
	loc := e.loc("s3")
	version := e.put("pre/ref.bin", []byte("data"))
	o := Origin{VersionID: version, Size: 4}
	// A value beyond 256 characters.
	long := Outcome{Result: "infected", ScanID: "s", Signatures: strings.Repeat("x", 257), SHA256: "ab"}
	if err := e.l.Record(ctx, loc, "ref.bin", o, long); reason(err) != ReasonRecordFailed {
		t.Errorf("a long value: %v", err)
	}
	// The 11th tag.
	var set []types.Tag
	for i := range 7 {
		set = append(set, types.Tag{Key: aws.String("k" + string(rune('a'+i))), Value: aws.String("v")})
	}
	if _, err := e.raw.PutObjectTagging(ctx, &s3.PutObjectTaggingInput{Bucket: &e.bucket, Key: aws.String("pre/ref.bin"),
		VersionId: &version, Tagging: &types.Tagging{TagSet: set}}); err != nil {
		t.Fatal(err)
	}
	if err := e.l.Record(ctx, loc, "ref.bin", o, Outcome{Result: "clean", ScanID: "s", SHA256: "ab"}); reason(err) != ReasonRecordFailed {
		t.Errorf("7 + 4 tags: %v", err)
	}
	if got := e.tags("pre/ref.bin", version); len(got) != 7 {
		t.Errorf("a refused recording changed the tags: %v", got)
	}
}

func TestRecordTagsUnversionedChanged(t *testing.T) {
	e := newEnv(t, true)
	loc := e.loc("s3")
	e.put("pre/ref.bin", []byte("data"))
	_, o, err := e.l.Open(t.Context(), loc, "ref.bin")
	if err != nil {
		t.Fatal(err)
	}
	e.put("pre/ref.bin", []byte("other"))
	if err := e.l.Record(t.Context(), loc, "ref.bin", o, Outcome{Result: "clean"}); reason(err) != ReasonOriginChanged {
		t.Errorf("a changed object: %v", err)
	}
	if got := e.tags("pre/ref.bin", ""); len(got) != 0 {
		t.Errorf("tagged: %v", got)
	}
}

func TestProbe(t *testing.T) {
	e := newEnv(t, true)
	got := e.l.Probe(t.Context())
	if !got["s3"] || !got["vol"] {
		t.Fatalf("probe: %v", got)
	}
	if err := os.Remove(filepath.Join(e.dir, "pua")); err != nil {
		t.Fatal(err)
	}
	loc := e.cfg.Locations["s3"]
	loc.URL = strings.Replace(loc.URL, e.bucket, "no-such-bucket-"+e.bucket, 1)
	e.cfg.Locations["s3"] = loc
	got = e.l.Probe(t.Context())
	if got["s3"] || got["vol"] {
		t.Errorf("a location that is not there answered: %v", got)
	}
}

func TestReloadChangesCredentials(t *testing.T) {
	e := newEnv(t, true)
	data := []byte("x")
	if err := e.l.Deliver(t.Context(), source(data), e.loc("s3"), "one", hashesOf(data)); err != nil {
		t.Fatal(err)
	}
	loc := e.cfg.Locations["s3"]
	loc.Credentials = []byte(`{"accessKey":"chitonscan","secretKey":"wrong"}`)
	e.cfg.Locations["s3"] = loc
	if err := e.l.Deliver(t.Context(), source(data), loc, "two", hashesOf(data)); !Retryable(err) {
		t.Errorf("the old credentials were still used: %v", err)
	}
	loc.Credentials = []byte(testCreds)
	e.cfg.Locations["s3"] = loc
	if err := e.l.Deliver(t.Context(), source(data), loc, "two", hashesOf(data)); err != nil {
		t.Errorf("the restored credentials: %v", err)
	}
}

func TestNoCredentialsNoDefaults(t *testing.T) {
	e := newEnv(t, true)
	loc := e.loc("s3")
	loc.Credentials = nil
	data := []byte("x")
	t.Setenv("AWS_ACCESS_KEY_ID", "chitonscan")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "chitonscan-test-secret")
	if err := e.l.Deliver(t.Context(), source(data), loc, "x", hashesOf(data)); !Retryable(err) {
		t.Errorf("a location without credentials: %v", err)
	}
}

func (e *env) put(key string, b []byte) string {
	e.t.Helper()
	out, err := e.raw.PutObject(e.t.Context(), &s3.PutObjectInput{Bucket: &e.bucket, Key: aws.String(key), Body: bytes.NewReader(b)})
	if err != nil {
		e.t.Fatal(err)
	}
	return aws.ToString(out.VersionId)
}

func (e *env) tags(key, version string) map[string]string {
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

func (e *env) versioned() {
	e.t.Helper()
	_, err := e.raw.PutBucketVersioning(e.t.Context(), &s3.PutBucketVersioningInput{Bucket: &e.bucket,
		VersioningConfiguration: &types.VersioningConfiguration{Status: types.BucketVersioningStatusEnabled}})
	if err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) get(key string) ([]byte, error) {
	out, err := e.s3.api.GetObject(e.t.Context(), &s3.GetObjectInput{Bucket: &e.bucket, Key: aws.String(key)})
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
