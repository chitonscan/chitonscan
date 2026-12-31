// Package storage is the storage locations: which of them a caller is offered, writing an upload to a tag location and
// reading, tagging and deleting it there, moving an upload by its result, and probing each.
//
// The working bucket is not here: it is store's. A location's storage is an S3 bucket, with the keys in a file of
// storage.credentials_dir, or a directory of a mounted volume. Volumes are reached only through os.Root, so nothing
// outside the directory can be touched, by ".." or by a symbolic link.
package storage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/chitonscan/chitonscan/internal/config"
)

// Reasons a placement fails, the system design's names.
const (
	ReasonOriginChanged      = "origin_changed"
	ReasonStorageUnavailable = "storage_unavailable"
	ReasonVerifyFailed       = "verify_failed"
	ReasonRecordFailed       = "record_failed"
)

// Limits on a path (system design: Request checks).
const (
	maxSegment = 255
	maxPath    = 1024
)

// Errors a caller tells apart.
var (
	// ErrNotOffered is a location that does not exist or is not offered to the caller (403 storage_not_offered).
	ErrNotOffered = errors.New("storage: location not offered")
	// ErrBadPath is a name that is not allowed.
	ErrBadPath = errors.New("storage: bad path")
	// ErrTargetExists is an upload whose name, with and without the scan id, is taken (409 target_exists).
	ErrTargetExists = errors.New("storage: the name is taken")
	// ErrGone is a kept upload that is not there, or is no longer the one that was stored.
	ErrGone = errors.New("storage: the object is gone")
)

// Error is a failure with one of the system design's reasons.
type Error struct {
	Reason string
	Err    error
}

func (e *Error) Error() string { return e.Reason + ": " + e.Err.Error() }
func (e *Error) Unwrap() error { return e.Err }

func fail(reason string, err error) *Error { return &Error{Reason: reason, Err: err} }

func unavailable(err error) *Error { return fail(ReasonStorageUnavailable, err) }

// ReasonOf is the reason of err, if it is an *Error.
func ReasonOf(err error) (string, bool) {
	var e *Error
	if errors.As(err, &e) {
		return e.Reason, true
	}
	return "", false
}

// Retryable is whether err is one that may pass: only storage_unavailable is retried.
func Retryable(err error) bool {
	r, ok := ReasonOf(err)
	return ok && r == ReasonStorageUnavailable
}

// Subject is who a location is offered to: a user's username and the ids of the groups in which they can submit, or a
// group token's group. The caller reads it from identity.
type Subject struct {
	Username string
	GroupIDs []string
}

// At is a kept upload's address, the column scans.stored_at. An upload is found by its At, never by the location's
// present settings.
type At struct {
	URL         string `json:"url,omitempty"`         // S3, in the form of s3.url
	Credentials string `json:"credentials,omitempty"` // S3
	Path        string `json:"path,omitempty"`        // volume
	Name        string `json:"name"`                  // the name it is kept under
	ETag        string `json:"etag,omitempty"`        // S3
	VersionID   string `json:"versionId,omitempty"`   // S3, on a versioned bucket
}

// Hashes are what a move verifies against: the scan's recorded SHA-256 (hex) and size.
type Hashes struct {
	SHA256 string
	Size   int64
}

// Source opens the working copy, from its first byte, each time it is called.
type Source func(ctx context.Context) (io.ReadCloser, error)

// Reader reads one kept upload, whole or in ranges; it satisfies pipeline.Reader.
type Reader interface {
	Open(ctx context.Context) (io.ReadCloser, error)
	OpenRange(ctx context.Context, off, n int64) (io.ReadCloser, error)
	Size() int64
}

// Deps is what New needs.
type Deps struct {
	Config func() *config.Snapshot
	// CredentialsDir is storage.credentials_dir; empty when it is not set, and then no S3 storage can be reached.
	CredentialsDir string
	Log            *slog.Logger
}

// Locations is the storage locations, as the current configuration has them. Clients are made on first use.
type Locations struct {
	Deps
	mu      sync.Mutex
	clients map[config.Storage]*s3Client
}

// New returns Locations.
func New(d Deps) *Locations {
	if d.Log == nil {
		d.Log = slog.New(slog.DiscardHandler)
	}
	return &Locations{Deps: d, clients: map[config.Storage]*s3Client{}}
}

// Offered is the locations offered to s, by name: a user's own, and those of the groups given.
func (l *Locations) Offered(s Subject) []config.Location {
	var out []config.Location
	for _, loc := range l.Config().Locations {
		if offered(loc, s) {
			out = append(out, loc)
		}
	}
	slices.SortFunc(out, func(a, b config.Location) int { return strings.Compare(a.Name, b.Name) })
	return out
}

func offered(loc config.Location, s Subject) bool {
	return s.Username != "" && loc.User == s.Username || loc.Group != "" && slices.Contains(s.GroupIDs, loc.Group)
}

// Check is what ingress runs at admission: the location exists and is offered to s, and the upload's name, when it has
// one, is allowed.
func (l *Locations) Check(location, name string, s Subject) (config.Location, error) {
	loc, ok := l.Config().Locations[location]
	if !ok || !offered(loc, s) {
		return config.Location{}, ErrNotOffered
	}
	if name == "" {
		return loc, nil // kept under the scan id
	}
	return loc, ValidPath(name)
}

// ValidPath is the rule for a name, checked on the string before anything is opened: relative, no empty or ".."
// segment (a "." one is refused too, since it names nothing), no control character, at most 255 bytes a segment and
// 1,024 in all.
func ValidPath(p string) error {
	bad := func(why string) error { return fmt.Errorf("%w: %s", ErrBadPath, why) }
	switch {
	case p == "":
		return bad("empty")
	case len(p) > maxPath:
		return bad("longer than 1,024 bytes")
	case !utf8.ValidString(p):
		return bad("not UTF-8")
	case strings.HasPrefix(p, "/"):
		return bad("absolute")
	case strings.ContainsFunc(p, unicode.IsControl):
		return bad("control character")
	}
	for seg := range strings.SplitSeq(p, "/") {
		switch {
		case seg == "" || seg == "." || seg == "..":
			return bad("empty or dot segment")
		case len(seg) > maxSegment:
			return bad("a segment is longer than 255 bytes")
		}
	}
	return nil
}

// withID is name with the scan id before its extension, or appended where it has none or is only one.
func withID(name, scanID string) string {
	ext := path.Ext(name)
	if ext == path.Base(name) {
		ext = ""
	}
	return strings.TrimSuffix(name, ext) + "-" + scanID + ext
}

// names are those an upload may be kept under, in order: its own, or the scan id when it has none, and that with the
// scan id added.
func names(name, scanID string) ([]string, error) {
	if name == "" {
		name = scanID
	}
	if err := ValidPath(name); err != nil {
		return nil, err
	}
	return []string{name, withID(name, scanID)}, nil
}

// Open reads a kept upload from its first byte, at a location of either kind. One that is gone or has changed is
// ErrGone.
func (l *Locations) Open(ctx context.Context, at At, size int64) (io.ReadCloser, error) {
	if at.Path == "" {
		return l.Reader(at, size).Open(ctx)
	}
	return openFile(at)
}

// Unchanged is nil when the file at at may be removed as the one h describes: it still is, or it is gone. A volume's
// file that is another is origin_changed. An object in S3 is checked by Delete itself, against its ETag.
func (l *Locations) Unchanged(_ context.Context, at At, h Hashes) error {
	if at.Path == "" {
		return nil
	}
	return unchangedVolume(at, h)
}

// IsCopy reports whether at is where a move to to, of an upload of that name and scan, would keep it.
func IsCopy(at At, to config.Storage, name, scanID string) bool {
	candidates, err := names(name, scanID)
	return err == nil && at.URL == to.URL && at.Path == to.Path && slices.Contains(candidates, at.Name)
}

// SameFile reports whether two addresses are of one file.
func SameFile(a, b At) bool { return a.URL == b.URL && a.Path == b.Path && a.Name == b.Name }
