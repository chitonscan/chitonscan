// Package storage is the operator's storage locations: which of them a caller is offered, delivering an upload to one,
// reading a referenced artefact from one and recording the outcome there, and probing each. See docs/lld/storage.md in
// chitonscan-design.
//
// The working bucket is not here: it is store's. A location is an S3 bucket or a directory of a volume mounted in every
// worker. Volumes are reached only through os.Root, so nothing outside the location can be touched, by ".." or by a
// symbolic link.
package storage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/chitonscan/chitonscan/internal/config"
)

// Reasons a placement or a recording fails, the system design's names.
const (
	ReasonOriginChanged      = "origin_changed"
	ReasonTargetExists       = "target_exists"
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
	// ErrCapability is a location that does not allow what is asked (422 storage_capability).
	ErrCapability = errors.New("storage: location does not allow this")
	// ErrBadPath is a path or a name that is not allowed.
	ErrBadPath = errors.New("storage: bad path")
	// ErrGone is a referenced object that is not there, is not a regular file, or is no longer the one that was
	// scanned.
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

// Capability is what a request asks a location to allow.
type Capability int

// The capabilities.
const (
	Deliver   Capability = iota // an upload delivered to it
	Reference                   // a reference to an artefact in it
)

// Subject is who a location is offered to: a user by name and by the groups they belong to, or a group token by its
// group. The caller reads it from identity.
type Subject struct {
	Username string
	GroupIDs []string
}

// Hashes are what delivery verifies against: the scan's recorded SHA-256 (hex) and size.
type Hashes struct {
	SHA256 string
	Size   int64
}

// Source opens the working copy, from its first byte, each time it is called.
type Source func(ctx context.Context) (io.ReadCloser, error)

// Reader reads one artefact at the place it was scanned from, whole or in ranges; it satisfies pipeline.Reader.
type Reader interface {
	Open(ctx context.Context) (io.ReadCloser, error)
	OpenRange(ctx context.Context, off, n int64) (io.ReadCloser, error)
	Size() int64
}

// Origin is the object as it was when it was read: what the recording is made against. VersionID is set when the
// object was read in place, from a versioned bucket.
type Origin struct {
	VersionID string `json:"versionId,omitempty"`
	ETag      string `json:"etag,omitempty"`
	Size      int64  `json:"size"`
	ModTime   int64  `json:"modTime,omitempty"` // a volume file's modified time, Unix nanoseconds
	Inode     uint64 `json:"inode,omitempty"`
}

// InPlace is whether the artefact is read from its source, pinned to a version, with no working copy.
func (o Origin) InPlace() bool { return o.VersionID != "" }

// Outcome is what a reference's recording says: the result, and what it was found by.
type Outcome struct {
	Result     string // clean, pua or infected
	ScanID     string
	Signatures string
	SHA256     string
}

// Deps is what New needs.
type Deps struct {
	Config func() *config.Snapshot
	// Decrypt opens a location's stored credentials; nil where they are not needed (ingress, web).
	Decrypt func(stored []byte) ([]byte, error)
	Log     *slog.Logger
	// Now is the clock; time.Now when nil.
	Now func() time.Time
}

// Locations is the operator's locations, as the current configuration has them. Clients are made on first use and
// dropped when a reload changes the location.
type Locations struct {
	Deps
	mu        sync.Mutex
	clients   map[string]*s3Client
	versioned map[string]versionCheck
}

// New returns Locations.
func New(d Deps) *Locations {
	if d.Log == nil {
		d.Log = slog.New(slog.DiscardHandler)
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	return &Locations{Deps: d, clients: map[string]*s3Client{}, versioned: map[string]versionCheck{}}
}

// Location is the current configuration's location of that name.
func (l *Locations) Location(name string) (config.Location, bool) {
	loc, ok := l.Config().Locations[name]
	return loc, ok
}

// Offered is the locations offered to s, by name. A location is offered to a user listed in its users, and to anyone
// in any group in its groups: whatever group, if any, a scan is assigned to.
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
	if s.Username != "" && slices.Contains(loc.Users, s.Username) {
		return true
	}
	return slices.ContainsFunc(s.GroupIDs, func(g string) bool { return slices.Contains(loc.Groups, g) })
}

// Check is what ingress runs at admission: the location exists, is offered to s, allows need, and path (an upload's
// name, or a reference's path; empty for no name) is allowed.
func (l *Locations) Check(name, path string, need Capability, s Subject) error {
	loc, ok := l.Location(name)
	if !ok || !offered(loc, s) {
		return ErrNotOffered
	}
	if (need == Deliver && !loc.Deliver) || (need == Reference && !loc.Reference) {
		return ErrCapability
	}
	if path == "" && need == Deliver {
		return nil // delivered under the scan id
	}
	return ValidPath(path)
}

// ValidPath is the rule for a path, checked on the string before anything is opened: relative, no empty or ".."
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
