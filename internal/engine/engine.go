// Package engine is the scan engine behind an interface, so another can be
// added later. Today it is ClamAV's clamd.
package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/chitonscan/chitonscan/internal/clamd"
)

// Kind is what the engine said about what it scanned.
type Kind int

// Kinds of reply.
const (
	Clean Kind = iota
	Found
	Error // the engine reported a failure; Message says which
)

// Reply is the engine's answer to a scan.
type Reply struct {
	Kind      Kind
	Signature string // when Found
	Message   string // when Error
}

// Version is what the engine reports about itself and its signature set.
type Version struct {
	Engine    string // "ClamAV 1.5.5"
	Signature int64  // the signature set's version
	BuiltAt   time.Time
}

// Scanner is the string in a callback: the engine and the signature set,
// as "ClamAV 1.5.5 / 28192".
func (v Version) Scanner() string { return fmt.Sprintf("%s / %d", v.Engine, v.Signature) }

// ParseVersion reads "ClamAV 1.5.5/28192/Mon Nov 23 08:30:18 2026". An engine with
// no signed database loaded (one with only local signature files, as in the tests)
// answers just "ClamAV 1.5.5"; that gives signature version 0.
func ParseVersion(s string) (Version, error) {
	parts := strings.SplitN(strings.Trim(s, " \t\r\n\x00"), "/", 3)
	if len(parts) == 1 && strings.HasPrefix(parts[0], "ClamAV ") {
		return Version{Engine: parts[0]}, nil
	}
	if len(parts) < 2 {
		return Version{}, fmt.Errorf("engine: unparseable version %q", s)
	}
	n, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil {
		return Version{}, fmt.Errorf("engine: unparseable signature version in %q", s)
	}
	v := Version{Engine: parts[0], Signature: n}
	if len(parts) == 3 {
		// The build time is informational; an unreadable one leaves it zero.
		if t, err := time.Parse("Mon Jan _2 15:04:05 2006", strings.TrimSpace(parts[2])); err == nil {
			v.BuiltAt = t.UTC()
		}
	}
	return v, nil
}

// Engine is the scan engine. A returned error is a failure to reach it or to
// talk to it, which the caller retries; a failure the engine itself reports is
// a Reply of kind Error, which is not retried.
type Engine interface {
	Ping(ctx context.Context) error
	Version(ctx context.Context) (Version, error)
	ScanPath(ctx context.Context, path string) (Reply, error)
	ScanStream(ctx context.Context, r io.Reader) (Reply, error)
}

// Clamd is the Engine for a clamd.
type Clamd struct{ c *clamd.Client }

// NewClamd connects to clamd at addr: unix:///path or tcp://host:port.
func NewClamd(addr string) (*Clamd, error) {
	c, err := clamd.New(addr)
	if err != nil {
		return nil, err
	}
	return &Clamd{c}, nil
}

// Ping implements Engine.
func (e *Clamd) Ping(ctx context.Context) error { return e.c.Ping(ctx) }

// Version implements Engine.
func (e *Clamd) Version(ctx context.Context) (Version, error) {
	s, err := e.c.Version(ctx)
	if err != nil {
		return Version{}, err
	}
	return ParseVersion(s)
}

func reply(r clamd.Result, err error) (Reply, error) {
	switch {
	case errors.Is(err, clamd.ErrScan):
		return Reply{Kind: Error, Message: err.Error()}, nil
	case err != nil:
		return Reply{}, err
	case r.Infected:
		return Reply{Kind: Found, Signature: r.Signature}, nil
	}
	return Reply{Kind: Clean}, nil
}

// ScanPath implements Engine.
func (e *Clamd) ScanPath(ctx context.Context, path string) (Reply, error) {
	return reply(e.c.ScanPath(ctx, path))
}

// ScanStream implements Engine.
func (e *Clamd) ScanStream(ctx context.Context, r io.Reader) (Reply, error) {
	return reply(e.c.ScanStream(ctx, r))
}

// LimitPrefix starts the name of the pseudo-signature clamd reports when it
// hit one of its own limits (with AlertExceedsMax on).
const LimitPrefix = "Heuristics.Limits.Exceeded"

// EncryptedPrefix starts the name of the pseudo-signature clamd reports when AlertEncryptedArchive is on
// and an archive is password-protected: Heuristics.Encrypted.Zip, .RAR or .7Zip.
const EncryptedPrefix = "Heuristics.Encrypted"

// Encrypted reports whether the signature is the engine's finding of a password-protected archive, and
// of which format. A signature that merely contains the word (a document format, or a name that a
// signature author chose) is not one: it is an ordinary detection.
func Encrypted(signature string) (format string, ok bool) {
	f, found := strings.CutPrefix(signature, EncryptedPrefix+".")
	if !found {
		return "", false
	}
	switch f {
	case "Zip", "RAR", "7Zip":
		return f, true
	}
	return "", false
}

// Limit returns the limit's name if the signature is a limit hit.
func Limit(signature string) (name string, ok bool) {
	if !strings.HasPrefix(signature, LimitPrefix) {
		return "", false
	}
	name = strings.TrimPrefix(strings.TrimPrefix(signature, LimitPrefix), ".")
	if name == "" {
		name = "limit"
	}
	return name, true
}
