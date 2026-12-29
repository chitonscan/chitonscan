package storage

import (
	"errors"
	"strings"
	"testing"

	"github.com/chitonscan/chitonscan/internal/config"
)

func TestValidPath(t *testing.T) {
	long := strings.Repeat("a", 256)
	for _, bad := range []string{"", "/abs", "a//b", "a/../b", "..", ".", "a/./b", "a/b/", "a\x00b", "a\nb", long,
		strings.Repeat("a/", 600), "\xff"} {
		if err := ValidPath(bad); !errors.Is(err, ErrBadPath) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	for _, ok := range []string{"a", "a/b/c.tar.gz", strings.Repeat("a", 255), "ü/ö"} {
		if err := ValidPath(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
}

func TestOfferedAndCheck(t *testing.T) {
	e := newVolumeEnv(t)
	e.cfg.Locations = map[string]config.Location{
		"team":     {Name: "team", Group: "g1"},
		"personal": {Name: "personal", User: "ann"},
	}
	names := func(s Subject) string {
		var n []string
		for _, l := range e.l.Offered(s) {
			n = append(n, l.Name)
		}
		return strings.Join(n, ",")
	}
	if got := names(Subject{Username: "ann", GroupIDs: []string{"g1"}}); got != "personal,team" {
		t.Errorf("ann: %q", got)
	}
	if got := names(Subject{Username: "bob", GroupIDs: []string{"g1"}}); got != "team" {
		t.Errorf("bob: %q", got)
	}
	// Personal storage is visible to no one else.
	if got := names(Subject{Username: "bob"}); got != "" {
		t.Errorf("bob without the group: %q", got)
	}
	if got := names(Subject{GroupIDs: []string{"g1"}}); got != "team" { // a group token
		t.Errorf("group token: %q", got)
	}
	ann := Subject{Username: "ann"}
	for _, c := range []struct {
		location, name string
		want           error
	}{
		{"personal", "x", nil},
		{"personal", "", nil},
		{"personal", "../x", ErrBadPath},
		{"team", "x", ErrNotOffered},
		{"missing", "x", ErrNotOffered},
	} {
		loc, err := e.l.Check(c.location, c.name, ann)
		if !errors.Is(err, c.want) || (c.want == nil && loc.Name != c.location) {
			t.Errorf("%+v: %+v %v", c, loc, err)
		}
	}
}

// A taken name gets the scan id before its extension, with and without an extension.
func TestNames(t *testing.T) {
	for name, want := range map[string]string{
		"app.tar.gz":   "app.tar-ID.gz",
		"report.pdf":   "report-ID.pdf",
		"Makefile":     "Makefile-ID",
		".env":         ".env-ID",
		"a.d/file":     "a.d/file-ID",
		"a/.env":       "a/.env-ID",
		"trailing.":    "trailing-ID.",
		"a/b/file.zip": "a/b/file-ID.zip",
	} {
		got, err := names(name, "ID")
		if err != nil || got[0] != name || got[1] != want {
			t.Errorf("%q: %q %v, want %q", name, got, err, want)
		}
	}
	if got, err := names("", "ID"); err != nil || got[0] != "ID" {
		t.Errorf("no name: %q %v", got, err)
	}
}
