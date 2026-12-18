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
	e := newEnv(t, false)
	e.cfg.Locations = map[string]config.Location{
		"team":     {Name: "team", Type: "volume", Groups: []string{"g1"}, Deliver: true},
		"personal": {Name: "personal", Type: "volume", Users: []string{"ann"}, Deliver: true, Reference: true},
		"nobody":   {Name: "nobody", Type: "volume", Deliver: true},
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
		name, path string
		need       Capability
		want       error
	}{
		{"personal", "x", Deliver, nil},
		{"personal", "", Deliver, nil},
		{"personal", "", Reference, ErrBadPath},
		{"personal", "../x", Reference, ErrBadPath},
		{"team", "x", Deliver, ErrNotOffered},
		{"missing", "x", Deliver, ErrNotOffered},
	} {
		if err := e.l.Check(c.name, c.path, c.need, ann); !errors.Is(err, c.want) {
			t.Errorf("%+v: %v", c, err)
		}
	}
	e.cfg.Locations["personal"] = config.Location{Name: "personal", Type: "volume", Users: []string{"ann"}, Deliver: true}
	if err := e.l.Check("personal", "x", Reference, ann); !errors.Is(err, ErrCapability) {
		t.Errorf("a location without reference: %v", err)
	}
}
