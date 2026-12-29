//go:build integration

package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/problem"
)

// moveLocation is a move location of the group: everything but what is infected goes to a volume.
func moveLocation(name, group string) config.Location {
	to := func(path string) config.Setting { return config.Setting{To: &config.Storage{Path: path}} }
	return config.Location{Name: name, Group: group, Flow: config.FlowMove, Clean: to("/clean"), PUA: to("/clean"),
		Unsure: to("/review"), Infected: config.Setting{Delete: true}}
}

// tagLocation is a tag location of the group that deletes what is infected.
func tagLocation(name, group string) config.Location {
	keep := config.Setting{Keep: true}
	return config.Location{Name: name, Group: group, Flow: config.FlowTag,
		Store: &config.Storage{URL: "https://s3.example/tagged", Credentials: "keys"}, Clean: keep, PUA: keep, Unsure: keep,
		Infected: config.Setting{Delete: true}}
}

// The upload page is offered the locations of its user and their groups, and whether each result is kept or deleted
// there; where they are is not said, and a location that is another's is not offered.
func TestOfferedStorage(t *testing.T) {
	h := newHarness(t)
	g, other, viewed := h.group(), h.group(), h.group()
	u := h.as()
	h.member(u.id, g, "submit")
	h.member(u.id, viewed, "view")
	var username string
	h.one("SELECT username FROM users WHERE id = '"+u.id+"'", &username)
	mine := tagLocation("mine", "")
	mine.User = username
	elsewhere := tagLocation("elsewhere", "")
	elsewhere.User = "nobody"
	h.snap.Locations = map[string]config.Location{
		"shared": moveLocation("shared", g), "mine": mine, "theirs": moveLocation("theirs", other),
		"viewed": moveLocation("viewed", viewed), "elsewhere": elsewhere,
	}
	a := h.do(&u, "GET", "/ui/api/storage", nil)
	if a.status != http.StatusOK {
		t.Fatalf("%d %s", a.status, a.body)
	}
	const want = `[{"clean":"keep","flow":"tag","infected":"delete","name":"mine","pua":"keep","unsure":"keep"},` +
		`{"clean":"keep","flow":"move","infected":"delete","name":"shared","pua":"keep","unsure":"keep"}]`
	var got []map[string]string
	a.into(t, &got)
	if b, _ := json.Marshal(got); string(b) != want {
		t.Errorf("offered %s", b)
	}
	// No session, no answer.
	if a := h.do(nil, "GET", "/ui/api/storage", nil); a.status != http.StatusUnauthorized {
		t.Errorf("without a session: %d", a.status)
	}
	// A user with no membership is offered only what is theirs.
	lone := h.as()
	var none []OfferedLocation
	h.do(&lone, "GET", "/ui/api/storage", nil).into(t, &none)
	if len(none) != 0 {
		t.Errorf("offered %+v", none)
	}
}

// groupStorage is a harness with a tag and a move location of a group, one of another group and a user's, all made by
// an administrator, and the group's administrator.
type groupStorage struct {
	*harness
	admin, member who
	group, other  string
}

func newGroupStorage(t *testing.T) groupStorage {
	h := newHarness(t)
	s := groupStorage{harness: h, admin: h.as(), member: h.as(), group: h.group(), other: h.group()}
	h.member(s.admin.id, s.group, "admin")
	h.member(s.member.id, s.group, "submit")
	boss := h.admin()
	for name, cfg := range map[string]map[string]any{
		"repo":     s.tagged(s.group),
		"builds":   s.moved(s.group),
		"theirs":   s.tagged(s.other),
		"personal": {"user": "someone", "flow": "tag", "store": s3Storage("https://s3.example/mine")},
	} {
		if a := h.do(&boss, "PUT", "/ui/api/admin/storage/"+name, map[string]any{"config": cfg}); a.status != http.StatusNoContent {
			t.Fatalf("%s: %d %s", name, a.status, a.body)
		}
	}
	return s
}

func s3Storage(url string) map[string]any { return map[string]any{"url": url, "credentials": "keys"} }

func (groupStorage) tagged(group string) map[string]any {
	return map[string]any{"group": group, "flow": "tag", "store": s3Storage("https://s3.example/tagged"),
		"clean": "keep", "pua": "keep", "infected": "delete", "unsure": "keep"}
}

func (groupStorage) moved(group string) map[string]any {
	return map[string]any{"group": group, "flow": "move", "clean": s3Storage("https://s3.example/clean"),
		"pua": s3Storage("https://s3.example/clean"), "infected": "delete", "unsure": map[string]any{"path": "/review"}}
}

func (s groupStorage) row(name string) (config string) {
	s.t.Helper()
	s.one(fmt.Sprintf("SELECT coalesce((SELECT config::text FROM storage_locations WHERE name = '%s'), '')", name),
		&config)
	return config
}

func (s groupStorage) put(as who, name string, cfg map[string]any) answer {
	s.t.Helper()
	return s.do(&as, "PUT", "/ui/api/storage/"+name, map[string]any{"config": cfg})
}

// with is cfg with the field set, or taken away for nil.
func with(cfg map[string]any, field string, v any) map[string]any {
	if v == nil {
		delete(cfg, field)
	} else {
		cfg[field] = v
	}
	return cfg
}

// A group's administrator changes what happens to each result at its locations: keep or delete for tag, and delete or
// a destination another result already has for move. The application rules hold as for any change.
func TestGroupAdministratorChangesResults(t *testing.T) {
	s := newGroupStorage(t)
	for _, tc := range []struct {
		name, location string
		cfg            map[string]any
		holds          string
	}{
		{"tag keep to delete", "repo", with(s.tagged(s.group), "pua", "delete"), `"pua": "delete"`},
		{"tag delete to keep", "repo", with(s.tagged(s.group), "infected", "keep"), `"infected": "keep"`},
		{"move to delete", "builds", with(s.moved(s.group), "pua", "delete"), `"pua": "delete"`},
		{"move to another result's destination", "builds",
			with(s.moved(s.group), "pua", map[string]any{"path": "/review"}), `"pua": {"path": "/review"}`},
	} {
		before := s.auditCount("storage.set")
		if a := s.put(s.admin, tc.location, tc.cfg); a.status != http.StatusNoContent {
			t.Errorf("%s: %d %s", tc.name, a.status, a.body)
			continue
		}
		if got := s.row(tc.location); !strings.Contains(got, tc.holds) || s.auditCount("storage.set") != before+1 {
			t.Errorf("%s: row %s", tc.name, got)
		}
	}
	// Delete is allowed by the check, and refused by the rule that clean is never deleted.
	if a := s.put(s.admin, "repo", with(s.tagged(s.group), "clean", "delete")); a.status != http.StatusUnprocessableEntity ||
		a.problem(t) != problem.InvalidConfig {
		t.Errorf("clean deleted: %d %s", a.status, a.body)
	}
}

// Anything else a group's administrator asks for is refused, and nothing is written.
func TestGroupAdministratorRefusals(t *testing.T) {
	s := newGroupStorage(t)
	g := s.group
	move := func(field string, v any) map[string]any { return with(s.moved(g), field, v) }
	tag := func(field string, v any) map[string]any { return with(s.tagged(g), field, v) }
	other := s3Storage("https://s3.example/elsewhere")
	for _, tc := range []struct {
		name, location string
		as             who
		cfg            map[string]any
	}{
		{"a url", "repo", s.admin, tag("store", s3Storage("https://s3.example/elsewhere"))},
		{"credentials", "repo", s.admin, tag("store", map[string]any{"url": "https://s3.example/tagged", "credentials": "x"})},
		{"a url of a destination", "builds", s.admin, move("clean", other)},
		{"a path", "builds", s.admin, move("unsure", map[string]any{"path": "/etc"})},
		{"a new destination", "builds", s.admin, move("infected", other)},
		{"keep on a move", "builds", s.admin, move("infected", "keep")},
		{"a storage on a tag", "repo", s.admin, tag("infected", other)},
		{"the flow", "repo", s.admin, s.moved(g)},
		{"a store on a move", "builds", s.admin, move("store", other)},
		{"the group", "repo", s.admin, s.tagged(s.other)},
		{"the owner", "repo", s.admin, with(tag("user", "someone"), "group", nil)},
		{"an unknown field", "repo", s.admin, tag("note", "x")},
		{"another group's location", "theirs", s.admin, with(s.tagged(s.other), "pua", "delete")},
		{"another group's, as theirs", "theirs", s.admin, s.tagged(g)},
		{"a user's location", "personal", s.admin, s.tagged(g)},
		{"one that does not exist", "nothing-here", s.admin, s.tagged(g)},
		{"a member who is not an administrator", "repo", s.member, tag("pua", "delete")},
	} {
		row, rows := s.row(tc.location), s.count("SELECT count(*) FROM audit_log")
		a := s.put(tc.as, tc.location, tc.cfg)
		if a.status != http.StatusForbidden || a.problem(t) != problem.PermissionInsufficient {
			t.Errorf("%s: %d %s", tc.name, a.status, a.body)
		}
		if s.row(tc.location) != row || s.count("SELECT count(*) FROM audit_log") != rows {
			t.Errorf("%s: wrote something", tc.name)
		}
	}
}

// Whoever can configure a location gets its full settings, and can send them back; everyone else gets only what
// happens to each result.
func TestOfferedStorageSettings(t *testing.T) {
	s := newGroupStorage(t)
	// The harness's storage reads the test's configuration, so it is given what the rows hold.
	s.snap.Locations = map[string]config.Location{}
	for _, name := range []string{"repo", "builds", "theirs"} {
		var row string
		s.one("SELECT config::text FROM storage_locations WHERE name = '"+name+"'", &row)
		loc, err := config.DecodeLocation(name, []byte(row))
		if err != nil {
			t.Fatal(err)
		}
		s.snap.Locations[name] = loc
	}
	settings := func(w who) map[string]map[string]any {
		t.Helper()
		var out []struct {
			Name   string
			Config map[string]any
		}
		s.do(&w, "GET", "/ui/api/storage", nil).into(t, &out)
		m := map[string]map[string]any{}
		for _, l := range out {
			m[l.Name] = l.Config
		}
		return m
	}
	for name, config := range settings(s.member) {
		if config != nil {
			t.Errorf("a member got the settings of %s: %v", name, config)
		}
	}
	got := settings(s.admin)
	if len(got) == 0 {
		t.Fatal("the group's administrator is offered nothing")
	}
	for name, config := range got {
		if config["group"] != s.group {
			t.Errorf("%s: settings %v", name, config)
		}
		if a := s.do(&s.admin, "PUT", "/ui/api/storage/"+name, map[string]any{"config": config}); a.status != http.StatusNoContent {
			t.Errorf("sending %s back: %d %s", name, a.status, a.body)
		}
	}
}
