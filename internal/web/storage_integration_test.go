//go:build integration

package web

import (
	"net/http"
	"testing"

	"github.com/chitonscan/chitonscan/internal/config"
)

// The upload page is offered the locations its user may deliver to, and where each kind of result goes; a location
// that is another's, or that takes no deliveries, is not offered.
func TestOfferedStorage(t *testing.T) {
	h := newHarness(t)
	g := h.group()
	other := h.group()
	u := h.as()
	h.member(u.id, g, "submit")
	var username string
	h.one("SELECT username FROM users WHERE id = '"+u.id+"'", &username)
	h.snap.Locations = map[string]config.Location{
		"shared":    {Name: "shared", Deliver: true, Groups: []string{g}, Unsure: "review", Infected: "delete"},
		"mine":      {Name: "mine", Deliver: true, Users: []string{username}, Unsure: "mine", Infected: "mine"},
		"theirs":    {Name: "theirs", Deliver: true, Groups: []string{other}},
		"refonly":   {Name: "refonly", Reference: true, Groups: []string{g}},
		"elsewhere": {Name: "elsewhere", Deliver: true, Users: []string{"nobody"}},
	}
	var got []OfferedLocation
	if a := h.do(&u, "GET", "/ui/api/storage", nil); a.status != http.StatusOK {
		t.Fatalf("%d %s", a.status, a.body)
	} else {
		a.into(t, &got)
	}
	names := map[string]OfferedLocation{}
	for _, l := range got {
		names[l.Name] = l
	}
	if len(got) != 2 || names["shared"] != (OfferedLocation{Name: "shared", Unsure: "review", Infected: "delete"}) ||
		names["mine"].Infected != "mine" {
		t.Errorf("offered %+v", got)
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
