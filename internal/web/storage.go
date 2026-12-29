package web

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"slices"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/identity"
	"github.com/chitonscan/chitonscan/internal/problem"
	"github.com/chitonscan/chitonscan/internal/storage"
)

// Locations is storage: the locations offered to someone.
type Locations interface {
	Offered(s storage.Subject) []config.Location
	Check(location, name string, s storage.Subject) (config.Location, error)
}

// What an upload's result can have done to it, as the API says it.
const (
	toKeep   = "keep"
	toDelete = "delete"
)

func (s *Server) storageRoutes(handle func(string, need, handlerFunc)) {
	handle("GET /ui/api/storage", needSession, s.offeredLocations)
	handle("PUT /ui/api/storage/{name}", needSession, s.putStorage)
}

// keptOrDeleted is whether loc keeps or deletes an upload with that result.
func keptOrDeleted(loc config.Location, result string) string {
	if loc.Setting(result).Delete {
		return toDelete
	}
	return toKeep
}

// offeredLocations answers which locations an upload may be given to, and whether each kind of result is kept or
// deleted there, so that the upload page can show it before the user chooses. A user is offered only their own and
// their groups' locations, and where one is, is said only to a caller who can configure it.
func (s *Server) offeredLocations(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	subject, err := s.subject(r.Context(), p)
	if err != nil {
		return fromIdentity(err)
	}
	out := []OfferedLocation{}
	for _, loc := range s.Locations.Offered(subject) {
		settings, err := s.settingsFor(r.Context(), p, loc)
		if err != nil {
			return fromIdentity(err)
		}
		out = append(out, OfferedLocation{Config: settings, Name: loc.Name, Flow: OfferedLocationFlow(loc.Flow),
			Clean:    OfferedLocationClean(keptOrDeleted(loc, storage.ResultClean)),
			Pua:      OfferedLocationPua(keptOrDeleted(loc, storage.ResultPUA)),
			Infected: OfferedLocationInfected(keptOrDeleted(loc, storage.ResultInfected)),
			Unsure:   OfferedLocationUnsure(keptOrDeleted(loc, storage.ResultUnsure))})
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

// settingsFor is a location's full settings, for a caller who can configure it: an administrator, or an administrator
// of its group. Anyone else gets none.
func (s *Server) settingsFor(ctx context.Context, p identity.Principal, loc config.Location) (*map[string]any, error) {
	if !p.IsAdmin {
		if loc.Group == "" {
			return nil, nil
		}
		if ok, err := s.Identity.Administers(ctx, p, loc.Group); err != nil || !ok {
			return nil, err
		}
	}
	b, err := json.Marshal(loc)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

// subject is who locations are offered to, for the session.
func (s *Server) subject(ctx context.Context, p identity.Principal) (storage.Subject, error) {
	username, groups, err := s.Identity.Offering(ctx, p)
	return storage.Subject{Username: username, GroupIDs: groups}, err
}

// mayChange is the check of a change by someone who is not an administrator: to what happens to each result, at a
// location of a group they administer, and nothing else. row is the location as it is, nil for none, and next as it
// is asked to be.
func (s *Server) mayChange(ctx context.Context, p identity.Principal, name string, row, next json.RawMessage) error {
	refused := problem.New(problem.PermissionInsufficient)
	if row == nil {
		return refused
	}
	was, err := config.DecodeLocation(name, row)
	if err != nil {
		return err
	}
	if was.Group == "" {
		return refused
	}
	switch ok, err := s.Identity.Administers(ctx, p, was.Group); {
	case err != nil:
		return err
	case !ok:
		return refused
	}
	loc, err := config.DecodeLocation(name, next)
	if err != nil || !onlyResultsChanged(was, loc) {
		return refused
	}
	return nil
}

// onlyResultsChanged is whether loc differs from was only in what happens to each result: keep or delete at a tag
// location, and at a move location delete or a destination it already has.
func onlyResultsChanged(was, loc config.Location) bool {
	results := func(l *config.Location) []config.Setting {
		return []config.Setting{l.Clean, l.PUA, l.Infected, l.Unsure}
	}
	old, next := results(&was), results(&loc)
	for _, l := range []*config.Location{&was, &loc} {
		l.Clean, l.PUA, l.Infected, l.Unsure = config.Setting{}, config.Setting{}, config.Setting{}, config.Setting{}
	}
	if !reflect.DeepEqual(was, loc) {
		return false
	}
	for _, s := range next {
		switch {
		case s.Delete:
		case was.Flow == config.FlowTag && s.Keep:
		case was.Flow == config.FlowMove && s.To != nil && slices.ContainsFunc(old, func(o config.Setting) bool {
			return o.To != nil && *o.To == *s.To
		}):
		default:
			return false
		}
	}
	return true
}
