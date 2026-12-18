package web

import (
	"context"
	"net/http"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/identity"
	"github.com/chitonscan/chitonscan/internal/storage"
)

// Locations is storage: the locations offered to someone.
type Locations interface {
	Offered(s storage.Subject) []config.Location
	Location(name string) (config.Location, bool)
	Check(name, path string, need storage.Capability, s storage.Subject) error
}

func (s *Server) storageRoutes(handle func(string, need, handlerFunc)) {
	handle("GET /ui/api/storage", needSession, s.offeredLocations)
}

// offeredLocations answers which locations an upload may be delivered to, and where each kind of result will go, so
// that the upload page can show it before the user chooses. A user is offered only what is listed for them, so
// personal storage is visible to no one else.
func (s *Server) offeredLocations(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	subject, err := s.subject(r.Context(), p)
	if err != nil {
		return fromIdentity(err)
	}
	out := []OfferedLocation{}
	for _, loc := range s.Locations.Offered(subject) {
		if loc.Deliver {
			out = append(out, OfferedLocation{Name: loc.Name, Unsure: loc.Unsure, Infected: loc.Infected})
		}
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

// subject is who locations are offered to, for the session.
func (s *Server) subject(ctx context.Context, p identity.Principal) (storage.Subject, error) {
	username, groups, err := s.Identity.Offering(ctx, p)
	return storage.Subject{Username: username, GroupIDs: groups}, err
}
