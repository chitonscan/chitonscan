package web

import (
	"net/http"

	"github.com/chitonscan/chitonscan/internal/identity"
	"github.com/chitonscan/chitonscan/internal/problem"
)

func (s *Server) tokenRoutes(handle routeFunc) {
	handle("GET /ui/api/tokens", needSession, s.listTokens)
	handle("POST /ui/api/tokens", needSession, s.createToken)
	handle("DELETE /ui/api/tokens/{id}", needSession, s.revokeToken)
}

func tokenOf(t identity.TokenRow) Token {
	return Token{Id: t.ID, Kind: TokenKind(t.Kind), Ident: t.Ident, Label: t.Label, OwnerId: t.OwnerID, Owner: t.OwnerName,
		GroupId: t.GroupID, Group: t.GroupName, Permission: t.Permission, ExpiresAt: t.ExpiresAt, RevokedAt: t.RevokedAt,
		LastUsedAt: t.LastUsedAt, CreatedAt: t.CreatedAt}
}

func tokensOf(rows []identity.TokenRow) []Token {
	out := make([]Token, 0, len(rows))
	for _, t := range rows {
		out = append(out, tokenOf(t))
	}
	return out
}

func (s *Server) listTokens(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	rows, err := s.Identity.ListTokens(r.Context(), p)
	if err != nil {
		return fromIdentity(err)
	}
	writeJSON(w, http.StatusOK, tokensOf(rows))
	return nil
}

// createToken makes a personal token, or a group token when a group is named. A group token needs a level too.
func (s *Server) createToken(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	var in TokenCreate
	if err := decode(w, r, &in); err != nil {
		return err
	}
	var value, secret string
	var err error
	switch {
	case in.GroupId != nil && *in.GroupId != "":
		if in.Permission == nil || *in.Permission == "" {
			return problem.With(problem.Schema, "a group token needs a permission")
		}
		value, secret, err = s.Identity.CreateGroupToken(r.Context(), actor(r, p), *in.GroupId, in.Label, in.ExpiresAt,
			*in.Permission)
	case in.Permission != nil && *in.Permission != "":
		return problem.With(problem.Schema, "a personal token has no permission")
	default:
		value, secret, err = s.Identity.CreatePersonalToken(r.Context(), p.UserID, in.Label, in.ExpiresAt)
	}
	if err != nil {
		return fromIdentity(err)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, TokenCreated{Token: value, CallbackSecret: secret})
	return nil
}

// revokeToken is for the user's own tokens and, as identity decides, their groups'.
func (s *Server) revokeToken(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	if err := s.Identity.RevokeToken(r.Context(), actor(r, p), r.PathValue("id")); err != nil {
		return fromIdentity(err)
	}
	noContent(w)
	return nil
}
