package web

import (
	"net/http"

	"github.com/chitonscan/chitonscan/internal/identity"
	"github.com/chitonscan/chitonscan/internal/obs"
)

func (s *Server) selfRoutes(handle routeFunc) {
	handle("GET /ui/api/me", needSession, s.me)
	handle("POST /ui/api/me/password", needPassword, s.changePassword)
	handle("POST /ui/api/me/mfa/enrol", needSession, s.enrol)
	handle("POST /ui/api/me/mfa/confirm", needSession, s.confirm)
	handle("DELETE /ui/api/me/mfa", needSession, s.removeMFA)
	handle("GET /ui/api/me/sessions", needSession, s.listSessions)
	handle("DELETE /ui/api/me/sessions/{id}", needSession, s.endSession)
	handle("DELETE /ui/api/me/sessions", needSession, s.endOtherSessions)
}

func (s *Server) me(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	m, err := s.Identity.Me(r.Context(), p)
	if err != nil {
		return fromIdentity(err)
	}
	groups := make([]Membership, 0, len(m.Groups))
	for _, g := range m.Groups {
		groups = append(groups, Membership{GroupId: g.GroupID, Group: g.Group, Permission: g.Permission,
			MembersMustAssign: g.MembersMustAssign})
	}
	writeJSON(w, http.StatusOK, Me{Id: m.ID, Username: m.Username, DisplayName: m.DisplayName, Email: m.Email,
		IsAdmin: m.IsAdmin, IsAccountAdmin: m.IsAccountAdmin, DefaultGroupId: m.DefaultGroupID, Groups: groups,
		MfaEnrolled: m.MFAEnrolled, MfaRequired: m.MFARequired, PasswordChange: m.PasswordChange, Local: m.Local,
		Version: obs.Version()})
	return nil
}

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	var in PasswordChange
	if err := decode(w, r, &in); err != nil {
		return err
	}
	if err := s.Identity.SetPassword(r.Context(), p.UserID, in.Current, in.New, source(r).String()); err != nil {
		return fromIdentity(err)
	}
	noContent(w)
	return nil
}

func (s *Server) removeMFA(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	if err := s.Identity.RemoveTOTP(r.Context(), p); err != nil {
		return fromIdentity(err)
	}
	noContent(w)
	return nil
}

func (s *Server) listSessions(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	rows, err := s.Identity.ListSessions(r.Context(), p, sessionCookie(r))
	if err != nil {
		return fromIdentity(err)
	}
	out := make([]Session, 0, len(rows))
	for _, x := range rows {
		out = append(out, Session{Id: x.ID, CreatedAt: x.CreatedAt, LastSeen: x.LastSeen, Current: x.Current})
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

func (s *Server) endSession(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	if err := s.Identity.RevokeSession(r.Context(), p, r.PathValue("id")); err != nil {
		return fromIdentity(err)
	}
	noContent(w)
	return nil
}

func (s *Server) endOtherSessions(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	if err := s.Identity.RevokeOtherSessions(r.Context(), p, sessionCookie(r), actor(r, p)); err != nil {
		return fromIdentity(err)
	}
	noContent(w)
	return nil
}
