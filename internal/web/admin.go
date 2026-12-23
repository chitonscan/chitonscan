package web

import (
	"encoding/json"
	"net/http"
	"net/netip"
	"strconv"

	"github.com/chitonscan/chitonscan/internal/audit"
	"github.com/chitonscan/chitonscan/internal/identity"
	"github.com/chitonscan/chitonscan/internal/problem"
)

func (s *Server) adminRoutes(handle routeFunc) {
	handle("GET /ui/api/admin/users", needAccountAdmin, s.adminListUsers)
	handle("POST /ui/api/admin/users", needAccountAdmin, s.adminCreateUser)
	handle("PATCH /ui/api/admin/users/{id}", needAccountAdmin, s.adminUpdateUser)
	handle("DELETE /ui/api/admin/users/{id}", needAccountAdmin, s.adminDeleteUser)
	handle("POST /ui/api/admin/users/{id}/password-reset", needAccountAdmin, s.adminResetPassword)
	handle("POST /ui/api/admin/users/{id}/mfa-reset", needAccountAdmin, s.adminResetMFA)
	handle("GET /ui/api/admin/groups", needAccountAdmin, s.adminListGroups)
	handle("POST /ui/api/admin/groups", needAccountAdmin, s.adminCreateGroup)
	handle("PATCH /ui/api/admin/groups/{id}", needAccountAdmin, s.adminUpdateGroup)
	handle("DELETE /ui/api/admin/groups/{id}", needAccountAdmin, s.adminRetireGroup)
	handle("GET /ui/api/admin/groups/{id}/members", needAccountAdmin, s.adminListMembers)
	handle("PUT /ui/api/admin/groups/{id}/members/{userId}", needAccountAdmin, s.adminSetMembership)
	handle("DELETE /ui/api/admin/groups/{id}/members/{userId}", needAccountAdmin, s.adminRemoveMembership)
	handle("GET /ui/api/admin/tokens", needAccountAdmin, s.adminListTokens)
	handle("DELETE /ui/api/admin/tokens/{id}", needAccountAdmin, s.revokeToken)
	handle("GET /ui/api/admin/audit", needAccountAdmin, s.adminAudit)
}

func userOf(u identity.UserRow) User {
	return User{Id: u.ID, Username: u.Username, DisplayName: u.DisplayName, Email: u.Email, Issuer: u.Issuer,
		IsAdmin: u.IsAdmin, IsAccountAdmin: u.IsAccountAdmin, IsAdminFromProvider: u.AdminOIDC,
		IsAccountAdminFromProvider: u.AccountAdminOIDC, Disabled: u.Disabled, DefaultGroupId: u.DefaultGroupID,
		MfaEnrolled: u.MFAEnrolled, CreatedAt: u.CreatedAt}
}

func (s *Server) adminListUsers(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	limit, err := limitOf(r, 200)
	if err != nil {
		return err
	}
	rows, err := s.Identity.ListUsers(r.Context(), p, r.URL.Query().Get("prefix"), r.URL.Query().Get("after"), limit)
	if err != nil {
		return fromIdentity(err)
	}
	out := make([]User, 0, len(rows))
	for _, u := range rows {
		out = append(out, userOf(u))
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

func (s *Server) adminCreateUser(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	var in UserCreate
	if err := decode(w, r, &in); err != nil {
		return err
	}
	u := identity.NewUser{Username: in.Username, DisplayName: in.DisplayName}
	if in.Email != nil {
		u.Email = *in.Email
	}
	id, password, err := s.Identity.CreateUser(r.Context(), actor(r, p), u)
	if err != nil {
		return fromIdentity(err)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, UserCreated{Id: id, Password: password})
	return nil
}

// adminUpdateUser applies the fields of the body in a fixed order, each as its own action with its own audit row, and
// stops at the first that is refused. A field not in the body is left alone, and a null default group clears it.
func (s *Server) adminUpdateUser(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	var in map[string]json.RawMessage
	if err := decode(w, r, &in); err != nil {
		return err
	}
	var disabled, isAdmin, isAccountAdmin *bool
	var group *string
	var setGroup bool
	for key, raw := range in {
		var err error
		switch key {
		case "disabled":
			disabled, err = optional[bool](raw)
		case "isAdmin":
			isAdmin, err = optional[bool](raw)
		case "isAccountAdmin":
			isAccountAdmin, err = optional[bool](raw)
		case "defaultGroupId":
			setGroup = true
			group, err = optional[string](raw)
		default:
			err = problem.With(problem.Schema, "unknown field "+key)
		}
		if err != nil {
			return problem.With(problem.Schema, "a field of the wrong type: "+key)
		}
	}
	ctx, by, id := r.Context(), actor(r, p), r.PathValue("id")
	cur, err := s.Identity.GetUser(ctx, p, id)
	if err != nil {
		return fromIdentity(err)
	}
	if disabled != nil && *disabled != cur.Disabled {
		if err := s.Identity.SetDisabled(ctx, by, id, *disabled); err != nil {
			return fromIdentity(err)
		}
	}
	if (isAdmin != nil && *isAdmin != cur.IsAdmin) || (isAccountAdmin != nil && *isAccountAdmin != cur.IsAccountAdmin) {
		a, b := cur.IsAdmin, cur.IsAccountAdmin
		if isAdmin != nil {
			a = *isAdmin
		}
		if isAccountAdmin != nil {
			b = *isAccountAdmin
		}
		if err := s.Identity.SetFlags(ctx, by, id, a, b); err != nil {
			return fromIdentity(err)
		}
	}
	if setGroup {
		g := ""
		if group != nil {
			g = *group
		}
		if err := s.Identity.SetDefaultGroup(ctx, by, id, g); err != nil {
			return fromIdentity(err)
		}
	}
	noContent(w)
	return nil
}

// optional reads a JSON value that may be null: null is nil.
func optional[T any](raw json.RawMessage) (*T, error) {
	if string(raw) == "null" {
		return nil, nil
	}
	var v T
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, err
	}
	return &v, nil
}

func (s *Server) adminDeleteUser(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	if err := s.Identity.DeleteUser(r.Context(), actor(r, p), r.PathValue("id")); err != nil {
		return fromIdentity(err)
	}
	noContent(w)
	return nil
}

func (s *Server) adminResetPassword(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	password, err := s.Identity.ResetPassword(r.Context(), actor(r, p), r.PathValue("id"))
	if err != nil {
		return fromIdentity(err)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, PasswordReset{Password: password})
	return nil
}

func (s *Server) adminResetMFA(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	if err := s.Identity.ResetMFA(r.Context(), actor(r, p), r.PathValue("id")); err != nil {
		return fromIdentity(err)
	}
	noContent(w)
	return nil
}

func (s *Server) adminListGroups(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	rows, err := s.Identity.ListGroups(r.Context(), p)
	if err != nil {
		return fromIdentity(err)
	}
	out := make([]Group, 0, len(rows))
	for _, g := range rows {
		out = append(out, Group{Id: g.ID, Name: g.Name, MembersMustAssign: g.MembersMustAssign, Members: g.Members})
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

func (s *Server) adminCreateGroup(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	var in GroupCreate
	if err := decode(w, r, &in); err != nil {
		return err
	}
	id, err := s.Identity.CreateGroup(r.Context(), actor(r, p), in.Name)
	if err != nil {
		return fromIdentity(err)
	}
	writeJSON(w, http.StatusCreated, Group{Id: id, Name: in.Name})
	return nil
}

func (s *Server) adminUpdateGroup(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	var in GroupPatch
	if err := decode(w, r, &in); err != nil {
		return err
	}
	err := s.Identity.SetMembersMustAssign(r.Context(), actor(r, p), r.PathValue("id"), in.MembersMustAssign)
	if err != nil {
		return fromIdentity(err)
	}
	noContent(w)
	return nil
}

func (s *Server) adminRetireGroup(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	if err := s.Identity.RetireGroup(r.Context(), actor(r, p), r.PathValue("id")); err != nil {
		return fromIdentity(err)
	}
	noContent(w)
	return nil
}

func (s *Server) adminListMembers(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	rows, err := s.Identity.ListMembers(r.Context(), p, r.PathValue("id"))
	if err != nil {
		return fromIdentity(err)
	}
	out := make([]Member, 0, len(rows))
	for _, m := range rows {
		out = append(out, Member{UserId: m.UserID, Username: m.Username, Permission: m.Permission,
			Source: MemberSource(m.Source)})
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

func (s *Server) adminSetMembership(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	var in MemberPut
	if err := decode(w, r, &in); err != nil {
		return err
	}
	err := s.Identity.SetMembership(r.Context(), actor(r, p), r.PathValue("userId"), r.PathValue("id"), in.Permission)
	if err != nil {
		return fromIdentity(err)
	}
	noContent(w)
	return nil
}

func (s *Server) adminRemoveMembership(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	if err := s.Identity.RemoveMembership(r.Context(), actor(r, p), r.PathValue("userId"), r.PathValue("id")); err != nil {
		return fromIdentity(err)
	}
	noContent(w)
	return nil
}

func (s *Server) adminListTokens(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	limit, err := limitOf(r, 200)
	if err != nil {
		return err
	}
	q := r.URL.Query()
	rows, err := s.Identity.ListAllTokens(r.Context(), p, q.Get("group"), q.Get("user"), q.Get("after"), limit)
	if err != nil {
		return fromIdentity(err)
	}
	writeJSON(w, http.StatusOK, tokensOf(rows))
	return nil
}

func (s *Server) adminAudit(w http.ResponseWriter, r *http.Request, _ identity.Principal) error {
	limit, err := limitOf(r, 500)
	if err != nil {
		return err
	}
	q := r.URL.Query()
	query := audit.Query{ActorName: q.Get("actor"), Action: q.Get("action"), Target: q.Get("target"), Limit: limit}
	if b := q.Get("before"); b != "" {
		if query.Before, err = strconv.ParseInt(b, 10, 64); err != nil || query.Before < 1 {
			return problem.With(problem.Schema, "before is a row id")
		}
	}
	rows, err := audit.List(r.Context(), s.Pool, query)
	if err != nil {
		return problem.Down(problem.DepDatabase, err)
	}
	out := make([]AuditRow, 0, len(rows))
	for _, a := range rows {
		row := AuditRow{Id: a.ID, At: a.At, ActorId: a.ActorID, ActorName: a.ActorName, Action: a.Action, Target: a.Target,
			Detail: map[string]any{}}
		_ = json.Unmarshal(a.Detail, &row.Detail)
		if a.SourceIP != (netip.Addr{}) {
			ip := a.SourceIP.String()
			row.SourceIp = &ip
		}
		out = append(out, row)
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}
