package web

import (
	"net/http"
	"time"

	"github.com/chitonscan/chitonscan/internal/identity"
)

type routeFunc func(pattern string, n need, h handlerFunc)

func (s *Server) signInRoutes(handle routeFunc) {
	handle("GET /auth/options", needAnyone, s.signInOptions)
	handle("POST /auth/local", needAnyone, s.signInLocal)
	handle("POST /auth/mfa", needPending, s.verifyMFA)
	handle("POST /auth/mfa/enrol", needPending, s.enrol)
	handle("POST /auth/mfa/confirm", needPending, s.confirm)
	handle("POST /auth/logout", needAnyone, s.signOut)
	handle("GET /auth/oidc/login", needAnyone, func(w http.ResponseWriter, r *http.Request, _ identity.Principal) error {
		s.Identity.OIDCStart(w, r)
		return nil
	})
	handle("GET /auth/oidc/callback", needAnyone, func(w http.ResponseWriter, r *http.Request,
		_ identity.Principal) error {
		s.Identity.OIDCCallback(w, r)
		return nil
	})
}

// setCookie gives the browser the session: Secure and HttpOnly, for this origin only.
func setCookie(w http.ResponseWriter, value string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{Name: identity.CookieName, Value: value, Path: "/", Expires: expires,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

func (s *Server) signInOptions(w http.ResponseWriter, r *http.Request, _ identity.Principal) error {
	oidc, local, err := s.Identity.SignInOptions(r.Context())
	if err != nil {
		return fromIdentity(err)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, AuthOptions{Oidc: oidc, Local: local})
	return nil
}

func (s *Server) signInLocal(w http.ResponseWriter, r *http.Request, _ identity.Principal) error {
	var in Credentials
	if err := decode(w, r, &in); err != nil {
		return err
	}
	sess, err := s.Identity.SignInLocal(r.Context(), in.Username, in.Password, source(r).String())
	if err != nil {
		return fromIdentity(err)
	}
	setCookie(w, sess.Cookie, sess.ExpiresAt)
	writeJSON(w, http.StatusOK, SignedIn{MfaPending: sess.MFAPending, Enrol: sess.Enrol,
		PasswordChange: sess.PasswordChange})
	return nil
}

func (s *Server) verifyMFA(w http.ResponseWriter, r *http.Request, _ identity.Principal) error {
	var in Code
	if err := decode(w, r, &in); err != nil {
		return err
	}
	if err := s.Identity.VerifyMFA(r.Context(), sessionCookie(r), in.Code, source(r).String()); err != nil {
		return fromIdentity(err)
	}
	noContent(w)
	return nil
}

func (s *Server) enrol(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	secret, uri, err := s.Identity.EnrolTOTP(r.Context(), p.UserID)
	if err != nil {
		return fromIdentity(err)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, Enrolment{Secret: secret, Uri: uri})
	return nil
}

func (s *Server) confirm(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	var in Code
	if err := decode(w, r, &in); err != nil {
		return err
	}
	codes, err := s.Identity.ConfirmTOTP(r.Context(), p.UserID, sessionCookie(r), in.Code)
	if err != nil {
		return fromIdentity(err)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, RecoveryCodes{RecoveryCodes: codes})
	return nil
}

// signOut ends this session only, and never signs the user out at the provider. It needs no authentication: the
// cookie names the session, and a session that owes a second factor or a password change may end itself.
func (s *Server) signOut(w http.ResponseWriter, r *http.Request, _ identity.Principal) error {
	if c := sessionCookie(r); c != "" {
		if err := s.Identity.SignOut(r.Context(), c); err != nil {
			return fromIdentity(err)
		}
	}
	setCookie(w, "", time.Unix(0, 0))
	noContent(w)
	return nil
}
