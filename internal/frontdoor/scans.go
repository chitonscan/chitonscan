package frontdoor

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/google/uuid"

	"github.com/chitonscan/chitonscan/internal/identity"
	"github.com/chitonscan/chitonscan/internal/problem"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/records"
)

// stateCompleted is the state of a row that has its result.
const stateCompleted = "completed"

// scan reads the row of the scan the path names, and what identity needs to know of it.
func (s *Server) scan(r *http.Request) (*records.Scan, identity.ScanRef, error) {
	var ref identity.ScanRef
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		return nil, ref, problem.New(problem.NotFound)
	}
	row, err := s.Records.Get(r.Context(), id.String())
	switch {
	case errors.Is(err, records.ErrNotFound):
		return nil, ref, problem.New(problem.NotFound)
	case err != nil:
		return nil, ref, problem.Down(problem.DepDatabase, err)
	}
	if row.UserID != nil {
		ref.UserID = *row.UserID
	}
	if row.GroupID != nil {
		ref.GroupID = *row.GroupID
	}
	return row, ref, nil
}

// visible refuses a scan the principal may not see as one that does not exist.
func (s *Server) visible(r *http.Request, p identity.Principal, ref identity.ScanRef) error {
	err := s.Auth.CanView(r.Context(), p, ref)
	switch {
	case errors.Is(err, identity.ErrForbidden):
		return problem.New(problem.NotFound)
	case err != nil:
		return problem.Down(problem.DepDatabase, err)
	}
	return nil
}

// get answers GET /v1/scans/{id}.
func (s *Server) get(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	row, ref, err := s.scan(r)
	if err != nil {
		return err
	}
	if err := s.visible(r, p, ref); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, bodyOf(row))
	return nil
}

// cancel answers POST /v1/scans/{id}/cancel: only the submitter may, and only before the outcome is decided.
func (s *Server) cancel(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	row, ref, err := s.scan(r)
	if err != nil {
		return err
	}
	if !s.Auth.IsSubmitter(p, ref) {
		if err := s.visible(r, p, ref); err != nil {
			return err
		}
		return problem.New(problem.PermissionInsufficient)
	}
	if row.State == stateCompleted {
		return problem.New(problem.AlreadyCompleted)
	}
	err = s.Queue.Cancel(r.Context(), row.ID, queue.ReasonCancelled)
	switch {
	case errors.Is(err, queue.ErrAlreadyDecided) || errors.Is(err, queue.ErrNotFound):
		return problem.New(problem.AlreadyCompleted)
	case err != nil:
		return problem.Down(problem.DepValkey, err) // the lost-scan check queues finish
	}
	w.Header().Set("Location", "/v1/scans/"+row.ID)
	writeJSON(w, http.StatusAccepted, bodyOf(row))
	return nil
}

// maxPasswordBody is how much of a password request is read: the password at its longest, with its JSON.
const maxPasswordBody = 2*maxPassword + 256

// password answers POST /v1/scans/{id}/password: the session of the scan's submitter gives the password of a scan that
// waits for one. Moving the scan out of the wait stores the password and names the task that resumes it, in one step,
// and only for a scan that is waiting and has no outcome.
func (s *Server) password(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	row, ref, err := s.scan(r)
	if err != nil {
		return err
	}
	if p.Kind != identity.KindSession || !s.Auth.IsSubmitter(p, ref) {
		if err := s.visible(r, p, ref); err != nil {
			return err
		}
		return problem.New(problem.PermissionInsufficient)
	}
	var body struct {
		Password *string `json:"password"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxPasswordBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil || dec.More() || body.Password == nil || *body.Password == "" ||
		len(*body.Password) > maxPassword {
		return problem.With(problem.Schema, "the body is {\"password\": …}, a password of 1 to 1024 bytes")
	}
	err = s.Queue.SetPhase(r.Context(), row.ID, queue.PhaseChange{From: queue.PhaseAwaitingPassword,
		To: queue.PhaseActive, Password: *body.Password, Set: queue.Job{Task: queue.KindScanResume}})
	switch {
	case errors.Is(err, queue.ErrPhase) || errors.Is(err, queue.ErrAlreadyDecided) || errors.Is(err, queue.ErrNotFound):
		return problem.New(problem.NotAwaitingPassword)
	case err != nil:
		return problem.Down(problem.DepValkey, err)
	}
	// The scan is active with its task named: should this fail, the lost-scan check queues it again.
	if err := s.Queue.Enqueue(r.Context(), queue.Task{Kind: queue.KindScanResume, ScanID: row.ID}); err != nil {
		return problem.Down(problem.DepValkey, err)
	}
	w.Header().Set("Location", "/v1/scans/"+row.ID)
	writeJSON(w, http.StatusAccepted, bodyOf(row))
	return nil
}
