package frontdoor

import (
	"context"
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
	return s.read(r.Context(), r.PathValue("id"))
}

// read reads the row of the scan with this id, written with or without hyphens, and what identity needs to know of it.
func (s *Server) read(ctx context.Context, scanID string) (*records.Scan, identity.ScanRef, error) {
	var ref identity.ScanRef
	id, err := uuid.Parse(scanID)
	if err != nil {
		return nil, ref, problem.New(problem.NotFound)
	}
	row, err := s.Records.Get(ctx, id.String())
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
func (s *Server) visible(ctx context.Context, p identity.Principal, ref identity.ScanRef) error {
	err := s.Auth.CanView(ctx, p, ref)
	switch {
	case errors.Is(err, identity.ErrForbidden):
		return problem.New(problem.NotFound)
	case err != nil:
		return problem.Down(problem.DepDatabase, err)
	}
	return nil
}

// view reads the scan with this id, for a principal who may see it.
func (s *Server) view(ctx context.Context, p identity.Principal, scanID string) (*records.Scan, error) {
	row, ref, err := s.read(ctx, scanID)
	if err != nil {
		return nil, err
	}
	if err := s.visible(ctx, p, ref); err != nil {
		return nil, err
	}
	return row, nil
}

// get answers GET /v1/scans/{id}.
func (s *Server) get(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	row, err := s.view(r.Context(), p, r.PathValue("id"))
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, bodyOf(row))
	return nil
}

// cancel cancels a scan: only its submitter may, and only before the outcome is decided. It returns the scan's row as
// it was read.
func (s *Server) cancel(ctx context.Context, p identity.Principal, scanID string) (*records.Scan, error) {
	row, ref, err := s.read(ctx, scanID)
	if err != nil {
		return nil, err
	}
	if !s.Auth.IsSubmitter(p, ref) {
		if err := s.visible(ctx, p, ref); err != nil {
			return nil, err
		}
		return nil, problem.New(problem.PermissionInsufficient)
	}
	if row.State == stateCompleted {
		return nil, problem.New(problem.AlreadyCompleted)
	}
	err = s.Queue.Cancel(ctx, row.ID, queue.ReasonCancelled)
	switch {
	case errors.Is(err, queue.ErrAlreadyDecided) || errors.Is(err, queue.ErrNotFound):
		return nil, problem.New(problem.AlreadyCompleted)
	case err != nil:
		return nil, problem.Down(problem.DepValkey, err) // the lost-scan check queues finish
	}
	return row, nil
}

// cancelScan answers POST /v1/scans/{id}/cancel.
func (s *Server) cancelScan(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	row, err := s.cancel(r.Context(), p, r.PathValue("id"))
	if err != nil {
		return err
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
		if err := s.visible(r.Context(), p, ref); err != nil {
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
		To: queue.PhaseActive, Passwords: []string{*body.Password}, Set: queue.Job{Task: queue.KindScanResume}})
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
