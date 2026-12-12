package frontdoor

import (
	"errors"
	"net/http"

	"github.com/google/uuid"

	"github.com/chitonscan/chitonscan/internal/identity"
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
		return nil, ref, refuse(codeNotFound)
	}
	row, err := s.Records.Get(r.Context(), id.String())
	switch {
	case errors.Is(err, records.ErrNotFound):
		return nil, ref, refuse(codeNotFound)
	case err != nil:
		return nil, ref, down(depDatabase, err)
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
		return refuse(codeNotFound)
	case err != nil:
		return down(depDatabase, err)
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
		return refuse(codePermissionInsufficient)
	}
	if row.State == stateCompleted {
		return refuse(codeAlreadyCompleted)
	}
	err = s.Queue.Decide(r.Context(), row.ID, queue.OutcomeFailed, queue.ReasonCancelled)
	switch {
	case errors.Is(err, queue.ErrAlreadyDecided) || errors.Is(err, queue.ErrNotFound):
		return refuse(codeAlreadyCompleted)
	case err != nil:
		return down(depValkey, err)
	}
	// A scan still arriving is finished by its upload, which finds it decided. The phase is read after the decision, so
	// that an upload ending now is not missed by both.
	job, err := s.Queue.Job(r.Context(), row.ID)
	if err != nil {
		return down(depValkey, err) // the lost-scan check queues finish
	}
	if job != nil && job.Phase != queue.PhaseReserved {
		s.enqueue(r.Context(), queue.Task{Kind: queue.KindFinish, ScanID: row.ID})
	}
	w.Header().Set("Location", "/v1/scans/"+row.ID)
	writeJSON(w, http.StatusAccepted, bodyOf(row))
	return nil
}
