package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/chitonscan/chitonscan/internal/identity"
	"github.com/chitonscan/chitonscan/internal/problem"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/records"
	"github.com/chitonscan/chitonscan/internal/storage"
)

// placementHeld is the placement of an upload kept for its user.
const placementHeld = "held"

// outcomeOf is the result a held upload's destination follows. A scan with no outcome, which is a lost one, is
// failed, and goes where a failed one does.
func outcomeOf(row *records.Scan) string {
	if row.Outcome == nil {
		return queue.OutcomeFailed
	}
	return *row.Outcome
}

// destinations is, for each location the caller is offered, where the held upload would land if moved there. It is
// computed by storage.Destination, which also plans a placement when a scan completes, so that the page never works
// it out for itself.
func (s *Server) destinations(r *http.Request, p identity.Principal, row *records.Scan) ([]Destination, error) {
	subject, err := s.subject(r.Context(), p)
	if err != nil {
		return nil, fromIdentity(err)
	}
	out := []Destination{}
	for _, loc := range s.Locations.Offered(subject) {
		if loc.Deliver {
			out = append(out, Destination{Storage: loc.Name, To: storage.Destination(loc, outcomeOf(row), row.Caution)})
		}
	}
	return out, nil
}

// heldBySubmitter is the scan a move or discard acts on, for the scan's submitter alone: one that does not exist or
// that the caller may not see is not found, and one the caller can see but did not submit is refused.
func (s *Server) heldBySubmitter(r *http.Request, p identity.Principal) (*records.Scan, identity.ScanRef, error) {
	row, ref, err := s.scan(r)
	if err != nil {
		return nil, ref, err
	}
	if !s.Identity.IsSubmitter(p, ref) {
		if err := s.visible(r, p, ref); err != nil {
			return nil, ref, err
		}
		return nil, ref, problem.New(problem.PermissionInsufficient)
	}
	if row.Placement != placementHeld {
		return nil, ref, problem.New(problem.NotHeld)
	}
	return row, ref, nil
}

// placeScan moves a held upload to a location the user is offered. Where it goes follows its result, as at
// completion: the location is the clean target, and storage.Destination gives the rest. A destination of delete makes
// the move a discard.
func (s *Server) placeScan(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	row, ref, err := s.heldBySubmitter(r, p)
	if err != nil {
		return err
	}
	var req PlaceRequest
	if err := decode(w, r, &req); err != nil {
		return err
	}
	name := deref(req.Name)
	subject, err := s.subject(r.Context(), p)
	if err != nil {
		return fromIdentity(err)
	}
	switch err := s.Locations.Check(req.Storage, name, storage.Deliver, subject); {
	case err == nil:
	case errors.Is(err, storage.ErrNotOffered):
		return problem.New(problem.StorageNotOffered)
	case errors.Is(err, storage.ErrCapability):
		return problem.New(problem.StorageCapability)
	case errors.Is(err, storage.ErrBadPath):
		return problem.With(problem.Schema, "the name is relative, with no empty, . or .. segment and no control "+
			"character, at most 255 bytes a segment and 1,024 in all")
	default:
		return err
	}
	loc, _ := s.Locations.Location(req.Storage) // Check found it
	to := storage.Destination(loc, outcomeOf(row), row.Caution)
	if to == "delete" {
		return s.claimAndQueue(w, r, p, row, ref, storage.PlaceTask{Kind: storage.PlaceDiscard})
	}
	if name == "" {
		name = deref(row.Target)
	}
	if name == "" {
		name = row.ID
	}
	return s.claimAndQueue(w, r, p, row, ref, storage.PlaceTask{Kind: storage.PlaceDeliver, To: to, Name: name,
		SHA256: deref(row.SHA256), Size: derefInt(row.Size), ByUser: true})
}

// discardScan discards a held upload.
func (s *Server) discardScan(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	row, ref, err := s.heldBySubmitter(r, p)
	if err != nil {
		return err
	}
	return s.claimAndQueue(w, r, p, row, ref, storage.PlaceTask{Kind: storage.PlaceDiscard})
}

func derefInt(n *int64) int64 {
	if n == nil {
		return 0
	}
	return *n
}

// claimAndQueue takes the held upload, atomically, and queues the task that does the work: the web role never
// touches the working bucket. A scan another request has just taken is not held any more. If the task cannot be
// queued the upload is put back, and the lost-placement check, which counts from the claim, is the backstop.
func (s *Server) claimAndQueue(w http.ResponseWriter, r *http.Request, p identity.Principal, row *records.Scan,
	ref identity.ScanRef, t storage.PlaceTask) error {
	ctx := r.Context()
	switch won, err := s.Records.ClaimHeld(ctx, row.ID); {
	case err != nil:
		return problem.Down(problem.DepDatabase, err)
	case !won:
		return problem.New(problem.NotHeld)
	}
	payload, err := json.Marshal(t)
	if err != nil {
		_ = s.Records.Unclaim(ctx, row.ID)
		return err
	}
	if err := s.Queue.Requeue(ctx, queue.Task{Kind: queue.KindPlace, ScanID: row.ID, Payload: payload}); err != nil {
		_ = s.Records.Unclaim(context.WithoutCancel(ctx), row.ID)
		return problem.Down(problem.DepValkey, err)
	}
	fresh, err := s.Records.Get(ctx, row.ID)
	if err != nil {
		return problem.Down(problem.DepDatabase, err)
	}
	out, err := s.detail(r, p, fresh, ref)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusAccepted, out)
	return nil
}
