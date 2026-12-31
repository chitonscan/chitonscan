package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/chitonscan/chitonscan/internal/audit"
	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/identity"
	"github.com/chitonscan/chitonscan/internal/problem"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/records"
	"github.com/chitonscan/chitonscan/internal/storage"
)

// placementHeld is the placement of an upload kept for its user.
const (
	placementHeld    = "held"
	placementPending = "pending"
	placementDone    = "done"
)

// outcomeOf is the result a held upload's destination follows. A scan with no outcome, which is a lost one, is
// failed, and goes where a failed one does.
func outcomeOf(row *records.Scan) string {
	if row.Outcome == nil {
		return queue.OutcomeFailed
	}
	return *row.Outcome
}

// subjectFor is who a held upload's locations are offered to: the caller for their own upload, and for an
// administrator's the user who submitted it, so that it goes only where its owner could have sent it.
func (s *Server) subjectFor(ctx context.Context, p identity.Principal, ref identity.ScanRef) (storage.Subject, error) {
	if s.Identity.IsSubmitter(p, ref) {
		return s.subject(ctx, p)
	}
	username, groups, err := s.Identity.OfferingOf(ctx, ref.UserID)
	return storage.Subject{Username: username, GroupIDs: groups}, err
}

// keptAt is where a held upload is kept, for one in a tag location, and whether it is in one.
func keptAt(row *records.Scan) (storage.At, bool, error) {
	var at storage.At
	if len(row.StoredAt) == 0 {
		return at, false, nil
	}
	if err := json.Unmarshal(row.StoredAt, &at); err != nil {
		return at, false, fmt.Errorf("web: scan %s: stored_at: %w", row.ID, err)
	}
	return at, true, nil
}

// destinations is, for each move location the upload's owner is offered, whether the held upload would be kept or
// deleted there, by the function that also plans a placement when a scan completes, so that the page never works it
// out for itself. An upload in a tag location is tagged where it is, so there is nothing to choose.
func (s *Server) destinations(r *http.Request, p identity.Principal, row *records.Scan,
	ref identity.ScanRef) ([]Destination, error) {
	out := []Destination{}
	if len(row.StoredAt) > 0 {
		return out, nil
	}
	subject, err := s.subjectFor(r.Context(), p, ref)
	if err != nil {
		return nil, fromIdentity(err)
	}
	result := storage.Result(outcomeOf(row), row.Caution)
	for _, loc := range s.Locations.Offered(subject) {
		if loc.Flow != config.FlowMove {
			continue
		}
		to := toKeep
		if storage.Plan(loc, result).Kind == storage.PlaceDelete {
			to = toDelete
		}
		out = append(out, Destination{Storage: loc.Name, To: DestinationTo(to)})
	}
	return out, nil
}

// heldToAct is the scan a move or discard acts on, for its submitter or an administrator: one that does not exist or
// that the caller may not see is not found, and one the caller can see but may not act on is refused.
func (s *Server) heldToAct(r *http.Request, p identity.Principal) (*records.Scan, identity.ScanRef, error) {
	row, ref, err := s.scan(r)
	if err != nil {
		return nil, ref, err
	}
	if !s.Identity.CanAct(p, ref) {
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

// placeScan places a held upload, going by its result as at completion. One kept in a tag location is tagged where it
// is; any other is moved to the move location named, which its owner is offered. A result set to delete makes it a
// discard.
func (s *Server) placeScan(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	row, ref, err := s.heldToAct(r, p)
	if err != nil {
		return err
	}
	at, kept, err := keptAt(row)
	if err != nil {
		return err
	}
	if kept {
		return s.tagHeld(w, r, p, row, ref, at)
	}
	var req PlaceRequest
	if err := decode(w, r, &req); err != nil {
		return err
	}
	name := deref(req.Name)
	subject, err := s.subjectFor(r.Context(), p, ref)
	if err != nil {
		return fromIdentity(err)
	}
	loc, err := s.Locations.Check(req.Storage, name, subject)
	switch {
	case errors.Is(err, storage.ErrNotOffered), err == nil && loc.Flow != config.FlowMove:
		return problem.New(problem.StorageNotOffered)
	case errors.Is(err, storage.ErrBadPath):
		return problem.With(problem.Schema, "the name is relative, with no empty, . or .. segment and no control "+
			"character, at most 255 bytes a segment and 1,024 in all")
	case err != nil:
		return err
	}
	t := storage.Plan(loc, storage.Result(outcomeOf(row), row.Caution))
	if t.Kind == storage.PlaceDelete {
		return s.claimAndQueue(w, r, p, row, ref, storage.PlaceTask{Kind: storage.PlaceDiscard},
			audit.ScanDiscard, scanDetail{})
	}
	if name == "" {
		name = deref(row.Target)
	}
	if name == "" {
		name = row.ID
	}
	t.Name, t.SHA256, t.Size, t.ByUser = name, deref(row.SHA256), derefInt(row.Size), true
	return s.claimAndQueue(w, r, p, row, ref, t, audit.ScanRelease, scanDetail{Storage: req.Storage, Name: name})
}

// tagHeld places a held upload that is kept in a tag location: its location, as it is now, says what its result has
// done to it. A location that has gone, or no longer tags, is not one it can be placed at.
func (s *Server) tagHeld(w http.ResponseWriter, r *http.Request, p identity.Principal, row *records.Scan,
	ref identity.ScanRef, at storage.At) error {
	loc, ok := s.Config().Locations[deref(row.Storage)]
	if !ok || loc.Flow != config.FlowTag {
		return problem.New(problem.StorageNotOffered)
	}
	result := storage.Result(outcomeOf(row), row.Caution)
	t := storage.Plan(loc, result)
	if t.Kind == storage.PlaceDelete {
		return s.claimAndQueue(w, r, p, row, ref, storage.PlaceTask{Kind: storage.PlaceDiscard, At: at},
			audit.ScanDiscard, scanDetail{})
	}
	signatures := make([]string, len(row.Findings))
	for i, f := range row.Findings {
		signatures[i] = f.Signature
	}
	t.At, t.ByUser = at, true
	t.Tags = storage.Tags{Outcome: result, ScanID: row.ID, SHA256: deref(row.SHA256),
		Signatures: storage.JoinSignatures(signatures)}
	return s.claimAndQueue(w, r, p, row, ref, t, audit.ScanRelease, scanDetail{Storage: loc.Name, Name: at.Name})
}

// discardScan discards a held upload.
func (s *Server) discardScan(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	row, ref, err := s.heldToAct(r, p)
	if err != nil {
		return err
	}
	at, _, err := keptAt(row)
	if err != nil {
		return err
	}
	return s.claimAndQueue(w, r, p, row, ref, storage.PlaceTask{Kind: storage.PlaceDiscard, At: at},
		audit.ScanDiscard, scanDetail{})
}

func derefInt(n *int64) int64 {
	if n == nil {
		return 0
	}
	return *n
}

// claimAndQueue takes the held upload, atomically, and queues the task that does the work: the web role never
// touches the working bucket. A scan another request has just taken is not held any more. If the task cannot be
// queued the upload is put back, and the lost-placement check, which counts from the claim, is the backstop. For a
// scan the caller did not submit, action is recorded in the claim's transaction.
func (s *Server) claimAndQueue(w http.ResponseWriter, r *http.Request, p identity.Principal, row *records.Scan,
	ref identity.ScanRef, t storage.PlaceTask, action string, detail scanDetail) error {
	ctx := r.Context()
	var record func(pgx.Tx) error
	if !s.Identity.IsSubmitter(p, ref) {
		record = func(tx pgx.Tx) error {
			return audit.Write(ctx, tx, scanEntry(r, p, action, row, detail))
		}
	}
	switch won, err := s.Records.ClaimHeld(ctx, row.ID, record); {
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
	task := queue.Task{Kind: queue.KindPlace, ScanID: row.ID, Payload: payload, Volume: t.Volume()}
	if err := s.Queue.Requeue(ctx, task); err != nil {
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
