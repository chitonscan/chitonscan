package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/chitonscan/chitonscan/internal/audit"
	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/identity"
	"github.com/chitonscan/chitonscan/internal/problem"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/records"
	"github.com/chitonscan/chitonscan/internal/storage"
)

// maxNote is the longest note of a correction, in characters.
const maxNote = 1000

// adminScan is the scan an administrator's action is on. A scan the caller may not see is not found, and anyone who is
// not an administrator is refused.
func (s *Server) adminScan(r *http.Request, p identity.Principal) (*records.Scan, identity.ScanRef, error) {
	row, ref, err := s.scan(r)
	if err != nil {
		return nil, ref, err
	}
	if !p.IsAdmin {
		if err := s.visible(r, p, ref); err != nil {
			return nil, ref, err
		}
		return nil, ref, problem.New(problem.PermissionInsufficient)
	}
	return row, ref, nil
}

// fromRecords is the answer for a correction or delete the row does not allow.
func fromRecords(err error) error {
	switch {
	case errors.Is(err, records.ErrNotFound):
		return problem.New(problem.NotFound)
	case errors.Is(err, records.ErrNotCompleted):
		return problem.New(problem.NotCompleted)
	case errors.Is(err, records.ErrPlacing):
		return problem.New(problem.PlacementPending)
	case errors.Is(err, records.ErrNotPlaced):
		return problem.New(problem.NotPlaced)
	}
	return problem.Down(problem.DepDatabase, err)
}

// correctScan corrects a completed scan's result. The result stays as it was, with the correction beside it; an upload
// in a location is then changed as the location says for the new result.
func (s *Server) correctScan(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	row, ref, err := s.adminScan(r, p)
	if err != nil {
		return err
	}
	var req CorrectRequest
	if err := decode(w, r, &req); err != nil {
		return err
	}
	result, note := string(req.Result), deref(req.Note)
	switch {
	case !req.Result.Valid():
		return problem.With(problem.Schema, "result is clean, pua, infected or unsure")
	case utf8.RuneCountInString(note) > maxNote:
		return problem.With(problem.Schema, "note is at most 1,000 characters")
	}
	ctx := r.Context()
	old := deref(row.CorrectedTo)
	if old == "" {
		old = storage.Result(outcomeOf(row), row.Caution)
	}
	claimed, err := s.Records.Correct(ctx, row.ID,
		records.Correction{Result: result, By: p.Name, ByID: p.UserID, Note: note, At: s.Now().UTC()},
		func(tx pgx.Tx) error {
			return audit.Write(ctx, tx, scanEntry(r, p, audit.ScanCorrect, row,
				scanDetail{From: old, To: result, Note: note}))
		})
	if err != nil {
		return fromRecords(err)
	}
	if claimed {
		// The correction stands whatever becomes of the file: a change that cannot be queued says why on the scan.
		if err := s.queueCorrection(context.WithoutCancel(ctx), row, result); err != nil {
			s.Log.Warn("web: a correction's placement", "scan", row.ID, "err", err)
			if err := s.Records.AbandonChange(context.WithoutCancel(ctx), row.ID, storage.ReasonStorageUnavailable); err != nil {
				return problem.Down(problem.DepDatabase, err)
			}
		}
	}
	return s.accepted(w, r, p, row.ID, ref)
}

// errStays is a file that a correction cannot change: its location is gone, or it cannot be tagged where it is.
var errStays = errors.New("the upload cannot be changed where it is")

// planCorrection is the change of a placed upload for its new result, as its location is set now. The page's account of
// each action and the task that is queued both come from it.
func (s *Server) planCorrection(row *records.Scan, result string) (storage.PlaceTask, config.Location, error) {
	var t storage.PlaceTask
	at, ok, err := keptAt(row)
	if err != nil {
		return t, config.Location{}, err
	}
	loc, found := s.Config().Locations[deref(row.Storage)]
	if !ok || !found {
		return t, loc, errStays
	}
	t = storage.Plan(loc, result)
	t.At, t.Change = at, records.ChangeCorrect
	t.SHA256, t.Size = deref(row.SHA256), derefInt(row.Size)
	switch t.Kind {
	case storage.PlaceTag:
		// Tags are an S3 object's: an upload that was moved to a volume cannot be tagged.
		if at.Path != "" || loc.Flow != config.FlowTag {
			return t, loc, errStays
		}
		signatures := make([]string, len(row.Findings))
		for i, f := range row.Findings {
			signatures[i] = f.Signature
		}
		t.Tags = storage.Tags{Outcome: result, ScanID: row.ID, SHA256: deref(row.SHA256),
			Signatures: storage.JoinSignatures(signatures)}
	case storage.PlaceMove:
		if t.Name = deref(row.Target); t.Name == "" {
			t.Name = row.ID
		}
	}
	return t, loc, nil
}

// queueCorrection queues the change of a claimed upload for its new result.
func (s *Server) queueCorrection(ctx context.Context, row *records.Scan, result string) error {
	t, _, err := s.planCorrection(row, result)
	if err != nil {
		return err
	}
	return s.queueChange(ctx, row.ID, t)
}

// correctable adds to an administrator's detail of a completed scan what a correction or a delete would do to its file,
// and whether the content has a release recorded. A scan whose placement is under way or held has neither.
func (s *Server) correctable(ctx context.Context, p identity.Principal, row *records.Scan, out *ScanDetail) error {
	if !p.IsAdmin || row.State != stateCompleted || row.Placement == placementPending || row.Placement == placementHeld {
		return nil
	}
	if row.SHA256 != nil {
		recorded, err := s.Records.Corrections(ctx, *row.SHA256)
		if err != nil {
			return problem.Down(problem.DepDatabase, err)
		}
		if len(recorded.Signatures)+len(recorded.Reasons) > 0 {
			released := true
			out.Released = &released
		}
	}
	// The same test as the claim of a correction or a delete.
	placed := row.Placement == placementDone && len(row.StoredAt) > 0
	actions := FileActions{Delete: placed}
	if placed && row.SHA256 != nil {
		shared, err := s.Records.SharesFile(ctx, row.ID, *row.SHA256, row.StoredAt)
		if err != nil {
			return problem.Down(problem.DepDatabase, err)
		}
		actions.Shared = shared
	}
	for result, a := range map[string]*FileAction{storage.ResultClean: &actions.Clean, storage.ResultPUA: &actions.Pua,
		storage.ResultInfected: &actions.Infected, storage.ResultUnsure: &actions.Unsure} {
		if !placed {
			a.Action = FileActionActionNone
			continue
		}
		t, _, err := s.planCorrection(row, result)
		switch {
		case errors.Is(err, errStays):
			a.Action = FileActionActionStays
			continue
		case err != nil:
			return err
		}
		switch t.Kind {
		case storage.PlaceTag:
			a.Action = FileActionActionRetag
		case storage.PlaceDelete:
			a.Action = FileActionActionDelete
		case storage.PlaceMove:
			if storage.IsCopy(t.At, t.To, t.Name, row.ID) {
				a.Action = FileActionActionKeep
				continue
			}
			to := t.To.URL
			if to == "" {
				to = t.To.Path
			}
			a.Action, a.To = FileActionActionMove, &to
		}
	}
	out.FileActions = &actions
	return nil
}

func (s *Server) queueChange(ctx context.Context, scanID string, t storage.PlaceTask) error {
	payload, err := json.Marshal(t)
	if err != nil {
		return err
	}
	return s.Queue.Requeue(ctx, queue.Task{Kind: queue.KindPlace, ScanID: scanID, Payload: payload, Volume: t.Volume()})
}

// deleteUpload deletes a scan's upload from its location.
func (s *Server) deleteUpload(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	row, ref, err := s.adminScan(r, p)
	if err != nil {
		return err
	}
	ctx := r.Context()
	if _, err := s.Records.ClaimDelete(ctx, row.ID, func(tx pgx.Tx) error {
		return audit.Write(ctx, tx, scanEntry(r, p, audit.ScanDelete, row, scanDetail{}))
	}); err != nil {
		return fromRecords(err)
	}
	at, _, err := keptAt(row)
	if err != nil {
		return err
	}
	location := deref(row.PlacedTo)
	if location == "" {
		location = deref(row.Storage)
	}
	t := storage.PlaceTask{Kind: storage.PlaceDelete, Location: location, At: at, Change: records.ChangeDelete}
	if err := s.queueChange(context.WithoutCancel(ctx), row.ID, t); err != nil {
		_ = s.Records.AbandonChange(context.WithoutCancel(ctx), row.ID, storage.ReasonStorageUnavailable)
		return problem.Down(problem.DepValkey, err)
	}
	return s.accepted(w, r, p, row.ID, ref)
}

// accepted answers 202 with the scan as it now is.
func (s *Server) accepted(w http.ResponseWriter, r *http.Request, p identity.Principal, id string,
	ref identity.ScanRef) error {
	fresh, err := s.Records.Get(r.Context(), id)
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

// correctionOf is who corrected the scan, or what applied to it; nil for neither.
func correctionOf(row *records.Scan) (*Correction, error) {
	if len(row.Correction) == 0 {
		return nil, nil
	}
	var c Correction
	if err := json.Unmarshal(row.Correction, &c); err != nil {
		return nil, err
	}
	return &c, nil
}
