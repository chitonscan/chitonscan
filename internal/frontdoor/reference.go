package frontdoor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/identity"
	"github.com/chitonscan/chitonscan/internal/obs"
	"github.com/chitonscan/chitonscan/internal/problem"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/records"
	"github.com/chitonscan/chitonscan/internal/storage"
)

// maxReferenceBody is the longest body of a reference, in bytes.
const maxReferenceBody = 128 << 10

// referenceRequest is the body of a reference (schemas/scan-request.schema.json). A field that is absent and one that
// is null are the same.
type referenceRequest struct {
	Group           *string         `json:"group"`
	Storage         *string         `json:"storage"`
	Path            *string         `json:"path"`
	ArchivePassword *string         `json:"archivePassword"`
	Metadata        json.RawMessage `json:"metadata"`
}

var referenceFields = []string{"group", "storage", "path", "archivePassword", "metadata"}

// checkStorage is the admission check for a location: it exists, is offered to the caller, allows what is asked, and
// the path is allowed.
func (s *Server) checkStorage(ctx context.Context, p identity.Principal, location, path string,
	need storage.Capability) error {
	username, groups, err := s.Auth.Offering(ctx, p)
	if err != nil {
		return problem.Down(problem.DepDatabase, err)
	}
	err = s.Locations.Check(location, path, need, storage.Subject{Username: username, GroupIDs: groups})
	switch {
	case err == nil:
		return nil
	case errors.Is(err, storage.ErrNotOffered):
		return problem.New(problem.StorageNotOffered)
	case errors.Is(err, storage.ErrCapability):
		return problem.New(problem.StorageCapability)
	case errors.Is(err, storage.ErrBadPath):
		return problem.With(problem.Schema, "the path is relative, with no empty, . or .. segment and no control "+
			"character, at most 255 bytes a segment and 1,024 in all")
	}
	return err
}

// reference answers POST /v1/scans with a JSON body: it admits a scan of an artefact in a storage location and queues
// its preparation, which reads it. It never waits for the result.
func (s *Server) reference(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxReferenceBody))
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		return problem.New(problem.TooLarge)
	case err != nil:
		return problem.New(problem.InvalidJSON)
	}
	var fields map[string]json.RawMessage
	var kind *json.UnmarshalTypeError
	switch err := json.Unmarshal(body, &fields); {
	case err == nil:
	case errors.As(err, &kind):
		return problem.With(problem.Schema, "the body is not a JSON object")
	default:
		return problem.New(problem.InvalidJSON)
	}
	for name := range fields {
		if !slices.Contains(referenceFields, name) {
			return problem.With(problem.Schema, "the body is not a scan request")
		}
	}
	var req referenceRequest
	if err := json.Unmarshal(body, &req); err != nil {
		return problem.With(problem.Schema, "a field has the wrong type")
	}
	switch {
	case req.Storage == nil || req.Path == nil:
		return problem.With(problem.Schema, "storage and path are required")
	case req.Group != nil && !validName(*req.Group):
		return problem.With(problem.Schema, "group is not a group name")
	case req.ArchivePassword != nil && len(*req.ArchivePassword) > maxPassword:
		return problem.With(problem.Schema, "archivePassword is at most 1024 bytes")
	}
	var metadata map[string]string
	if len(req.Metadata) > 0 && !bytes.Equal(req.Metadata, []byte("null")) {
		if metadata, err = metadataOf(req.Metadata); err != nil {
			return err
		}
	}
	row, err := s.admit(r.Context(), p, Submission{
		Group: deref(req.Group), Reference: true, Storage: *req.Storage, Target: *req.Path,
		Passwords: passwordList(req.ArchivePassword), Metadata: metadata,
	})
	return s.accepted202(w, r, row, err)
}

// accepted202 answers a request that has no body to store, for a scan that was admitted or an error that refused
// it: 202 with the scan, and for a job id used before, with the scan that has it. It never waits for the result.
func (s *Server) accepted202(w http.ResponseWriter, r *http.Request, row *records.Scan, err error) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), cleanupTimeout)
	defer cancel()
	var duplicate *duplicateScan
	switch {
	case errors.As(err, &duplicate):
		return s.repeated(ctx, w, duplicate.id)
	case err != nil:
		return err
	}
	s.answer(ctx, w, row, false)
	return nil
}

// admitAsync is the rest of a scan that has no body to store, a webhook's or a reference: the reservation and the row,
// the password, the move to active, and the queuing of its preparation. Once admitted, the scan is carried through
// whether or not the caller stays. Sub.Resume, or the callback address of the webhook, is where its callback goes.
func (s *Server) admitAsync(ctx context.Context, p identity.Principal, owner identity.Owner, sub Submission,
	settings config.Settings) (*records.Scan, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()
	row, err := s.reserve(ctx, p, owner, sub, settings)
	if err != nil {
		return nil, err
	}
	if err := s.insert(ctx, row); err != nil {
		s.giveUp(ctx, row.ID)
		return nil, err
	}
	if len(sub.Passwords) > 0 {
		if err := s.Queue.StorePasswords(ctx, row.ID, sub.Passwords); err != nil {
			s.giveUp(ctx, row.ID)
			return nil, problem.Down(problem.DepValkey, err)
		}
	}
	err = s.Queue.SetPhase(ctx, row.ID, queue.PhaseChange{
		From: queue.PhaseReserved, To: queue.PhaseActive, Set: queue.Job{Stage: queue.StagePrepare, Task: queue.KindPrepare},
	})
	decided := errors.Is(err, queue.ErrAlreadyDecided)
	switch {
	case err == nil || decided:
	case errors.Is(err, queue.ErrNotFound) || errors.Is(err, queue.ErrPhase):
		s.discard(ctx, row.ID) // released by the lost-scan check meanwhile
		return nil, problem.Down(problem.DepValkey, err)
	default:
		s.giveUp(ctx, row.ID)
		return nil, problem.Down(problem.DepValkey, err)
	}

	// The scan is active: it goes on whatever happens to its row or its queuing here.
	if err := s.Records.SetResume(ctx, row.ID, sub.Resume); err != nil {
		s.Log.Warn("frontdoor: resume not written", "scan", row.ID, "error", err)
	}
	obs.ScansRequested.WithLabelValues(row.Via).Inc()
	kind := queue.KindPrepare
	if decided {
		kind = queue.KindFinish
	}
	s.enqueue(ctx, queue.Task{Kind: kind, ScanID: row.ID})
	return row, nil
}

// submitError is the problem for an error of CanSubmit, nil for none.
func submitError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, identity.ErrGroupRequired):
		return problem.New(problem.GroupRequired)
	case errors.Is(err, identity.ErrGroupForbidden):
		return problem.New(problem.GroupForbidden)
	case errors.Is(err, identity.ErrForbidden):
		return problem.New(problem.PermissionInsufficient)
	}
	return problem.Down(problem.DepDatabase, err)
}
