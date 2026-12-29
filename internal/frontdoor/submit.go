package frontdoor

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"os"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/identity"
	"github.com/chitonscan/chitonscan/internal/obs"
	"github.com/chitonscan/chitonscan/internal/problem"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/records"
	"github.com/chitonscan/chitonscan/internal/storage"
	"github.com/chitonscan/chitonscan/internal/store"
)

const (
	// framing is how much longer than the artefact a multipart body may say it is, before it is read.
	framing = 1 << 20
	// maxPassword is the longest archive password, in bytes.
	maxPassword = 1024
	// maxPasswords is how many archive passwords a scan may have, which are tried in the order given.
	maxPasswords = 10
	// maxName is the longest file name, in characters.
	maxName = 255
	// cleanupTimeout bounds what follows an upload, which goes on though the client may have gone.
	cleanupTimeout = 30 * time.Second
)

// upload is one upload or stream being submitted.
type upload struct {
	boundary string // empty for a stream
	name     string // the name parameter
	async    bool
	// storage is the location the upload is given to, if any; target is the upload's name.
	storage, target string
	metadata        map[string]string
}

// parse reads the query parameters and the content type.
func parse(r *http.Request) (upload, error) {
	q := r.URL.Query()
	u := upload{name: q.Get("name")}
	switch q.Get("async") {
	case "", "false":
	case "true":
		u.async = true
	default:
		return u, problem.With(problem.Schema, "async is true or false")
	}
	if !validName(u.name) {
		return u, problem.With(problem.Schema, "name is at most 255 characters, none of them a control character")
	}
	var err error
	switch values := r.Header.Values("metadata"); len(values) {
	case 0:
	case 1:
		if u.metadata, err = ParseMetadata(values[0]); err != nil {
			return u, err
		}
	default:
		return u, problem.With(problem.Schema, "metadata is given once")
	}
	// A session's upload is given to a storage location, which admit requires; a token's may be.
	if u.storage = q.Get("storage"); u.storage != "" {
		u.target = u.name
	}
	mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	switch {
	case err == nil && mediaType == "multipart/form-data" && params["boundary"] != "":
		u.boundary = params["boundary"]
	case err == nil && mediaType == "application/octet-stream":
	default:
		return u, problem.New(problem.UnsupportedMediaType)
	}
	return u, nil
}

func validName(name string) bool {
	return utf8.ValidString(name) && utf8.RuneCountInString(name) <= maxName &&
		!strings.ContainsFunc(name, unicode.IsControl)
}

// submit answers POST /v1/scans with an upload or a stream: it reads the request, admits the scan as Submit does, and
// answers with the result if it comes within api.sync_wait, and otherwise with 202.
func (s *Server) submit(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	u, err := parse(r)
	if err != nil {
		return err
	}
	sub := Submission{
		Name: u.name, Group: r.URL.Query().Get("group"), Storage: u.storage, Target: u.target,
		Boundary: u.boundary, Body: r.Body, Length: r.ContentLength, Metadata: u.metadata,
		SetReadDeadline: http.NewResponseController(w).SetReadDeadline,
	}
	var waiter queue.Waiter
	if !u.async {
		sub.Waiter = &waiter
	}
	row, err := s.admit(r.Context(), p, sub)
	if waiter != nil {
		defer func() { _ = waiter.Close() }()
	}
	if err != nil {
		return err
	}
	s.reply(w, r, row, waiter)
	return nil
}

// received is a body that has been stored: its hashes and, for one written to a tag location, where.
type received struct {
	store.Hashes
	at storage.At
}

// receiveOne takes one of the pod's upload places, admits the scan and stores its body. On any failure the scan is
// given up.
func (s *Server) receiveOne(
	ctx context.Context,
	p identity.Principal,
	owner identity.Owner,
	sub Submission,
	loc config.Location,
	settings config.Settings,
) (*records.Scan, received, error) {
	select {
	case s.uploads <- struct{}{}:
		defer func() { <-s.uploads }()
	default:
		return nil, received{}, problem.New(problem.Uploads)
	}

	row, err := s.reserve(ctx, p, owner, sub, settings)
	if err != nil {
		return nil, received{}, err
	}
	got, inserted, err := s.receive(ctx, row, sub, loc, int64(settings.ScanMaxTotalBytes))
	if err != nil {
		if !s.giveUp(ctx, row) && inserted {
			// Decided while it was arriving, which only a cancel does: it is finished, not given up.
			s.accepted(ctx, row, sub.Resume)
		}
		return nil, received{}, err
	}
	return row, got, nil
}

func nonEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// reserve takes the scan's place in the queue, before its body is read, and returns the row it is to have.
func (s *Server) reserve(ctx context.Context, p identity.Principal, owner identity.Owner, sub Submission,
	settings config.Settings) (*records.Scan, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return nil, fmt.Errorf("frontdoor: a scan id: %w", err)
	}
	ownerID := owner.Group
	if ownerID == "" {
		ownerID = owner.ID
	}
	submitter := p.TokenID
	if submitter == "" {
		submitter = p.UserID
	}
	via := sub.Via
	switch {
	case via != "":
	case p.Kind == identity.KindSession:
		via = viaUI
	default:
		via = viaAPI
	}
	now := time.Now()
	res := queue.Reservation{
		ScanID: id.String(), Owner: ownerID, QueueLimit: settings.AdmissionQueueLimit,
		OwnerShare: settings.AdmissionOwnerShare,
		Record: queue.Job{Group: owner.Group, Submitter: submitter, Via: via, Storage: sub.Storage, Target: sub.Target,
			QueuedUntil: now.Add(time.Duration(settings.ScanMaxWait)).Unix()},
	}
	if hook := sub.Webhook; hook != nil {
		res.JobID = hook.JobID
		res.Record.WebhookJSON, res.Record.ExpiresAt = hook.Record, hook.ExpiresAt.Unix()
	}
	err = s.Queue.Reserve(ctx, res)
	var duplicate *queue.DuplicateError
	switch {
	case errors.As(err, &duplicate):
		return nil, &duplicateScan{id: duplicate.ScanID}
	case errors.Is(err, queue.ErrInProgress):
		return nil, problem.New(problem.InProgress)
	case errors.Is(err, queue.ErrQueueFull):
		return nil, problem.New(problem.QueueFull)
	case errors.Is(err, queue.ErrOwnerShare):
		return nil, problem.New(problem.OwnerShare)
	case err != nil:
		return nil, problem.Down(problem.DepValkey, err)
	}
	row := &records.Scan{
		ID: id.String(), GroupID: nonEmpty(owner.Group), Via: via, State: "received", UserID: nonEmpty(owner.ID),
		TokenID: nonEmpty(p.TokenID), Submitter: p.Name, FileName: nonEmpty(sub.Name), Placement: placementNone,
		Storage: nonEmpty(sub.Storage), Target: nonEmpty(sub.Target), ReceivedAt: now.UTC(),
		Metadata: sub.Metadata,
	}
	if sub.Webhook != nil {
		row.CallerJobID = nonEmpty(sub.Webhook.JobID)
	}
	return row, nil
}

// insert writes the row of a reserved scan.
func (s *Server) insert(ctx context.Context, row *records.Scan) error {
	if err := s.Records.Insert(ctx, row); err != nil {
		return problem.Down(problem.DepDatabase, err)
	}
	return nil
}

// bodyReader remembers a failure of the request's body, to tell it from a failure to store what it gave.
type bodyReader struct {
	r   io.Reader
	err error
}

func (b *bodyReader) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		b.err = err
	}
	return n, err
}

// receive inserts the scan's row and stores its artefact, in a tag location or the working bucket, within
// upload_timeout. A multipart upload's row is inserted
// once the file part's header has been read, so that it has the file name. It reports whether the row was inserted.
func (s *Server) receive(reqCtx context.Context, row *records.Scan, sub Submission, loc config.Location,
	max int64) (received, bool, error) {
	none := received{}
	ctx, cancel := context.WithTimeout(reqCtx, s.uploadTimeout)
	defer cancel()
	// A read that is waiting for the client does not see the context.
	if setDeadline := sub.SetReadDeadline; setDeadline != nil {
		if err := setDeadline(time.Now().Add(s.uploadTimeout)); err != nil && !errors.Is(err, http.ErrNotSupported) {
			return none, false, fmt.Errorf("frontdoor: the upload's deadline: %w", err)
		}
		defer func() { _ = setDeadline(time.Time{}) }()
	}

	body := &bodyReader{r: sub.Body}
	// failed says why the upload failed, from what failed.
	failed := func(err error) error {
		switch {
		case errors.Is(body.err, os.ErrDeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded):
			return problem.New(problem.UploadTimeout)
		case body.err != nil || reqCtx.Err() != nil:
			return &problem.Error{Code: problem.Schema, Detail: "the body could not be read to its end", Err: err}
		}
		return err
	}

	var artefact io.Reader = body
	var parts *multipart.Reader
	if sub.Boundary != "" {
		parts = multipart.NewReader(body, sub.Boundary)
		part, err := s.filePart(ctx, parts, row.ID)
		if err != nil {
			return none, false, failed(err)
		}
		if !validName(part.FileName()) {
			return none, false, problem.With(
				problem.Schema,
				"the file name is at most 255 characters, with no control character",
			)
		}
		// The name parameter, already on the row, is kept in place of the file's.
		if row.FileName == nil {
			row.FileName = nonEmpty(part.FileName())
		}
		artefact = part
	}
	if err := s.insert(ctx, row); err != nil {
		return none, false, failed(err)
	}
	if len(sub.Passwords) > 0 {
		if err := s.Queue.StorePasswords(ctx, row.ID, sub.Passwords); err != nil {
			return none, true, problem.Down(problem.DepValkey, err)
		}
	}

	source := &bodyReader{r: artefact}
	var got received
	var err error
	if loc.Flow == config.FlowTag {
		got.at, got.Hashes, err = s.Locations.Store(ctx, loc, sub.Target, row.ID, source, max)
	} else {
		got.Hashes, err = s.Store.Put(ctx, "artefacts/"+row.ID+"/original", source, max)
	}
	switch {
	case errors.Is(err, store.ErrTooLarge):
		return none, true, problem.New(problem.TooLarge)
	case errors.Is(err, storage.ErrTargetExists):
		return none, true, problem.New(problem.TargetExists)
	case err != nil && source.err != nil && body.err == nil:
		// The part ended badly though the body did not: the multipart framing is wrong.
		return none, true, failed(&problem.Error{Code: problem.Schema, Detail: "the multipart body is malformed",
			Err: err})
	case err != nil:
		if body.err == nil && ctx.Err() == nil {
			return none, true, problem.Down(problem.DepS3, err)
		}
		return none, true, failed(err)
	}
	if loc.Flow == config.FlowTag {
		// The row has it first, so that a failure from here on deletes it from where it is.
		if row.StoredAt, err = json.Marshal(got.at); err != nil {
			return none, true, fmt.Errorf("frontdoor: the upload's address: %w", err)
		}
		if err := s.Records.SetStored(ctx, row.ID, row.StoredAt); err != nil {
			return none, true, failed(problem.Down(problem.DepDatabase, err))
		}
	}
	if parts != nil {
		if _, err := parts.NextRawPart(); !errors.Is(err, io.EOF) {
			return none, true, failed(problem.With(problem.Schema, "the file part is the last"))
		}
	}
	return got, true, nil
}

// filePart reads a multipart body up to its file, keeping the archive password given before it.
func (s *Server) filePart(ctx context.Context, parts *multipart.Reader, id string) (*multipart.Part, error) {
	malformed := problem.With(problem.Schema, "a multipart body is an optional archivePassword part and then a file part")
	// Raw: a part's Content-Transfer-Encoding is not to change the artefact's bytes.
	part, err := parts.NextRawPart()
	if err != nil {
		return nil, malformed
	}
	if part.FormName() == "archivePassword" {
		password, err := io.ReadAll(io.LimitReader(part, maxPassword+1))
		if err != nil || len(password) > maxPassword {
			return nil, problem.With(problem.Schema, "archivePassword is at most 1024 bytes")
		}
		if len(password) > 0 {
			if err := s.Queue.StorePasswords(ctx, id, []string{string(password)}); err != nil {
				return nil, problem.Down(problem.DepValkey, err)
			}
		}
		if part, err = parts.NextRawPart(); err != nil {
			return nil, malformed
		}
	}
	if part.FormName() != "file" {
		return nil, malformed
	}
	return part, nil
}

// giveUp takes back the reservation of an upload that failed, with its row and what was stored. It returns false for a
// scan that has been decided meanwhile, which is not given up. Whatever it cannot do, the lost-scan check does.
func (s *Server) giveUp(ctx context.Context, row *records.Scan) bool {
	id := row.ID
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()
	err := s.Queue.Release(ctx, id)
	switch {
	case errors.Is(err, queue.ErrAlreadyDecided):
		s.enqueue(ctx, queue.Task{Kind: queue.KindFinish, ScanID: id})
		return false
	case err != nil && !errors.Is(err, queue.ErrNotFound):
		s.Log.Warn("frontdoor: a reservation not released", "scan", id, "error", err)
		return true
	}
	s.discard(ctx, row)
	return true
}

// discard deletes the row and the objects of a scan that was never accepted, from wherever they were stored.
func (s *Server) discard(ctx context.Context, row *records.Scan) {
	id := row.ID
	if len(row.StoredAt) > 0 {
		var at storage.At
		err := json.Unmarshal(row.StoredAt, &at)
		if err == nil {
			err = s.Locations.Delete(ctx, at)
		}
		if err != nil {
			s.Log.Warn("frontdoor: a released scan's upload not deleted", "scan", id, "error", err)
		}
	}
	if err := s.Records.Delete(ctx, id); err != nil {
		s.Log.Warn("frontdoor: a released scan's row not deleted", "scan", id, "error", err)
	}
	if err := s.Store.DeleteScan(ctx, id, false); err != nil {
		s.Log.Warn("frontdoor: a released scan's objects not deleted", "scan", id, "error", err)
	}
}

// accepted writes what makes the row one of an accepted scan, for a scan that is already decided: its resume, which is
// the address of its callback, if it has one.
func (s *Server) accepted(ctx context.Context, row *records.Scan, resume string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()
	if err := s.Records.SetResume(ctx, row.ID, resume); err != nil {
		s.Log.Warn("frontdoor: resume not written", "scan", row.ID, "error", err)
	}
}

func (s *Server) enqueue(ctx context.Context, t queue.Task) {
	// A task that is not queued is queued by the lost-scan check.
	if err := s.Queue.Enqueue(ctx, t); err != nil {
		s.Log.Warn("frontdoor: task not queued", "scan", t.ScanID, "kind", t.Kind, "error", err)
	}
}

// finish moves a stored upload to active and queues it. It subscribes to the scan's end before it queues it when the
// caller asked to wait and the scan is small enough, so that the end cannot be missed.
func (s *Server) finish(ctx context.Context, sub Submission, row *records.Scan, hashes received,
	settings config.Settings) (*records.Scan, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()

	err := s.Queue.SetPhase(ctx, row.ID, queue.PhaseChange{
		From: queue.PhaseReserved, To: queue.PhaseActive,
		SHA256: hex.EncodeToString(hashes.SHA256), SHA1: hex.EncodeToString(hashes.SHA1),
		MD5: hex.EncodeToString(hashes.MD5), Size: hashes.Size, Entropy: hashes.Entropy,
		// Set only for an upload in a tag location: the name it is kept under, and its ETag.
		Set: queue.Job{Stage: queue.StagePrepare, Task: queue.KindPrepare, Target: hashes.at.Name, ETag: hashes.at.ETag},
	})
	decided := errors.Is(err, queue.ErrAlreadyDecided)
	switch {
	case err == nil || decided:
	case errors.Is(err, queue.ErrNotFound) || errors.Is(err, queue.ErrPhase):
		// The lost-scan check released it, which it does only after upload_timeout.
		s.discard(ctx, row)
		return nil, problem.New(problem.UploadTimeout)
	default:
		s.giveUp(ctx, row)
		return nil, problem.Down(problem.DepValkey, err)
	}

	// The scan is stored and active: it goes on whatever happens to its row here.
	if err := s.Records.SetResume(ctx, row.ID, sub.Resume); err != nil {
		s.Log.Warn("frontdoor: resume not written", "scan", row.ID, "error", err)
	}
	obs.ScansRequested.WithLabelValues(row.Via).Inc()
	if decided {
		s.enqueue(ctx, queue.Task{Kind: queue.KindFinish, ScanID: row.ID})
		return row, nil
	}

	// Subscribing comes before queuing, so that the scan's end cannot be missed.
	var waiter queue.Waiter
	if sub.Waiter != nil && hashes.Size <= int64(settings.APISyncMax) {
		waiter, err = s.Queue.Subscribe(ctx, row.ID)
		if err != nil {
			s.Log.Warn("frontdoor: not waiting for the result", "scan", row.ID, "error", err)
			waiter = nil
		}
	}
	if err := s.Queue.Enqueue(ctx, queue.Task{Kind: queue.KindPrepare, ScanID: row.ID}); err != nil {
		s.Log.Warn("frontdoor: task not queued", "scan", row.ID, "kind", queue.KindPrepare, "error", err)
		if waiter != nil {
			_ = waiter.Close()
			waiter = nil
		}
	}
	if waiter != nil {
		*sub.Waiter = waiter
	}
	return row, nil
}

// reply answers a request for an upload that has been admitted: with the result if it comes within api.sync_wait, and
// otherwise with 202. waiter is the scan's end if the request is to wait for it, and nil for a scan that was decided
// while it arrived or was not queued.
func (s *Server) reply(w http.ResponseWriter, r *http.Request, row *records.Scan, waiter queue.Waiter) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), cleanupTimeout)
	defer cancel()
	if waiter == nil {
		s.answer(ctx, w, row, false)
		return
	}
	settings := s.Config().Settings
	wait, done := context.WithTimeout(r.Context(), time.Duration(settings.APISyncWait))
	defer done()
	defer context.AfterFunc(s.stop, done)()
	err := waiter.Wait(wait)
	if r.Context().Err() != nil {
		return // the client has gone
	}
	reason := "sync_wait"
	switch {
	case s.stop.Err() != nil:
		reason = "stopping"
	case err != nil && wait.Err() == nil:
		s.Log.Warn("frontdoor: waiting for the result", "scan", row.ID, "error", err)
		reason = "valkey"
	}
	// ctx has run since before the wait, which may be longer than it.
	after, end := context.WithTimeout(context.WithoutCancel(r.Context()), cleanupTimeout)
	defer end()
	if !s.answer(after, w, row, true) {
		obs.AdmissionDeferred.WithLabelValues(reason).Inc()
	}
}

// answer gives the scan: 200 once it has completed, if the request may wait for that, and otherwise 202 with where to
// ask again. It reports whether the answer was the result.
func (s *Server) answer(ctx context.Context, w http.ResponseWriter, row *records.Scan, waited bool) bool {
	got, err := s.Records.Get(ctx, row.ID)
	if err != nil {
		// The scan is accepted whatever happens here.
		s.Log.Warn("frontdoor: the scan not read for its answer", "scan", row.ID, "error", err)
		got = row
	}
	if waited && got.State == stateCompleted {
		writeJSON(w, http.StatusOK, bodyOf(got))
		return true
	}
	w.Header().Set("Location", "/v1/scans/"+row.ID)
	writeJSON(w, http.StatusAccepted, bodyOf(got))
	return false
}
