package frontdoor

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/identity"
	"github.com/chitonscan/chitonscan/internal/netguard"
	"github.com/chitonscan/chitonscan/internal/obs"
	"github.com/chitonscan/chitonscan/internal/problem"
	"github.com/chitonscan/chitonscan/internal/queue"
)

const (
	// maxWebhookBody is the longest webhook request body.
	maxWebhookBody = 1 << 20
	// maxURL is the longest address, in characters, and maxToken the longest artefact host credential, in bytes.
	maxURL   = 2048
	maxToken = 8 << 10
)

var jobIDPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// webhookRequest is the body of POST /v1/webhook (schemas/webhook-request.schema.json). A field that is absent and one
// that is null are the same.
type webhookRequest struct {
	JobID           *string `json:"jobId"`
	ArtefactURL     *string `json:"artefactUrl"`
	ArtifactURL     *string `json:"artifactUrl"`
	CallbackURL     *string `json:"callbackUrl"`
	Token           *string `json:"token"`
	ExpiresAt       *string `json:"expiresAt"`
	Group           *string `json:"group"`
	ArchivePassword *string `json:"archivePassword"`
	Storage         *string `json:"storage"`
	Path            *string `json:"path"`
}

// duplicateScan is a webhook whose jobId this owner used within 24 hours: the answer is the scan that has it.
type duplicateScan struct{ id string }

func (d *duplicateScan) Error() string { return "frontdoor: a repeated job id" }

// webhook answers POST /v1/webhook: it admits the scan and queues its preparation, which fetches the artefact. It
// never waits for the result, which the callback carries.
func (s *Server) webhook(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	// A callback is signed with a token's key, which a session has none of.
	if p.Kind == identity.KindSession || p.TokenID == "" {
		return problem.New(problem.PermissionInsufficient)
	}
	req, err := s.readWebhook(w, r)
	if err != nil {
		return err
	}
	settings := s.Config().Settings
	artefact, expires, err := s.checkWebhook(req, settings, time.Now())
	if err != nil {
		return err
	}
	owner, err := s.Auth.CanSubmit(r.Context(), p, deref(req.Group))
	switch {
	case errors.Is(err, identity.ErrGroupRequired):
		return problem.New(problem.GroupRequired)
	case errors.Is(err, identity.ErrGroupForbidden):
		return problem.New(problem.GroupForbidden)
	case errors.Is(err, identity.ErrForbidden):
		return problem.New(problem.PermissionInsufficient)
	case err != nil:
		return problem.Down(problem.DepDatabase, err)
	}
	record, err := queue.Webhook{URL: artefact, Token: deref(req.Token), CallbackURL: *req.CallbackURL,
		KeyID: p.TokenID}.Encode()
	if err != nil {
		return err
	}

	// Once admitted, the scan is carried through whether or not the client stays.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), cleanupTimeout)
	defer cancel()
	u := upload{webhook: &webhookJob{jobID: deref(req.JobID), expiresAt: expires, record: record}}
	row, err := s.reserve(ctx, p, owner, u, settings)
	var duplicate *duplicateScan
	if errors.As(err, &duplicate) {
		return s.repeated(ctx, w, duplicate.id)
	}
	if err != nil {
		return err
	}
	if err := s.insert(ctx, row); err != nil {
		s.giveUp(ctx, row.ID)
		return err
	}
	if password := deref(req.ArchivePassword); password != "" {
		if err := s.Queue.StorePassword(ctx, row.ID, password); err != nil {
			s.giveUp(ctx, row.ID)
			return problem.Down(problem.DepValkey, err)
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
		return problem.Down(problem.DepValkey, err)
	default:
		s.giveUp(ctx, row.ID)
		return problem.Down(problem.DepValkey, err)
	}

	// The scan is active: it goes on whatever happens to its row or its queuing here.
	if err := s.Records.SetResume(ctx, row.ID, *req.CallbackURL); err != nil {
		s.Log.Warn("frontdoor: resume not written", "scan", row.ID, "error", err)
	}
	obs.ScansRequested.WithLabelValues(viaWebhook).Inc()
	kind := queue.KindPrepare
	if decided {
		kind = queue.KindFinish
	}
	s.enqueue(ctx, queue.Task{Kind: kind, ScanID: row.ID})
	s.answer(ctx, w, row, false)
	return nil
}

// repeated answers a webhook whose jobId was used before: 202 with that scan, and nothing is started.
func (s *Server) repeated(ctx context.Context, w http.ResponseWriter, id string) error {
	row, err := s.Records.Get(ctx, id)
	if err != nil {
		return problem.Down(problem.DepDatabase, err)
	}
	s.answer(ctx, w, row, false)
	return nil
}

// readWebhook reads and decodes the request body, refusing what is not the schema's.
func (s *Server) readWebhook(w http.ResponseWriter, r *http.Request) (*webhookRequest, error) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxWebhookBody))
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		return nil, problem.New(problem.TooLarge)
	case err != nil:
		return nil, problem.New(problem.InvalidJSON)
	}
	// The names are matched exactly, as the schema does; the decoder alone would match callbackurl.
	var fields map[string]json.RawMessage
	var kind *json.UnmarshalTypeError
	switch err := json.Unmarshal(body, &fields); {
	case err == nil:
	case errors.As(err, &kind):
		return nil, problem.With(problem.Schema, "the body is not a JSON object")
	default: // not JSON, empty, or data after the value
		return nil, problem.New(problem.InvalidJSON)
	}
	for name := range fields {
		if !slices.Contains(webhookFields, name) {
			return nil, problem.With(problem.Schema, "the body is not a webhook request")
		}
	}
	var req webhookRequest
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, problem.With(problem.Schema, "a field has the wrong type")
	}
	return &req, nil
}

// webhookFields are the names the schema allows.
var webhookFields = []string{"jobId", "artefactUrl", "artifactUrl", "callbackUrl", "token", "expiresAt", "group",
	"archivePassword", "storage", "path"}

// checkWebhook checks a decoded request as the schema and the system design say, and returns the artefact's address
// and when the job expires.
func (s *Server) checkWebhook(req *webhookRequest, settings config.Settings, now time.Time) (string, time.Time, error) {
	bad := func(detail string) (string, time.Time, error) {
		return "", time.Time{}, problem.With(problem.Schema, detail)
	}
	if req.CallbackURL == nil || req.ExpiresAt == nil {
		return bad("callbackUrl and expiresAt are required")
	}
	if req.ArtefactURL != nil && req.ArtifactURL != nil {
		return bad("give artefactUrl or its alias artifactUrl, not both")
	}
	artefact := req.ArtefactURL
	if artefact == nil {
		artefact = req.ArtifactURL
	}
	byReference := req.Storage != nil || req.Path != nil
	switch {
	case artefact != nil && byReference:
		return bad("give an artefactUrl, or a storage and a path")
	case artefact == nil && (req.Storage == nil || req.Path == nil):
		return bad("an artefactUrl, or a storage and a path, is required")
	}
	for _, u := range []*string{artefact, req.CallbackURL} {
		if u != nil && (*u == "" || utf8.RuneCountInString(*u) > maxURL) {
			return bad("an address is 1 to 2,048 characters")
		}
	}
	switch {
	case req.Token != nil && len(*req.Token) > maxToken:
		return bad("token is at most 8 KiB")
	case req.JobID != nil && !jobIDPattern.MatchString(*req.JobID):
		return bad("jobId is 1 to 128 of A-Z, a-z, 0-9, dot, colon, underscore and hyphen")
	case req.ArchivePassword != nil && len(*req.ArchivePassword) > maxPassword:
		return bad("archivePassword is at most 1024 bytes")
	case req.Group != nil && !validName(*req.Group):
		return bad("group is not a group name")
	}
	expires, err := time.Parse(time.RFC3339, *req.ExpiresAt)
	if err != nil {
		return bad("expiresAt is a date and time")
	}
	if byReference {
		return "", time.Time{}, problem.New(problem.StorageNotOffered) // no location can exist yet
	}
	for _, u := range []string{*artefact, *req.CallbackURL} {
		if _, err := s.Addresses.CheckURL(u); errors.Is(err, netguard.ErrHostNotAllowed) {
			return "", time.Time{}, problem.New(problem.HostNotAllowed)
		} else if err != nil {
			return "", time.Time{}, problem.New(problem.BadAddress)
		}
	}
	switch {
	case !expires.After(now):
		return "", time.Time{}, problem.New(problem.Expired)
	case expires.After(now.Add(time.Duration(settings.WebhookMaxExpiry))):
		return "", time.Time{}, problem.New(problem.BadExpiry)
	}
	return *artefact, expires, nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
