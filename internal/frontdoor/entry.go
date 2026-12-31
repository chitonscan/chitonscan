package frontdoor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/identity"
	"github.com/chitonscan/chitonscan/internal/netguard"
	"github.com/chitonscan/chitonscan/internal/problem"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/records"
	"github.com/chitonscan/chitonscan/internal/storage"
)

// ViaMetadefender is the via of a scan that came in through the MetaDefender emulation.
const ViaMetadefender = "metadefender"

// Submission is one scan asked for, whatever dialect the request was written in: the /v1 API and the emulation each
// parse their requests into it, and Submit admits it.
type Submission struct {
	// Via is how the scan was requested: ViaMetadefender, or "" for the API (a token) or the web interface (a session).
	Via string
	// Name is the file name kept on the record, at most 255 characters with no control character. Group is the group
	// asked for, or "".
	Name, Group string

	// Body is the artefact of an upload, Length how long it is declared to be (-1 when it is not), and Boundary the
	// boundary of a multipart body, whose archive password part comes before its file part. A submission with no Body
	Body     io.Reader
	Length   int64
	Boundary string
	// SetReadDeadline sets the deadline for reading the body; the upload's timeout is put on it. It may be nil.
	SetReadDeadline func(time.Time) error

	// Storage is the location an upload is given to, and Target the name it is kept under, "" for the scan id.
	Storage, Target string
	// Webhook is what a scan of an artefact that is fetched adds to its reservation.
	Webhook *Hook

	// Passwords are the archive passwords of a scan whose body is not multipart, or of one with no body, in the order
	// they are tried: at most maxPasswords, each at most maxPassword bytes.
	Passwords []string
	// Resume is the address of the callback, for a scan that has none in its Webhook.
	Resume string
	// Metadata is what the submission says the file belongs to, already checked by ParseMetadata, or nil.
	Metadata map[string]string

	// Waiter, if set, is given the scan's end when Submit has subscribed to it: before the scan is queued, if the scan
	// is no larger than api.sync_max. The caller closes it.
	Waiter *queue.Waiter
}

// Hook is what a scan with an artefact to fetch adds to its reservation and its row.
type Hook struct {
	JobID     string
	ExpiresAt time.Time
	Record    string // the job record's webhook field
	URL       string // the artefact's address, which admit checks
}

// Submit admits a scan as the API does, from the owner to the queuing of its preparation, and returns its id. For a
// job id the owner has used within 24 hours it returns the id of that scan and starts nothing. It does not wait for
// the result, whatever sub.Waiter says.
func (s *Server) Submit(ctx context.Context, p identity.Principal, sub Submission) (string, error) {
	sub.Waiter = nil
	row, err := s.admit(ctx, p, sub)
	var duplicate *duplicateScan
	if errors.As(err, &duplicate) {
		return duplicate.id, nil
	}
	if err != nil {
		return "", err
	}
	return row.ID, nil
}

// admit is Submit, which also answers a request that waits for the result, through sub.Waiter and the scan's row.
func (s *Server) admit(ctx context.Context, p identity.Principal, sub Submission) (*records.Scan, error) {
	settings := s.Config().Settings
	upload := sub.Body != nil
	switch {
	case !upload && sub.Webhook == nil:
		return nil, errors.New("frontdoor: a submission with nothing to scan")
	case !validName(sub.Name):
		return nil, problem.With(problem.Schema, "name is at most 255 characters, none of them a control character")
	}
	if _, err := checkMetadata(sub.Metadata); err != nil {
		return nil, err
	}
	if !validPasswords(sub.Passwords) {
		return nil, problem.With(problem.Schema, "there are at most 10 archive passwords, each of 1 to 1024 bytes")
	}
	if err := s.checkAddresses(sub); err != nil {
		return nil, err
	}
	// A session's uploads are the dashboard's, and are given to a storage location; a token's may be.
	switch session := p.Kind == identity.KindSession; {
	case session && upload && sub.Storage == "":
		return nil, problem.New(problem.StorageRequired)
	case (sub.Webhook != nil || sub.Resume != "") && (session || p.TokenID == ""):
		// A callback is signed with the key of the token that asked for it.
		return nil, problem.New(problem.PermissionInsufficient)
	}
	if upload {
		limit := int64(settings.ScanMaxTotalBytes)
		if sub.Boundary != "" {
			limit += framing
		}
		if sub.Length > limit {
			return nil, problem.New(problem.TooLarge)
		}
	}
	owner, err := s.Auth.CanSubmit(ctx, p, sub.Group)
	if err := submitError(err); err != nil {
		return nil, err
	}
	var loc config.Location
	if sub.Storage != "" {
		if loc, err = s.checkStorage(ctx, p, sub.Storage, sub.Target); err != nil {
			return nil, err
		}
	}
	if !upload {
		return s.admitAsync(ctx, p, owner, sub, settings)
	}
	row, got, err := s.receiveOne(ctx, p, owner, sub, loc, settings)
	if err != nil {
		return nil, err
	}
	return s.finish(ctx, sub, row, got, settings)
}

// checkStorage is the admission check for a location: it exists, is offered to the caller, and the name is allowed.
func (s *Server) checkStorage(ctx context.Context, p identity.Principal, location, name string) (config.Location,
	error) {
	username, groups, err := s.Auth.Offering(ctx, p)
	if err != nil {
		return config.Location{}, problem.Down(problem.DepDatabase, err)
	}
	loc, err := s.Locations.Check(location, name, storage.Subject{Username: username, GroupIDs: groups})
	switch {
	case errors.Is(err, storage.ErrNotOffered):
		return loc, problem.New(problem.StorageNotOffered)
	case errors.Is(err, storage.ErrBadPath):
		return loc, problem.With(problem.Schema, "the name is relative, with no empty, . or .. segment and no control "+
			"character, at most 255 bytes a segment and 1,024 in all")
	}
	return loc, err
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

// Result is the scan's row, with how far a running scan has got, for a caller who may see it. A scan the caller may not
// see is not found.
func (s *Server) Result(ctx context.Context, p identity.Principal, scanID string) (*records.Scan, queue.Progress,
	error) {
	row, err := s.view(ctx, p, scanID)
	if err != nil {
		return nil, queue.Progress{}, err
	}
	if row.State == stateCompleted {
		return row, queue.Progress{}, nil
	}
	progress, err := s.Queue.Progress(ctx, []string{row.ID})
	if err != nil {
		return nil, queue.Progress{}, problem.Down(problem.DepValkey, err)
	}
	return row, progress[row.ID], nil
}

// Cancel cancels a scan that has no outcome yet, for its submitter.
func (s *Server) Cancel(ctx context.Context, p identity.Principal, scanID string) error {
	_, err := s.cancel(ctx, p, scanID)
	return err
}

// Authenticate says who the request is, as every route of the API does: a token's key in Authorization, or a
// session. The caller that serves a dialect with its own place for the key puts it there first, on a clone with no
// cookie.
func (s *Server) Authenticate(r *http.Request) (identity.Principal, error) { return s.authenticate(r) }

// LatestBySHA256 is the newest completed scan of content with that SHA-256 among the scans the principal may view: its
// own, and those of the groups where it may view. A scan it may not view is never read. A hash with no such scan is
// not found.
func (s *Server) LatestBySHA256(ctx context.Context, p identity.Principal, sha256 string) (*records.Scan, error) {
	groups, err := s.Auth.ViewableGroups(ctx, p)
	if err != nil {
		return nil, problem.Down(problem.DepDatabase, err)
	}
	row, err := s.Records.LatestBySHA256(ctx, sha256, p.UserID, groups)
	switch {
	case errors.Is(err, records.ErrNotFound):
		return nil, problem.New(problem.NotFound)
	case err != nil:
		return nil, problem.Down(problem.DepDatabase, err)
	}
	return row, nil
}

// ServiceStatus is what a status call answers: whether the service is up, how many scans the queue has admitted,
// and the signature version of the newest completed scan. What cannot be asked is left out.
type ServiceStatus struct {
	Up               bool
	Admitted         *int64
	SignatureVersion string
}

// Status reads it.
func (s *Server) Status(ctx context.Context) ServiceStatus {
	out := ServiceStatus{Up: !s.stopping.Load()}
	if n, err := s.Queue.AdmittedCount(ctx); err == nil {
		out.Admitted = &n
	}
	if v, err := s.Records.LatestSignatureVersion(ctx); err == nil {
		out.SignatureVersion = v
	}
	return out
}

// Mount serves h under prefix, which starts and ends with a slash, with the prefix removed from the path. It is
// called before the server runs. A request that is not a POST is ended with the others when the server stops after
// drain_timeout, and its unread body is limited; a POST is an upload's, which runs on, as POST /v1/scans does. h
// authenticates and answers errors itself.
func (s *Server) Mount(prefix string, h http.Handler) {
	if !strings.HasPrefix(prefix, "/") || !strings.HasSuffix(prefix, "/") {
		panic(fmt.Sprintf("frontdoor: the prefix %q does not start and end with a slash", prefix))
	}
	inner := http.StripPrefix(strings.TrimSuffix(prefix, "/"), h)
	s.mux.HandleFunc(prefix, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			ctx, cancel := context.WithCancel(r.Context())
			defer cancel()
			defer context.AfterFunc(s.drained, cancel)()
			r = r.WithContext(ctx)
			s.limitUnread(w)
		}
		inner.ServeHTTP(w, r)
	})
}

// validPasswords is whether the archive passwords are few enough, and each non-empty and short enough.
func validPasswords(passwords []string) bool {
	return len(passwords) <= maxPasswords && !slices.ContainsFunc(passwords, func(p string) bool {
		return p == "" || len(p) > maxPassword
	})
}

// checkAddresses refuses an address that netguard does not allow: the callback's, and the artefact's of a scan that
// fetches one. They are checked again when they are used.
func (s *Server) checkAddresses(sub Submission) error {
	addresses := []string{sub.Resume}
	if sub.Webhook != nil {
		addresses = append(addresses, sub.Webhook.URL)
	}
	for _, u := range addresses {
		if u == "" {
			continue
		}
		switch _, err := s.Addresses.CheckURL(u); {
		case errors.Is(err, netguard.ErrHostNotAllowed):
			return problem.New(problem.HostNotAllowed)
		case err != nil:
			return problem.New(problem.BadAddress)
		}
	}
	return nil
}

// Corrections is what is recorded for a content, which the hash lookup applies to the scan it finds.
func (s *Server) Corrections(ctx context.Context, sha256 string) (records.Corrected, error) {
	c, err := s.Records.Corrections(ctx, sha256)
	if err != nil {
		return records.Corrected{}, problem.Down(problem.DepDatabase, err)
	}
	return c, nil
}
