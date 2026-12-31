package web

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/chitonscan/chitonscan/internal/audit"
	"github.com/chitonscan/chitonscan/internal/identity"
	"github.com/chitonscan/chitonscan/internal/problem"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/records"
)

func (s *Server) scanRoutes(handle routeFunc) {
	handle("GET /ui/api/scans", needSession, s.listScans)
	handle("GET /ui/api/scans/{id}", needSession, s.getScan)
	handle("POST /ui/api/scans/{id}/cancel", needSession, s.cancelScan)
	handle("POST /ui/api/scans/{id}/place", needSession, s.placeScan)
	handle("POST /ui/api/scans/{id}/discard", needSession, s.discardScan)
	handle("POST /ui/api/scans/{id}/correct", needSession, s.correctScan)
	handle("POST /ui/api/scans/{id}/delete", needSession, s.deleteUpload)
	handle("GET /ui/api/events", needSession, s.streamEvents)
}

// stateAwaitingPassword is a running scan that waits for its archive password: the row says running, and the job
// record's phase says it waits.
const stateAwaitingPassword = "awaiting_password"

// progress is the job records of the rows still running, in one round trip: the phase says which wait for a password,
// and the stage and the parts say how far the rest are.
func (s *Server) progress(ctx context.Context, rows []records.Scan) (map[string]queue.Progress, error) {
	var ids []string
	for _, r := range rows {
		if r.State != stateCompleted {
			ids = append(ids, r.ID)
		}
	}
	if len(ids) == 0 {
		return nil, nil
	}
	out, err := s.Queue.Progress(ctx, ids)
	if err != nil {
		return nil, problem.Down(problem.DepValkey, err)
	}
	return out, nil
}

// metadataOf is a scan's metadata as the API gives it: null when it has none.
func metadataOf(m map[string]string) *map[string]string {
	if len(m) == 0 {
		return nil
	}
	return &m
}

func scanOf(r records.Scan, prog map[string]queue.Progress) Scan {
	out := Scan{Id: r.ID, State: ScanState(r.State), Outcome: r.Outcome, Reason: r.Reason, Via: r.Via,
		Submitter: r.Submitter, GroupId: r.GroupID, FileName: r.FileName, Size: r.Size, Placement: r.Placement,
		Caution: r.Caution, CorrectedTo: r.CorrectedTo, ReceivedAt: r.ReceivedAt, CompletedAt: r.CompletedAt,
		Metadata: metadataOf(r.Metadata)}
	if p, ok := prog[r.ID]; ok && r.State != stateCompleted {
		if p.Phase == queue.PhaseAwaitingPassword {
			out.State = stateAwaitingPassword
		}
		if p.Stage != "" {
			out.Stage = &p.Stage
		}
		if p.Total > 0 {
			out.Part = &PartProgress{Done: p.Done, Total: p.Total}
		}
	}
	return out
}

// A cursor is the last row of a page: its time and id.
func encodeCursor(c records.Cursor) string {
	return base64.RawURLEncoding.EncodeToString([]byte(c.ReceivedAt.UTC().Format(time.RFC3339Nano) + "|" + c.ID))
}

func decodeCursor(s string) (*records.Cursor, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, problem.With(problem.Schema, "before is not a cursor")
	}
	at, id, ok := strings.Cut(string(b), "|")
	t, terr := time.Parse(time.RFC3339Nano, at)
	if _, uerr := uuid.Parse(id); !ok || terr != nil || uerr != nil {
		return nil, problem.With(problem.Schema, "before is not a cursor")
	}
	return &records.Cursor{ReceivedAt: t, ID: id}, nil
}

// limitOf reads limit, which is 50 when absent and at most max.
func limitOf(r *http.Request, max int) (int, error) {
	v := r.URL.Query().Get("limit")
	if v == "" {
		return 50, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > max {
		return 0, problem.With(problem.Schema, "limit is a number from 1 to "+strconv.Itoa(max))
	}
	return n, nil
}

func (s *Server) listScans(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	limit, err := limitOf(r, 200)
	if err != nil {
		return err
	}
	q := records.ListQuery{UserID: p.UserID, Group: r.URL.Query().Get("group"), Outcome: r.URL.Query().Get("outcome"),
		Storage: r.URL.Query().Get("storage"), All: p.IsAdmin, Search: r.URL.Query().Get("q"), Limit: limit + 1}
	if utf8.RuneCountInString(q.Search) > 100 {
		return problem.With(problem.Schema, "q is at most 100 characters")
	}
	// No searched value holds a control character, and the search separates them with one. Postgres also refuses text
	// with a NUL, which would read as a database outage.
	if strings.ContainsFunc(q.Search, unicode.IsControl) {
		return problem.With(problem.Schema, "q has no control character")
	}
	if utf8.RuneCountInString(q.Storage) > 200 || strings.ContainsFunc(q.Storage, unicode.IsControl) {
		return problem.With(problem.Schema, "storage is a location's name")
	}
	if b := r.URL.Query().Get("before"); b != "" {
		if q.Before, err = decodeCursor(b); err != nil {
			return err
		}
	}
	if q.GroupIDs, err = s.Identity.ViewableGroups(r.Context(), p); err != nil {
		return fromIdentity(err)
	}
	rows, err := s.Records.List(r.Context(), q)
	if err != nil {
		return problem.Down(problem.DepDatabase, err)
	}
	out := ScanList{Items: make([]Scan, 0, len(rows))}
	if len(rows) > limit { // one more than a page: there is a next
		rows = rows[:limit]
		last := rows[len(rows)-1]
		next := encodeCursor(records.Cursor{ReceivedAt: last.ReceivedAt, ID: last.ID})
		out.Next = &next
	}
	states, err := s.progress(r.Context(), rows)
	if err != nil {
		return err
	}
	for _, row := range rows {
		out.Items = append(out.Items, scanOf(row, states))
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

// scan reads the scan the path names, and what identity needs to know of it.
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
	ref.UserID, ref.GroupID = deref(row.UserID), deref(row.GroupID)
	return row, ref, nil
}

// visible refuses a scan the principal may not see as one that does not exist.
func (s *Server) visible(r *http.Request, p identity.Principal, ref identity.ScanRef) error {
	err := s.Identity.CanView(r.Context(), p, ref)
	switch {
	case errors.Is(err, identity.ErrForbidden):
		return problem.New(problem.NotFound)
	case err != nil:
		return problem.Down(problem.DepDatabase, err)
	}
	return nil
}

func (s *Server) getScan(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	row, ref, err := s.scan(r)
	if err != nil {
		return err
	}
	if err := s.visible(r, p, ref); err != nil {
		return err
	}
	out, err := s.detail(r, p, row, ref)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

// detail is the scan as GET /ui/api/scans/{id} gives it.
func (s *Server) detail(r *http.Request, p identity.Principal, row *records.Scan,
	ref identity.ScanRef) (ScanDetail, error) {
	events, err := s.Records.Events(r.Context(), row.ID)
	if err != nil {
		return ScanDetail{}, problem.Down(problem.DepDatabase, err)
	}
	prog, err := s.progress(r.Context(), []records.Scan{*row})
	if err != nil {
		return ScanDetail{}, err
	}
	out := ScanDetail{Scan: scanOf(*row, prog), Sha256: row.SHA256, Detail: row.Detail, Mode: row.Mode,
		Coverage: row.Coverage, DetectedType: row.DetectedType, SignatureVersion: row.SignatureVersion,
		CautionReasons: &row.CautionReasons, PlacedTo: row.PlacedTo, PlacementReason: row.PlacementReason,
		HeldUntil: row.HeldUntil,
		Findings:  make([]Finding, 0, len(row.Findings)),
		Timeline:  make([]TimelineEvent, 0, len(events)),
	}
	if out.Cautions, err = cautionsOf(row); err != nil {
		return ScanDetail{}, err
	}
	out.CorrectedTo = row.CorrectedTo
	if out.Correction, err = correctionOf(row); err != nil {
		return ScanDetail{}, fmt.Errorf("web: scan %s: correction: %w", row.ID, err)
	}
	if err := s.correctable(r.Context(), p, row, &out); err != nil {
		return ScanDetail{}, err
	}
	canCancel := row.State != stateCompleted && s.Identity.CanAct(p, ref)
	out.CanCancel = &canCancel
	// Only the submitter gives a password: an administrator who may cancel the scan is not asked for it.
	canSupply := out.Scan.State == stateAwaitingPassword && s.Identity.IsSubmitter(p, ref)
	out.CanSupplyPassword = &canSupply
	if row.Placement == placementHeld && s.Identity.CanAct(p, ref) {
		dests, err := s.destinations(r, p, row, ref)
		if err != nil {
			return ScanDetail{}, err
		}
		canAct := true
		out.CanAct, out.Destinations = &canAct, &dests
	}
	for _, f := range row.Findings {
		found := Finding{Signature: f.Signature, Kind: f.Kind, Severity: f.Severity,
			Location: append([]string{}, f.Location...)}
		if f.Corrected {
			found.Corrected = &f.Corrected
		}
		out.Findings = append(out.Findings, found)
	}
	for _, e := range events {
		te := TimelineEvent{At: e.At, Event: e.Event}
		var detail map[string]any
		if json.Unmarshal(e.Detail, &detail) == nil && len(detail) > 0 {
			te.Detail = &detail
		}
		out.Timeline = append(out.Timeline, te)
	}
	return out, nil
}

// cautionsOf is what raised the row's cautions; nil for none, and for a scan made before they were recorded.
func cautionsOf(row *records.Scan) (*Cautions, error) {
	if len(row.Cautions) == 0 {
		return nil, nil
	}
	var c Cautions
	if err := json.Unmarshal(row.Cautions, &c); err != nil {
		return nil, fmt.Errorf("web: scan %s: cautions: %w", row.ID, err)
	}
	for i := range c.Items {
		if c.Items[i].Location == nil {
			c.Items[i].Location = []string{}
		}
	}
	return &c, nil
}

// scanDetail is the detail of an audit row for an administrator's action on a scan they did not submit: whose it is,
// and for a release where it was sent.
type scanDetail struct {
	Submitter string `json:"submitter"`
	UserID    string `json:"userId,omitempty"`
	GroupID   string `json:"groupId,omitempty"`
	Storage   string `json:"storage,omitempty"`
	Name      string `json:"name,omitempty"`
	// Of a correction: the result before and after, and the note.
	From string `json:"from,omitempty"`
	To   string `json:"to,omitempty"`
	Note string `json:"note,omitempty"`
}

func scanEntry(r *http.Request, p identity.Principal, action string, row *records.Scan, d scanDetail) audit.Entry {
	d.Submitter, d.UserID, d.GroupID = row.Submitter, deref(row.UserID), deref(row.GroupID)
	return entry(r, p, action, "scan:"+row.ID, d)
}

// stateCompleted is the state of a row that has its result.
const stateCompleted = "completed"

// cancelScan is the cancel of /v1, for a scan the user submitted or an administrator's choice of any: the same path,
// queue.Cancel. A cancel of a scan the caller did not submit is recorded first, so that none is made without its row.
func (s *Server) cancelScan(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	row, ref, err := s.scan(r)
	if err != nil {
		return err
	}
	if !s.Identity.CanAct(p, ref) {
		if err := s.visible(r, p, ref); err != nil {
			return err
		}
		return problem.New(problem.PermissionInsufficient)
	}
	if row.State == stateCompleted {
		return problem.New(problem.AlreadyCompleted)
	}
	if !s.Identity.IsSubmitter(p, ref) {
		if err := pgx.BeginFunc(r.Context(), s.Pool, func(tx pgx.Tx) error {
			return audit.Write(r.Context(), tx, scanEntry(r, p, audit.ScanCancel, row, scanDetail{}))
		}); err != nil {
			return problem.Down(problem.DepDatabase, err)
		}
	}
	switch err := s.Queue.Cancel(r.Context(), row.ID, queue.ReasonCancelled); {
	case errors.Is(err, queue.ErrAlreadyDecided), errors.Is(err, queue.ErrNotFound):
		return problem.New(problem.AlreadyCompleted)
	case err != nil:
		return problem.Down(problem.DepValkey, err) // the lost-scan check queues finish
	}
	w.WriteHeader(http.StatusAccepted)
	return nil
}
