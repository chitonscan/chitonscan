// Package records is the scan rows of PostgreSQL: the row of each scan, its findings and its timeline.
// Its SQL is its own, with pgx; the pool comes from db.
package records

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrNotFound is a scan that has no row.
var ErrNotFound = errors.New("records: not found")

// Scan is one row of scans, with its findings when asked for. A column that can be NULL is a pointer, so that NULL
// stays distinct from empty.
type Scan struct {
	ID               string     `db:"id"`
	GroupID          *string    `db:"group_id"`
	Via              string     `db:"via"`
	State            string     `db:"state"`
	UserID           *string    `db:"user_id"`
	TokenID          *string    `db:"token_id"`
	Submitter        string     `db:"submitter"`
	Resume           *string    `db:"resume"`
	CallerJobID      *string    `db:"caller_job_id"`
	FileName         *string    `db:"file_name"`
	Size             *int64     `db:"size"`
	SHA256           *string    `db:"sha256"`
	Outcome          *string    `db:"outcome"`
	Reason           *string    `db:"reason"`
	Detail           *string    `db:"detail"`
	Mode             *string    `db:"mode"`
	SignatureVersion *string    `db:"signature_version"`
	CallbackState    *string    `db:"callback_state"`
	CallbackUntil    *time.Time `db:"callback_until"`
	Storage          *string    `db:"storage"`
	Target           *string    `db:"target"`
	Placement        string     `db:"placement"`
	PlacementReason  *string    `db:"placement_reason"`
	PlacedTo         *string    `db:"placed_to"`
	HeldUntil        *time.Time `db:"held_until"`
	PlacementAt      *time.Time `db:"placement_at"`
	Caution          bool       `db:"caution"`
	CautionReasons   []string   `db:"caution_reasons"`
	// Cautions is what raised them, as pipeline.Cautions has it; nil is NULL. A list does not carry it.
	Cautions     json.RawMessage `db:"cautions"`
	DetectedType *string         `db:"detected_type"`
	Coverage     *string         `db:"coverage"`
	ReceivedAt   time.Time       `db:"received_at"`
	CompletedAt  *time.Time      `db:"completed_at"`
	// Metadata is what the submission said the file belongs to; nil is NULL, and an empty object is never stored.
	Metadata map[string]string `db:"metadata"`
	// StoredAt is where a kept upload is, as storage.At has it; nil is NULL.
	StoredAt json.RawMessage `db:"stored_at"`
	// CorrectedTo is the result an administrator gave the scan; Outcome does not change.
	CorrectedTo *string `db:"corrected_to"`
	// Correction is who corrected it, or what applied to it, as Correction has it; nil is NULL.
	Correction json.RawMessage `db:"correction"`
	// PlacementChange is set while a correction's or a delete's placement is pending.
	PlacementChange *string `db:"placement_change"`

	Findings []Finding `db:"-"` // only from Get, and only for a completed scan
}

// Finding is one signature found in a scan, and where.
type Finding struct {
	Signature, Kind, Severity string
	Location                  []string // path within nested archives, outermost first
	Corrected                 bool     // its signature was corrected for this content before the scan
}

// Completion is what Complete writes, in one transaction.
type Completion struct {
	Outcome, Reason, Detail, Mode, Coverage, SignatureVersion, DetectedType string // "" is written as NULL, but Outcome
	Size                                                                    *int64 // nil, and NULL, when not known
	SHA256                                                                  string // "", and NULL, when not known
	Caution                                                                 bool
	CautionReasons                                                          []string
	Cautions                                                                json.RawMessage // nil is NULL
	Findings                                                                []Finding
	// Correction is the one that applied to what was found; nil is NULL.
	Correction json.RawMessage
	// CallbackPending keeps resume and sets callback_state pending; CallbackUntil is then when retrying the callback
	// ends.
	CallbackPending bool
	CallbackUntil   *time.Time
	// Placement, "pending" when a placement is to follow, or "done" when none is to be made, and PlacedTo, are written
	// with the completion so that no row is completed without it. "" leaves the row's as it is.
	Placement, PlacedTo string
}

// Placement is the columns placement, placement_reason, placed_to, stored_at and held_until.
type Placement struct {
	State, Reason, PlacedTo string          // "" is written as NULL
	StoredAt                json.RawMessage // written by done and discarded (nil is NULL), kept by the other states
	HeldUntil               *time.Time
}

// ListQuery selects the scans a caller may see, newest first.
type ListQuery struct {
	UserID   string   // the caller's own scans
	GroupIDs []string // the groups the caller may view
	All      bool     // an administrator's: every scan, whatever UserID and GroupIDs hold
	Group    string   // optional, narrows to this group's id, or NoGroup with All; without All, one of GroupIDs
	Outcome  string   // optional: corrected_to where set, unsure counting as clean, and outcome otherwise
	Storage  string   // optional: a location's name
	// Search keeps the scans whose file name, or whose metadata repository, component or version, contains it, in any
	// case. It is text, not a pattern.
	Search string
	Before *Cursor // the last row of the previous page; nil starts at the newest
	Limit  int
}

// NoGroup is the ListQuery.Group of the scans assigned to no group. Only a list with All takes it.
const NoGroup = "none"

var groupID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// likeEscaper makes text match itself in a LIKE pattern, whose escape character is the backslash.
var likeEscaper = strings.NewReplacer("\\", "\\\\", "%", "\\%", "_", "\\_")

// searchText is what Search looks in, with a control character between the values: the expression of the index
// scans_search (migration 00010), which serves only a condition on exactly it.
const searchText = `(coalesce(file_name, '') || E'\x01' || coalesce(metadata->>'repository', '') || E'\x01' ||
	coalesce(metadata->>'component', '') || E'\x01' || coalesce(metadata->>'version', ''))`

// Cursor is a place in the list: the last row of a page.
type Cursor struct {
	ReceivedAt time.Time
	ID         string
}

// Store is the scan rows, on a pool whose role has the grants for what is called.
type Store struct{ pool *pgxpool.Pool }

// New returns a Store on pool.
func New(pool *pgxpool.Pool) *Store { return &Store{pool: pool} }

// columns is every column of scans, in the order of Scan's fields.
const columns = `id, group_id, via, state, user_id,
	token_id, submitter, resume, caller_job_id, file_name, size, sha256, outcome, reason, detail,
	mode, signature_version, callback_state, callback_until, storage, target, placement,
	placement_reason, placed_to, held_until, placement_at, caution, caution_reasons, detected_type, coverage, received_at,
	completed_at, metadata, stored_at, cautions, corrected_to, correction, placement_change`

// listMetadata is the metadata a list carries: the four keys the dashboard shows, or NULL when the scan has none of
// them, so that a page of rows does not carry what the detail of each holds.
const listMetadata = `nullif(jsonb_strip_nulls(jsonb_build_object('repository', metadata->'repository',
	'component', metadata->'component', 'version', metadata->'version', 'digest', metadata->'digest')), '{}')`

// A list carries no cautions.
const noCautions, asNull = ", cautions", ", NULL::jsonb AS cautions"

// listColumns is columns with the metadata of a list, and noMetadata is columns with none, for a caller that has no use
// for it.
var (
	listColumns = strings.NewReplacer(", metadata", ", "+listMetadata+" AS metadata", noCautions, asNull).Replace(columns)
	noMetadata  = strings.NewReplacer(", metadata", ", NULL::jsonb AS metadata", noCautions, asNull).Replace(columns)
)

// Event is one row of scan_events.
type Event struct {
	At     time.Time
	Event  string
	Detail json.RawMessage
}

// Events is the scan's timeline, oldest first. A scan with none, or that does not exist, has an empty one.
func (s *Store) Events(ctx context.Context, id string) ([]Event, error) {
	rows, err := s.pool.Query(ctx, `SELECT at, event, detail FROM scan_events WHERE scan_id = $1 ORDER BY at`, id)
	if err != nil {
		return nil, fmt.Errorf("records: events %s: %w", id, err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Event])
	if err != nil {
		return nil, fmt.Errorf("records: events %s: %w", id, err)
	}
	return out, nil
}

// Get is the scan with its findings, if it is completed: they are written with its completion, so a row that is not
// yet completed has none to show.
func (s *Store) Get(ctx context.Context, id string) (*Scan, error) {
	rows, err := s.pool.Query(ctx, "SELECT "+columns+" FROM scans WHERE id = $1", id)
	if err != nil {
		return nil, fmt.Errorf("records: get %s: %w", id, err)
	}
	sc, err := pgx.CollectOneRow(rows, pgx.RowToStructByName[Scan])
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("records: get %s: %w", id, err)
	}
	if err := s.findings(ctx, &sc); err != nil {
		return nil, err
	}
	return &sc, nil
}

// findings reads the findings of sc into it, when it is completed.
func (s *Store) findings(ctx context.Context, sc *Scan) error {
	if sc.State != "completed" {
		return nil
	}
	rows, err := s.pool.Query(ctx, `SELECT signature, kind, severity, location, corrected FROM scan_findings
		WHERE scan_id = $1 ORDER BY n`, sc.ID)
	if err != nil {
		return fmt.Errorf("records: get %s: findings: %w", sc.ID, err)
	}
	if sc.Findings, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Finding]); err != nil {
		return fmt.Errorf("records: get %s: findings: %w", sc.ID, err)
	}
	return nil
}

// LatestBySHA256 is the completed scan with that sha256 and the newest completed_at, among the caller's own scans and
// those of the groups it may view, with its findings. The caller's scope is part of the one query, so that a scan it
// may
// not see is never read. ErrNotFound when there is none. It reads the partial index scans_sha256_completed.
func (s *Store) LatestBySHA256(ctx context.Context, sha256, userID string, groupIDs []string) (*Scan, error) {
	var user any
	if userID != "" {
		user = userID
	}
	rows, err := s.pool.Query(ctx, "SELECT "+columns+` FROM scans WHERE sha256 = $1 AND state = 'completed'
		AND (user_id = $2 OR group_id = ANY($3)) ORDER BY completed_at DESC, id DESC LIMIT 1`,
		sha256, user, append([]string{}, groupIDs...))
	if err != nil {
		return nil, fmt.Errorf("records: latest by sha256: %w", err)
	}
	sc, err := pgx.CollectOneRow(rows, pgx.RowToStructByName[Scan])
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("records: latest by sha256: %w", err)
	}
	if err := s.findings(ctx, &sc); err != nil {
		return nil, err
	}
	return &sc, nil
}

// LatestSignatureVersion is the signature version of the newest completed scan that has one, or "" when none has.
func (s *Store) LatestSignatureVersion(ctx context.Context) (string, error) {
	var v string
	err := s.pool.QueryRow(ctx, `SELECT signature_version FROM scans WHERE signature_version IS NOT NULL
		ORDER BY completed_at DESC LIMIT 1`).Scan(&v)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("records: latest signature version: %w", err)
	}
	return v, nil
}

// List is one page of the scans the caller may see: its own and those of the groups it may view, or with q.All every
// scan, newest first, from after q.Before. A Group that the caller may not narrow to gives nothing. Each row carries
// only the metadata the list shows (repository, component, version and digest); Get has all of it.
func (s *Store) List(ctx context.Context, q ListQuery) ([]Scan, error) {
	if q.Limit < 1 {
		return nil, errors.New("records: list: Limit is not set")
	}
	switch {
	case q.Group == "":
	case q.All && q.Group != NoGroup && !groupID.MatchString(q.Group):
		return nil, nil
	case !q.All && !slices.Contains(q.GroupIDs, q.Group):
		return nil, nil
	}
	var args []any
	var where []string
	add := func(cond string, v ...any) {
		args = append(args, v...)
		where = append(where, fmt.Sprintf(cond, len(args)-len(v)+1, len(args)))
	}
	if !q.All {
		var user any
		if q.UserID != "" {
			user = q.UserID
		}
		add("(user_id = $%[1]d OR group_id = ANY($%[2]d))", user, append([]string{}, q.GroupIDs...))
	}
	switch {
	case q.All && q.Group == NoGroup:
		where = append(where, "group_id IS NULL")
	case q.Group != "":
		add("group_id = $%[1]d", q.Group)
	}
	if q.Outcome != "" {
		add("CASE corrected_to WHEN 'unsure' THEN 'clean' ELSE coalesce(corrected_to, outcome) END = $%[1]d", q.Outcome)
	}
	if q.Storage != "" {
		add("storage = $%[1]d", q.Storage)
	}
	if q.Search != "" {
		add(searchText+" ILIKE $%[1]d", "%"+likeEscaper.Replace(q.Search)+"%")
	}
	if q.Before != nil {
		add("(received_at, id) < ($%[1]d, $%[2]d)", q.Before.ReceivedAt, q.Before.ID)
	}
	if len(where) == 0 {
		where = append(where, "true")
	}
	args = append(args, q.Limit)
	query := fmt.Sprintf("SELECT %s FROM scans WHERE %s ORDER BY received_at DESC, id DESC LIMIT $%d",
		listColumns, strings.Join(where, " AND "), len(args))
	if q.Search != "" {
		// Planned for its term each time: a plan cached for any term reads a common one through scans_search.
		args = append([]any{pgx.QueryExecModeCacheDescribe}, args...)
	}
	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("records: list: %w", err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByName[Scan])
	if err != nil {
		return nil, fmt.Errorf("records: list: %w", err)
	}
	return out, nil
}

// PendingCallbacks is the completed scans whose callback is still pending and that were completed before olderThan,
// oldest first, without findings and without metadata, which the check of lost callbacks has no use for. It reads the
// partial index scans_callback_pending.
func (s *Store) PendingCallbacks(ctx context.Context, olderThan time.Time) ([]Scan, error) {
	rows, err := s.pool.Query(ctx, "SELECT "+noMetadata+` FROM scans WHERE callback_state = 'pending'
		AND state = 'completed' AND completed_at < $1 ORDER BY completed_at`, olderThan)
	if err != nil {
		return nil, fmt.Errorf("records: pending callbacks: %w", err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByName[Scan])
	if err != nil {
		return nil, fmt.Errorf("records: pending callbacks: %w", err)
	}
	return out, nil
}

// PendingPlacements is the completed scans whose placement has been pending since before olderThan, oldest first,
// without findings. It counts from placement_at, which a completion and a claim of a held upload set, and reads the
// partial index scans_placement_pending_at.
func (s *Store) PendingPlacements(ctx context.Context, olderThan time.Time) ([]Scan, error) {
	rows, err := s.pool.Query(ctx, "SELECT "+columns+` FROM scans WHERE placement = 'pending'
		AND state = 'completed' AND placement_at < $1 ORDER BY placement_at`, olderThan)
	if err != nil {
		return nil, fmt.Errorf("records: pending placements: %w", err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByName[Scan])
	if err != nil {
		return nil, fmt.Errorf("records: pending placements: %w", err)
	}
	return out, nil
}

// HeldBefore is the held uploads whose held_until, the expiry the store reported, is before t, oldest first, without
// findings. One with no held_until has no lifecycle rule to remove it and is not listed. It reads the partial index
// scans_placement_held.
func (s *Store) HeldBefore(ctx context.Context, t time.Time, limit int) ([]Scan, error) {
	rows, err := s.pool.Query(ctx, "SELECT "+columns+` FROM scans WHERE placement = 'held' AND held_until < $1
		ORDER BY held_until LIMIT $2`, t, limit)
	if err != nil {
		return nil, fmt.Errorf("records: held before: %w", err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByName[Scan])
	if err != nil {
		return nil, fmt.Errorf("records: held before: %w", err)
	}
	return out, nil
}

// CountHeld is how many scans are held uploads.
func (s *Store) CountHeld(ctx context.Context) (int, error) {
	var n int
	if err := s.pool.QueryRow(ctx, "SELECT count(*) FROM scans WHERE placement = 'held'").Scan(&n); err != nil {
		return 0, fmt.Errorf("records: count held: %w", err)
	}
	return n, nil
}

// Unfinished is the scans that are not completed and were received before olderThan, oldest first, without findings.
func (s *Store) Unfinished(ctx context.Context, olderThan time.Time) ([]Scan, error) {
	rows, err := s.pool.Query(ctx, "SELECT "+columns+` FROM scans WHERE state <> 'completed' AND received_at < $1
		ORDER BY received_at`, olderThan)
	if err != nil {
		return nil, fmt.Errorf("records: unfinished: %w", err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByName[Scan])
	if err != nil {
		return nil, fmt.Errorf("records: unfinished: %w", err)
	}
	return out, nil
}

// RunningInteractive is the scans started from the web interface that are not completed, oldest first, without
// findings: what the periodic recheck of their submitters looks at.
func (s *Store) RunningInteractive(ctx context.Context) ([]Scan, error) {
	rows, err := s.pool.Query(ctx, "SELECT "+columns+` FROM scans WHERE via = 'ui' AND state <> 'completed'
		ORDER BY received_at`)
	if err != nil {
		return nil, fmt.Errorf("records: running interactive: %w", err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByName[Scan])
	if err != nil {
		return nil, fmt.Errorf("records: running interactive: %w", err)
	}
	return out, nil
}
