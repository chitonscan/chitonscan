package records

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// batch is how many scans Retain deletes in one statement.
const batch = 10000

// Every write is safe to repeat, because a task may run twice. A write to a row that does not exist is ErrNotFound; to
// one that is already past the step it is for, a no-op that returns nil.

// Insert writes the row of a scan that has been admitted, in state received, from what the caller knows then: the
// other columns are written later. It does nothing if the row exists. ReceivedAt is the caller's, and not zero.
func (s *Store) Insert(ctx context.Context, sc *Scan) error {
	if sc.ReceivedAt.IsZero() {
		return errors.New("records: insert: ReceivedAt is not set")
	}
	// An empty object is NULL: a nil map would be written as the JSON null, which the column refuses.
	var metadata any
	if len(sc.Metadata) > 0 {
		metadata = sc.Metadata
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO scans (id, group_id, via, state, user_id, token_id, submitter,
			caller_job_id, file_name, storage, target, received_at, metadata)
		VALUES ($1, $2, $3, 'received', $4, $5, $6, $7, $8, $9, $10, $11, $12)
		ON CONFLICT DO NOTHING`,
		sc.ID, sc.GroupID, sc.Via, sc.UserID, sc.TokenID, sc.Submitter, sc.CallerJobID, sc.FileName, sc.Storage,
		sc.Target, sc.ReceivedAt, metadata)
	if err != nil {
		return fmt.Errorf("records: insert %s: %w", sc.ID, err)
	}
	return nil
}

// Delete removes the row of a scan that was never accepted, only while it is received.
func (s *Store) Delete(ctx context.Context, id string) error {
	if _, err := s.pool.Exec(ctx, "DELETE FROM scans WHERE id = $1 AND state = 'received'", id); err != nil {
		return fmt.Errorf("records: delete %s: %w", id, err)
	}
	return nil
}

// SetResume records the scan's callback URL, or the empty marker for a scan with none.
func (s *Store) SetResume(ctx context.Context, id, callbackURL string) error {
	return s.update(
		ctx,
		id,
		"SetResume",
		"UPDATE scans SET resume = $2 WHERE id = $1 AND state <> 'completed'",
		callbackURL,
	)
}

// SetRunning moves a received scan to running.
func (s *Store) SetRunning(ctx context.Context, id string) error {
	return s.update(ctx, id, "SetRunning", "UPDATE scans SET state = 'running' WHERE id = $1 AND state = 'received'")
}

// SetStored records where an upload to a tag location was written.
func (s *Store) SetStored(ctx context.Context, id string, at json.RawMessage) error {
	return s.update(ctx, id, "SetStored", "UPDATE scans SET stored_at = $2::jsonb WHERE id = $1", jsonb(at))
}

// jsonb is at as a parameter for a jsonb column: NULL for none.
func jsonb(at json.RawMessage) *string {
	if len(at) == 0 {
		return nil
	}
	s := string(at)
	return &s
}

// SetPlacement records what became of an upload given a storage location.
func (s *Store) SetPlacement(ctx context.Context, id string, p Placement) error {
	return s.update(ctx, id, "SetPlacement", `UPDATE scans SET placement = $2, placement_reason = NULLIF($3, ''),
		placement_change = CASE WHEN $2 = 'pending' THEN placement_change END,
		placed_to = NULLIF($4, ''), held_until = $5,
		stored_at = CASE WHEN $2 IN ('done', 'discarded', 'deleted') THEN $6::jsonb ELSE stored_at END
		WHERE id = $1`, p.State, p.Reason, p.PlacedTo, p.HeldUntil, jsonb(p.StoredAt))
}

// SetCallback records how the callback stands. A callback that is delivered or has failed is settled, and the row no
// longer keeps resume. A nil until leaves callback_until as it is.
func (s *Store) SetCallback(ctx context.Context, id, state string, until *time.Time) error {
	switch state {
	case "pending", "delivered", "failed", "none":
	default:
		return fmt.Errorf("records: SetCallback %s: unknown state %q", id, state)
	}
	return s.update(ctx, id, "SetCallback", `UPDATE scans SET callback_state = $2,
		callback_until = COALESCE($3, callback_until),
		resume = CASE WHEN $2 IN ('delivered', 'failed') THEN NULL ELSE resume END
		WHERE id = $1`, state, until)
}

// Event adds an entry to the scan's timeline, stamped with the database's clock. detail is stored as JSON; nil is {}.
func (s *Store) Event(ctx context.Context, id, event string, detail any) error {
	j := []byte("{}")
	if detail != nil {
		var err error
		if j, err = document(detail); err != nil {
			return fmt.Errorf("records: event %s: %w", id, err)
		}
	}
	_, err := s.pool.Exec(ctx, "INSERT INTO scan_events (scan_id, at, event, detail) VALUES ($1, now(), $2, $3)",
		id, event, string(j))
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "23503" { // foreign key: no such scan
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("records: event %s: %w", id, err)
	}
	return nil
}

// Complete writes the end of a scan in one transaction: its row, moved to completed, and its findings. It returns the
// scan's received_at, so that the caller can tell how long it took. A row already completed is left as it is, and the
// time returned is zero, so that a repeat is not counted twice.
func (s *Store) Complete(ctx context.Context, id string, c Completion) (receivedAt time.Time, err error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return time.Time{}, fmt.Errorf("records: complete %s: %w", id, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	reasons := c.CautionReasons
	if reasons == nil {
		reasons = []string{}
	}
	var sha any
	if c.SHA256 != "" {
		sha = c.SHA256
	}
	var cautions json.RawMessage
	if len(c.Cautions) > 0 {
		if cautions, err = document(c.Cautions); err != nil {
			return time.Time{}, fmt.Errorf("records: complete %s: cautions: %w", id, err)
		}
	}
	// $14 is cast: in a CASE with NULL, Postgres types a bare parameter as text, which callback_until refuses.
	err = tx.QueryRow(ctx, `UPDATE scans SET state = 'completed', completed_at = now(), outcome = $2,
			reason = NULLIF($3, ''), detail = NULLIF($4, ''), mode = NULLIF($5, ''), coverage = NULLIF($6, ''),
			signature_version = NULLIF($7, ''), detected_type = NULLIF($8, ''), size = $9, sha256 = $10,
			caution = $11, caution_reasons = $12,
			resume = CASE WHEN $13 THEN resume ELSE NULL END,
			callback_state = CASE WHEN $13 THEN 'pending' ELSE 'none' END,
			callback_until = CASE WHEN $13 THEN $14::timestamptz ELSE NULL END,
			placement = COALESCE(NULLIF($15, ''), placement), placed_to = COALESCE(NULLIF($16, ''), placed_to),
			placement_at = CASE WHEN $15 = 'pending' THEN now() ELSE placement_at END,
			cautions = $17::jsonb, correction = $18::jsonb
		WHERE id = $1 AND state <> 'completed'
		RETURNING received_at`,
		id, c.Outcome, c.Reason, text(c.Detail), c.Mode, c.Coverage, c.SignatureVersion, c.DetectedType, c.Size, sha,
		c.Caution, reasons, c.CallbackPending, c.CallbackUntil, c.Placement, c.PlacedTo,
		jsonb(cautions), jsonb(c.Correction)).Scan(&receivedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, s.absent(ctx, id, "Complete")
	}
	if err != nil {
		return time.Time{}, fmt.Errorf("records: complete %s: %w", id, err)
	}
	if _, err := tx.Exec(ctx, "DELETE FROM scan_findings WHERE scan_id = $1", id); err != nil {
		return time.Time{}, fmt.Errorf("records: complete %s: %w", id, err)
	}
	rows := make([][]any, len(c.Findings))
	for i, f := range c.Findings {
		loc := make([]string, len(f.Location)) // empty, not nil, which would be NULL
		for n, name := range f.Location {
			loc[n] = text(name)
		}
		rows[i] = []any{id, i, text(f.Signature), f.Kind, f.Severity, loc, f.Corrected}
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"scan_findings"},
		[]string{"scan_id", "n", "signature", "kind", "severity", "location", "corrected"},
		pgx.CopyFromRows(rows)); err != nil {
		return time.Time{}, fmt.Errorf("records: complete %s: findings: %w", id, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return time.Time{}, fmt.Errorf("records: complete %s: %w", id, err)
	}
	return receivedAt, nil
}

// ClaimHeld takes a held upload for a move or a discard: its placement goes from held to pending, atomically, and
// placement_at is now. It says whether it did; false is a row that is not held, or another claim has it.
// record, when not nil, runs in the same transaction, only for a row that was claimed; an error from it leaves the
// upload held.
func (s *Store) ClaimHeld(ctx context.Context, id string, record func(pgx.Tx) error) (claimed bool, err error) {
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE scans SET placement = 'pending', placement_at = now()
			WHERE id = $1 AND placement = 'held'`, id)
		if err != nil {
			return err
		}
		claimed = tag.RowsAffected() == 1
		if claimed && record != nil {
			return record(tx)
		}
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("records: claim %s: %w", id, err)
	}
	return claimed, nil
}

// ExpirePlacement ends a held upload that the bucket no longer has: placement goes from the state given, held for the
// retention task and pending for a move or discard that found the original gone, to expired. It says whether it did; a
// row that has moved on meanwhile (a move that completed, say) is left as it is.
func (s *Store) ExpirePlacement(ctx context.Context, id, from string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE scans SET placement = 'expired', placement_reason = NULL
		WHERE id = $1 AND placement = $2`, id, from)
	if err != nil {
		return false, fmt.Errorf("records: expire %s: %w", id, err)
	}
	return tag.RowsAffected() == 1, nil
}

// Unclaim puts a claimed upload back to held, for a task that could not be queued. A row that is no longer pending is
// left as it is.
func (s *Store) Unclaim(ctx context.Context, id string) error {
	if _, err := s.pool.Exec(ctx, `UPDATE scans SET placement = 'held', placement_at = NULL
		WHERE id = $1 AND placement = 'pending'`, id); err != nil {
		return fmt.Errorf("records: unclaim %s: %w", id, err)
	}
	return nil
}

// Retain deletes the completed scans completed before the time given, 10 000 at a time, with their findings and
// events, and then the retired groups left with no scan. A scan whose placement is held or pending is not deleted: its
// user can still move or discard it, and the held-upload expiry ends it. It returns how many scans it deleted.
func (s *Store) Retain(ctx context.Context, before time.Time) (deleted int, err error) {
	for {
		tag, err := s.pool.Exec(ctx, `DELETE FROM scans WHERE id IN (
			SELECT id FROM scans WHERE state = 'completed' AND completed_at < $1
			AND placement NOT IN ('held', 'pending') LIMIT $2)`, before, batch)
		if err != nil {
			return deleted, fmt.Errorf("records: retain: %w", err)
		}
		deleted += int(tag.RowsAffected())
		if tag.RowsAffected() < batch {
			break
		}
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM groups WHERE deleted_at IS NOT NULL
		AND NOT EXISTS (SELECT 1 FROM scans WHERE scans.group_id = groups.id)`); err != nil {
		return deleted, fmt.Errorf("records: retain: groups: %w", err)
	}
	return deleted, nil
}

// update runs a statement that changes the row of the scan id, its first argument. A statement that changes no row is
// a row past its step, or no row.
func (s *Store) update(ctx context.Context, id, what, query string, args ...any) error {
	tag, err := s.pool.Exec(ctx, query, append([]any{id}, args...)...)
	if err != nil {
		return fmt.Errorf("records: %s %s: %w", what, id, err)
	}
	if tag.RowsAffected() > 0 {
		return nil
	}
	return s.absent(ctx, id, what)
}

// absent is ErrNotFound if the scan has no row, and nil if it has one that was left as it is.
func (s *Store) absent(ctx context.Context, id, what string) error {
	var exists bool
	if err := s.pool.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM scans WHERE id = $1)", id).Scan(&exists); err != nil {
		return fmt.Errorf("records: %s %s: %w", what, id, err)
	}
	if !exists {
		return ErrNotFound
	}
	return nil
}
