package records

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// The changes a claim of a placed upload is for, the column scans.placement_change.
const (
	ChangeCorrect = "correct"
	ChangeDelete  = "delete"
)

// ResultClean is the corrected result whose findings and reasons are recorded against the content.
const ResultClean = "clean"

// The kinds of a row of result_corrections.
const (
	kindSignature = "signature"
	kindCaution   = "caution"
)

var (
	// ErrNotCompleted is a correction of a scan that has no result yet.
	ErrNotCompleted = errors.New("records: not completed")
	// ErrPlacing is a correction or delete of a scan whose upload is being placed or is held.
	ErrPlacing = errors.New("records: the upload is being placed or is held")
	// ErrNotPlaced is a delete of a scan with no upload in a location.
	ErrNotPlaced = errors.New("records: no upload in a location")
)

// Correction is an administrator's correction of one scan. ByID is the user's id, and By their name, which outlives
// the account. It is the column scans.correction.
type Correction struct {
	Result string    `json:"result"`
	By     string    `json:"by"`
	ByID   string    `json:"-"`
	Note   string    `json:"note,omitempty"`
	At     time.Time `json:"at"`
}

// Corrected is what is recorded for one content, with who recorded the newest of it.
type Corrected struct {
	Signatures []string  `json:"signatures,omitempty"`
	Reasons    []string  `json:"reasons,omitempty"`
	By         string    `json:"by,omitempty"`
	Note       string    `json:"note,omitempty"`
	At         time.Time `json:"at,omitzero"`
}

// claimable is what a claim looks at.
type claimable struct {
	state, placement string
	stored           bool
	sha256           *string
	reasons          []string
}

func lock(ctx context.Context, tx pgx.Tx, id string) (claimable, error) {
	var c claimable
	err := tx.QueryRow(ctx, `SELECT state, placement, stored_at IS NOT NULL, sha256, caution_reasons FROM scans
		WHERE id = $1 FOR UPDATE`, id).Scan(&c.state, &c.placement, &c.stored, &c.sha256, &c.reasons)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return c, ErrNotFound
	case err != nil:
		return c, err
	case c.state != "completed":
		return c, ErrNotCompleted
	case c.placement == "pending" || c.placement == "held":
		return c, ErrPlacing
	}
	return c, nil
}

func claim(ctx context.Context, tx pgx.Tx, id, change string) error {
	_, err := tx.Exec(ctx, `UPDATE scans SET placement = 'pending', placement_change = $2, placement_at = now(),
		placement_reason = NULL WHERE id = $1`, id, change)
	return err
}

// Correct records an administrator's correction of a completed scan: beside its result, which stays as it was, and,
// for a release, against the content, for later scans of it; any other result removes what was recorded for the
// content. Where the upload is in a location it is claimed for the change, and claimed says so. record, when not nil,
// writes the audit row in the same transaction.
func (s *Store) Correct(ctx context.Context, id string, c Correction, record func(pgx.Tx) error) (claimed bool,
	err error) {
	// The note is text a person typed; the column and the JSON refuse a NUL.
	c.Note, c.By = text(c.Note), text(c.By)
	b, err := json.Marshal(c)
	if err != nil {
		return false, fmt.Errorf("records: correct %s: %w", id, err)
	}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		row, err := lock(ctx, tx, id)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE scans SET corrected_to = $2, correction = $3::jsonb WHERE id = $1",
			id, c.Result, string(b)); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO scan_events (scan_id, at, event, detail)
			VALUES ($1, now(), 'corrected', jsonb_build_object('result', $2::text, 'by', $3::text))`,
			id, c.Result, c.By); err != nil {
			return err
		}
		if err := recordContent(ctx, tx, id, row, c); err != nil {
			return err
		}
		if claimed = row.placement == "done" && row.stored; claimed {
			if err := claim(ctx, tx, id, ChangeCorrect); err != nil {
				return err
			}
		}
		if record != nil {
			return record(tx)
		}
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("records: correct %s: %w", id, err)
	}
	return claimed, nil
}

// recordContent keeps what a release accepts, or removes it for any other result. A scan with no SHA-256 records
// nothing.
func recordContent(ctx context.Context, tx pgx.Tx, id string, row claimable, c Correction) error {
	if row.sha256 == nil {
		return nil
	}
	if c.Result != ResultClean {
		_, err := tx.Exec(ctx, "DELETE FROM result_corrections WHERE sha256 = $1", *row.sha256)
		return err
	}
	var note, by any
	if c.Note != "" {
		note = c.Note
	}
	if c.ByID != "" {
		by = c.ByID
	}
	_, err := tx.Exec(ctx, `INSERT INTO result_corrections (sha256, kind, name, created_at, created_by, by_name, note)
		SELECT $2, kind, name, $3, $4, $5, $6 FROM (
			SELECT DISTINCT $7 AS kind, signature AS name FROM scan_findings WHERE scan_id = $1
			UNION ALL SELECT DISTINCT $8, reason FROM unnest($9::text[]) AS reason) AS found
		ON CONFLICT (sha256, kind, name) DO UPDATE SET created_at = EXCLUDED.created_at,
			created_by = EXCLUDED.created_by, by_name = EXCLUDED.by_name, note = EXCLUDED.note`,
		id, *row.sha256, c.At, by, c.By, note, kindSignature, kindCaution, row.reasons)
	return err
}

// ClaimDelete takes a placed upload for its deletion, as Correct takes one for a change.
func (s *Store) ClaimDelete(ctx context.Context, id string, record func(pgx.Tx) error) (claimed bool, err error) {
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		row, err := lock(ctx, tx, id)
		if err != nil {
			return err
		}
		if row.placement != "done" || !row.stored {
			return ErrNotPlaced
		}
		if err := claim(ctx, tx, id, ChangeDelete); err != nil {
			return err
		}
		claimed = true
		if record != nil {
			return record(tx)
		}
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("records: claim delete %s: %w", id, err)
	}
	return claimed, nil
}

// AbandonChange ends a correction's or delete's placement that was not made: the upload is where it was, and reason
// says why it was not changed. A row with no such change pending is left as it is.
func (s *Store) AbandonChange(ctx context.Context, id, reason string) error {
	if _, err := s.pool.Exec(ctx, `UPDATE scans SET placement = 'done', placement_reason = $2, placement_change = NULL
		WHERE id = $1 AND placement = 'pending' AND placement_change IS NOT NULL`, id, reason); err != nil {
		return fmt.Errorf("records: abandon change %s: %w", id, err)
	}
	return nil
}

// sharesFile is whether a scan other than $1, of the content $2, names the file at $3.
const sharesFile = `EXISTS (SELECT 1 FROM scans
	WHERE sha256 = $2 AND state = 'completed' AND id <> $1 AND placement IN ('done', 'pending', 'held')
		AND stored_at->>'name' = $3::jsonb->>'name'
		AND stored_at->>'url' IS NOT DISTINCT FROM $3::jsonb->>'url'
		AND stored_at->>'path' IS NOT DISTINCT FROM $3::jsonb->>'path')`

// SharesFile reports whether another scan of the content names the same file as storedAt.
func (s *Store) SharesFile(ctx context.Context, id, sha256 string, storedAt json.RawMessage) (bool, error) {
	var shared bool
	err := s.pool.QueryRow(ctx, "SELECT "+sharesFile, id, sha256, string(storedAt)).Scan(&shared)
	if err != nil {
		return false, fmt.Errorf("records: shares file %s: %w", id, err)
	}
	return shared, nil
}

// SharesFileLocked is SharesFile under the lock GiveUp takes, for a move that has recorded its copy and is about to
// delete the old file: it waits for a GiveUp under way, which may have seen this scan still naming that file.
func (s *Store) SharesFileLocked(ctx context.Context, id, sha256 string, storedAt json.RawMessage) (shared bool,
	err error) {
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockContent(ctx, tx, sha256); err != nil {
			return err
		}
		return tx.QueryRow(ctx, "SELECT "+sharesFile, id, sha256, string(storedAt)).Scan(&shared)
	})
	if err != nil {
		return false, fmt.Errorf("records: shares file %s: %w", id, err)
	}
	return shared, nil
}

// lockContent makes the transaction take its turn among those that decide who names a file of this content. A
// statement after it sees what the one before committed.
func lockContent(ctx context.Context, tx pgx.Tx, sha256 string) error {
	_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", sha256)
	return err
}

// ReasonShared is why a scan's file was kept: another scan was using it.
const ReasonShared = "shared"

// GiveUp takes a scan off a file that another scan names, for a delete, and says whether it did: the row then names no
// file, has the placement given, and any change claimed for it has ended. The lock makes two calls for one content take
// turns, so that both cannot find the other and leave a file nobody names.
func (s *Store) GiveUp(ctx context.Context, id, sha256 string, storedAt json.RawMessage, placement string) (given bool,
	err error) {
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockContent(ctx, tx, sha256); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE scans SET placement = $4, placement_reason = $5, placement_change = NULL,
			placed_to = NULL, held_until = NULL, stored_at = NULL WHERE id = $1 AND `+sharesFile,
			id, sha256, string(storedAt), placement, ReasonShared)
		given = tag.RowsAffected() == 1
		return err
	})
	if err != nil {
		return false, fmt.Errorf("records: give up %s: %w", id, err)
	}
	return given, nil
}

// Corrections is what is recorded for a content; the zero Corrected when nothing is.
func (s *Store) Corrections(ctx context.Context, sha256 string) (Corrected, error) {
	var out Corrected
	rows, err := s.pool.Query(ctx, `SELECT kind, name, by_name, coalesce(note, ''), created_at FROM result_corrections
		WHERE sha256 = $1 ORDER BY created_at DESC, kind, name`, sha256)
	if err != nil {
		return out, fmt.Errorf("records: corrections: %w", err)
	}
	var kind, name, by, note string
	var at time.Time
	_, err = pgx.ForEachRow(rows, []any{&kind, &name, &by, &note, &at}, func() error {
		if out.By == "" {
			out.By, out.Note, out.At = by, note, at
		}
		if kind == kindCaution {
			out.Reasons = append(out.Reasons, name)
		} else {
			out.Signatures = append(out.Signatures, name)
		}
		return nil
	})
	if err != nil {
		return Corrected{}, fmt.Errorf("records: corrections: %w", err)
	}
	return out, nil
}
