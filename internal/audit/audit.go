// Package audit writes the audit log inside the transaction of the change it records, lists it for the admin console,
// and purges it past retention.
package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// The actions, the list in the system design's Audit log section. Constants, so that a misspelt action fails to
// compile.
const (
	TokenCreate       = "token.create"
	TokenRevoke       = "token.revoke"
	UserCreate        = "user.create"
	UserDisable       = "user.disable"
	UserEnable        = "user.enable"
	UserDelete        = "user.delete"
	UserRole          = "user.role"
	MembershipSet     = "membership.set"
	MembershipRemove  = "membership.remove"
	GroupCreate       = "group.create"
	GroupUpdate       = "group.update"
	GroupRetire       = "group.retire"
	UserPasswordReset = "user.password_reset"
	UserMFAReset      = "user.mfa_reset"
	SessionRevokeAll  = "session.revoke_all"
	UserBootstrap     = "user.bootstrap"
	SettingSet        = "setting.set"
	StorageSet        = "storage.set"
	StorageRemove     = "storage.remove"
	OIDCMapSet        = "oidc_map.set"
	BlocklistSet      = "blocklist.set"
	ScanCancel        = "scan.cancel"
	ScanRelease       = "scan.release"
	ScanDiscard       = "scan.discard"
	ScanCorrect       = "scan.correct"
	ScanDelete        = "scan.delete"
)

// Actions is every action, in the system design's order.
var Actions = []string{TokenCreate, TokenRevoke, UserCreate, UserDisable, UserEnable, UserDelete, UserRole,
	MembershipSet, MembershipRemove, GroupCreate, GroupUpdate, GroupRetire, UserPasswordReset, UserMFAReset,
	SessionRevokeAll,
	UserBootstrap, SettingSet, StorageSet, StorageRemove, OIDCMapSet, BlocklistSet, ScanCancel, ScanRelease, ScanDiscard,
	ScanCorrect, ScanDelete}

// Entry is one audit row to write.
type Entry struct {
	ActorID   *string    // nil for the system or the OIDC provider
	ActorName string     // kept if the user is removed; "system" or "oidc" when ActorID is nil
	Action    string     // one of the constants
	Target    string     // "token:ab12cd34", "user:<id>", "group:<id>", "setting:scan.timeout"
	Detail    any        // marshalled to the detail column; never a secret value; nil is {}
	SourceIP  netip.Addr // the zero Addr for none
}

// Write adds e in tx, the transaction of the change it records, so the change is never made without its record.
func Write(ctx context.Context, tx pgx.Tx, e Entry) error {
	if err := e.check(); err != nil {
		return err
	}
	detail := []byte("{}")
	if e.Detail != nil {
		b, err := json.Marshal(e.Detail)
		if err != nil {
			return fmt.Errorf("audit: detail of %s: %w", e.Action, err)
		}
		detail = b
	}
	var ip *netip.Addr
	if e.SourceIP.IsValid() {
		ip = &e.SourceIP
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_log (actor_id, actor_name, action, target, detail, source_ip)
		VALUES ($1, $2, $3, $4, $5, $6)`, e.ActorID, e.ActorName, e.Action, e.Target, detail, ip); err != nil {
		return fmt.Errorf("audit: writing %s: %w", e.Action, err)
	}
	return nil
}

func (e Entry) check() error {
	switch {
	case !slices.Contains(Actions, e.Action):
		return fmt.Errorf("audit: unknown action %q", e.Action)
	case e.Target == "":
		return errors.New("audit: no target")
	case e.ActorID == nil && e.ActorName != "system" && e.ActorName != "oidc":
		return errors.New(`audit: an entry without an actor id is by "system" or "oidc"`)
	case e.ActorID != nil && e.ActorName == "":
		return errors.New("audit: no actor name")
	}
	return nil
}

// Querier is what List and Purge need: a pool, a connection or a transaction.
type Querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// Query selects rows for the admin console. Empty or zero fields match anything.
type Query struct {
	ActorName string    // exact
	Action    string    // exact
	Target    string    // exact
	From, To  time.Time // From ≤ at < To
	Before    int64     // keyset: rows with id < Before; 0 starts from the newest
	Limit     int       // default 50, at most 500
}

// Row is one audit row.
type Row struct {
	ID        int64
	At        time.Time
	ActorID   *string
	ActorName string
	Action    string
	Target    string
	Detail    json.RawMessage
	SourceIP  netip.Addr // the zero Addr for none
}

const (
	defaultLimit = 50
	maxLimit     = 500
)

// List returns the rows q selects, newest first. The next page is the same Query with Before set to the last row's ID.
func List(ctx context.Context, db Querier, q Query) ([]Row, error) {
	var where []string
	var args []any
	add := func(cond string, v any) {
		args = append(args, v)
		where = append(where, fmt.Sprintf(cond, len(args)))
	}
	if q.ActorName != "" {
		add("actor_name = $%d", q.ActorName)
	}
	if q.Action != "" {
		add("action = $%d", q.Action)
	}
	if q.Target != "" {
		add("target = $%d", q.Target)
	}
	if !q.From.IsZero() {
		add("at >= $%d", q.From)
	}
	if !q.To.IsZero() {
		add("at < $%d", q.To)
	}
	if q.Before > 0 {
		add("id < $%d", q.Before)
	}
	limit := q.Limit
	if limit <= 0 {
		limit = defaultLimit
	}
	limit = min(limit, maxLimit)
	sql := "SELECT id, at, actor_id, actor_name, action, target, detail, source_ip FROM audit_log"
	if len(where) > 0 {
		sql += " WHERE " + strings.Join(where, " AND ")
	}
	sql += fmt.Sprintf(" ORDER BY id DESC LIMIT %d", limit)

	rows, err := db.Query(ctx, sql, args...)
	if err != nil {
		return nil, fmt.Errorf("audit: listing: %w", err)
	}
	var r Row
	var ip *netip.Addr
	var out []Row
	if _, err := pgx.ForEachRow(
		rows,
		[]any{&r.ID, &r.At, &r.ActorID, &r.ActorName, &r.Action, &r.Target, &r.Detail, &ip},
		func() error {
			row := r // copy what the next scan may overwrite in place
			if r.ActorID != nil {
				id := *r.ActorID
				row.ActorID = &id
			}
			row.Detail = append(json.RawMessage(nil), r.Detail...)
			row.SourceIP = netip.Addr{}
			if ip != nil {
				row.SourceIP = *ip
			}
			out = append(out, row)
			return nil
		},
	); err != nil {
		return nil, fmt.Errorf("audit: listing: %w", err)
	}
	return out, nil
}

// Purge calls purge_audit(), which deletes only rows older than audit.retention_days. Web runs it daily.
func Purge(ctx context.Context, db Querier) error {
	if _, err := db.Exec(ctx, "SELECT purge_audit()"); err != nil {
		return fmt.Errorf("audit: purging: %w", err)
	}
	return nil
}
