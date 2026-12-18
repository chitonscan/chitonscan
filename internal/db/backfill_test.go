//go:build integration

package db_test

import (
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/chitonscan/chitonscan/internal/db/dbtest"
)

// A scan whose placement was pending before migration 00005 has no placement_at, and the lost-placement check, which
// counts from it, would never see it: the migration gives it its completion time.
func TestMigration5BackfillsPendingPlacements(t *testing.T) {
	name := dbtest.NewDatabase(t)
	pool := dbtest.Open(t, "chitond_migrate", name)
	sqlDB := stdlib.OpenDBFromPool(pool)
	defer func() { _ = sqlDB.Close() }()
	p, err := goose.NewProvider(goose.DialectPostgres, sqlDB, os.DirFS("migrations"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.UpTo(t.Context(), 4); err != nil {
		t.Fatal(err)
	}
	dbtest.AdminExec(t, name,
		`INSERT INTO scans (id, via, state, submitter, outcome, placement, received_at, completed_at) VALUES
		 ('00000000-0000-0000-0000-000000000001', 'ui', 'completed', 'x', 'clean', 'pending', now() - interval '3 days', now() - interval '2 days'),
		 ('00000000-0000-0000-0000-000000000002', 'ui', 'completed', 'x', 'clean', 'done', now() - interval '3 days', now() - interval '2 days')`)
	if _, err := p.Up(t.Context()); err != nil {
		t.Fatal(err)
	}
	var pendingAt, completedAt time.Time
	var doneAt *time.Time
	conn, err := pgx.Connect(t.Context(), dbtest.ConnString(t, "postgres", name))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(t.Context()) }()
	if err := conn.QueryRow(t.Context(), `SELECT placement_at, completed_at FROM scans WHERE placement = 'pending'`).Scan(&pendingAt, &completedAt); err != nil {
		t.Fatalf("a pending placement has no placement_at: %v", err)
	}
	if !pendingAt.Equal(completedAt) {
		t.Errorf("placement_at %v, want the completion time %v", pendingAt, completedAt)
	}
	if err := conn.QueryRow(t.Context(), `SELECT placement_at FROM scans WHERE placement = 'done'`).Scan(&doneAt); err != nil || doneAt != nil {
		t.Errorf("a placement that is not pending has none: %v %v", doneAt, err)
	}
}
