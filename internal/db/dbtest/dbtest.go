// Package dbtest gives integration tests a PostgreSQL database of their own, on the compose stack
// (deploy/compose). Only _test.go files import it; the import test enforces that.
package dbtest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/chitonscan/chitonscan/internal/db"
)

// passwords are the compose stack's test credentials.
var passwords = map[string]string{
	"postgres": "postgres", "chitond_migrate": "migrate", "chitond_ingress": "ingress",
	"chitond_worker": "worker", "chitond_web": "web",
}

// Address is CHITOND_TEST_POSTGRES; the test is skipped when it is not set.
func Address(t testing.TB) string {
	t.Helper()
	a := os.Getenv("CHITOND_TEST_POSTGRES")
	if a == "" {
		t.Skip("CHITOND_TEST_POSTGRES is not set")
	}
	return a
}

// ConnString is the connection string for user (postgres, the superuser, or one of the four chitond_ roles) to
// database.
func ConnString(t testing.TB, user, database string) string {
	t.Helper()
	return fmt.Sprintf("postgres://%s:%s@%s/%s?sslmode=disable", user, passwords[user], Address(t), database)
}

// AdminExec runs statements as the superuser, in database.
func AdminExec(t testing.TB, database string, sql ...string) {
	t.Helper()
	conn, err := pgx.Connect(t.Context(), ConnString(t, "postgres", database))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	for _, s := range sql {
		if _, err := conn.Exec(t.Context(), s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
}

// NewDatabase creates an empty database owned by chitond_migrate, as the deployment would, and drops it after the
// test.
func NewDatabase(t testing.TB) string {
	t.Helper()
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	name := "chitonscan_t_" + hex.EncodeToString(b)
	AdminExec(t, "postgres", "CREATE DATABASE "+name+" OWNER chitond_migrate")
	admin := ConnString(t, "postgres", "postgres")
	t.Cleanup(func() {
		conn, err := pgx.Connect(context.Background(), admin)
		if err == nil {
			_, _ = conn.Exec(context.Background(), "DROP DATABASE "+name+" WITH (FORCE)")
			_ = conn.Close(context.Background())
		}
	})
	return name
}

// URLFile writes a database.url_file for user.
func URLFile(t testing.TB, user, database string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), user+".url")
	if err := os.WriteFile(p, []byte(ConnString(t, user, database)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// Open returns a pool from db.Open for user, closed after the test.
func Open(t testing.TB, user, database string) *pgxpool.Pool {
	t.Helper()
	pool, err := db.Open(t.Context(), URLFile(t, user, database))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// Migrated returns a new database with every migration applied.
func Migrated(t testing.TB) string {
	t.Helper()
	name := NewDatabase(t)
	if err := db.Migrate(t.Context(), Open(t, "chitond_migrate", name)); err != nil {
		t.Fatal(err)
	}
	return name
}
