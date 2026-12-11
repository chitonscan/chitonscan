package db

import (
	"context"
	"embed"
	"fmt"
	"io/fs"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"
)

//go:embed migrations/*.sql
var migrations embed.FS

// Migrate applies every migration not yet applied, under goose's advisory lock, so two at once take turns.
func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	locker, err := lock.NewPostgresSessionLocker()
	if err != nil {
		return fmt.Errorf("db: migration lock: %w", err)
	}
	sub, err := fs.Sub(migrations, "migrations")
	if err != nil {
		return fmt.Errorf("db: migrations: %w", err)
	}
	sqlDB := stdlib.OpenDBFromPool(pool)
	defer func() { _ = sqlDB.Close() }()
	p, err := goose.NewProvider(goose.DialectPostgres, sqlDB, sub, goose.WithSessionLocker(locker))
	if err != nil {
		return fmt.Errorf("db: migrations: %w", err)
	}
	if _, err := p.Up(ctx); err != nil {
		return fmt.Errorf("db: migrating: %w", err)
	}
	return nil
}

// ErrSchemaTooOld is returned by CheckVersion when the database lacks migrations this release needs.
var ErrSchemaTooOld = fmt.Errorf("db: the database schema is older than this release needs; run chitond migrate")

// CheckVersion refuses a schema older than the newest migration embedded in this release. A newer one is fine: under
// expand then contract it still has everything this release uses.
func CheckVersion(ctx context.Context, pool *pgxpool.Pool) error {
	var have int64
	if err := pool.QueryRow(ctx, "SELECT coalesce(max(version_id), 0) FROM goose_db_version").Scan(&have); err != nil {
		return fmt.Errorf("db: reading the schema version: %w", err)
	}
	if have < newestMigration() {
		return ErrSchemaTooOld
	}
	return nil
}

// newestMigration is the version of the newest embedded migration, from its file name (00001_schema.sql is 1).
func newestMigration() int64 {
	names, _ := fs.Glob(migrations, "migrations/*.sql")
	var newest int64
	for _, n := range names {
		digits, _, _ := strings.Cut(strings.TrimPrefix(n, "migrations/"), "_")
		v, err := strconv.ParseInt(digits, 10, 64)
		if err != nil {
			panic("db: migration " + n + " is not named <version>_<name>.sql")
		}
		newest = max(newest, v)
	}
	return newest
}
