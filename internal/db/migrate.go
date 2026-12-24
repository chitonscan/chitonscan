package db

import (
	"context"
	"embed"
	"fmt"
	"io/fs"
	"regexp"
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

// reindexLeftover matches the names PostgreSQL gives the extra indexes of a REINDEX CONCURRENTLY: _ccnew is the
// replacement being built and _ccold the original being retired.
var reindexLeftover = regexp.MustCompile(`_cc(new|old)[0-9]*$`)

// RebuildInvalidIndexes repairs the invalid indexes of the current schema and returns the names of those it rebuilt or
// dropped. An interrupted CREATE INDEX CONCURRENTLY leaves one, which CREATE INDEX IF NOT EXISTS then skips, so a
// migration that was recorded as applied can leave an index PostgreSQL does not use but still maintains. The leftovers
// of an interrupted REINDEX CONCURRENTLY (names ending _ccnew or _ccold) are dropped, since rebuilding them would keep
// a duplicate; every other invalid index is rebuilt with REINDEX INDEX CONCURRENTLY. It holds the same lock as Migrate.
// Rebuilding a large index takes as long as building it did.
func RebuildInvalidIndexes(ctx context.Context, pool *pgxpool.Pool) ([]string, error) {
	locker, err := lock.NewPostgresSessionLocker()
	if err != nil {
		return nil, fmt.Errorf("db: migration lock: %w", err)
	}
	sqlDB := stdlib.OpenDBFromPool(pool)
	defer func() { _ = sqlDB.Close() }()
	conn, err := sqlDB.Conn(ctx)
	if err != nil {
		return nil, fmt.Errorf("db: rebuilding invalid indexes: %w", err)
	}
	defer func() { _ = conn.Close() }()
	if err := locker.SessionLock(ctx, conn); err != nil {
		return nil, fmt.Errorf("db: migration lock: %w", err)
	}
	// ctx may be cancelled, and the lock must still be released.
	defer func() { _ = locker.SessionUnlock(context.WithoutCancel(ctx), conn) }()

	rows, err := conn.QueryContext(ctx, `SELECT c.relname, format('%I.%I', n.nspname, c.relname)
		FROM pg_index i
		JOIN pg_class c ON c.oid = i.indexrelid
		JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE NOT i.indisvalid AND c.relkind = 'i' AND n.nspname = current_schema()
		ORDER BY c.relname`)
	if err != nil {
		return nil, fmt.Errorf("db: finding invalid indexes: %w", err)
	}
	type index struct{ name, quoted string }
	var leftovers, others []index
	for rows.Next() {
		var ix index
		if err := rows.Scan(&ix.name, &ix.quoted); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("db: finding invalid indexes: %w", err)
		}
		if reindexLeftover.MatchString(ix.name) {
			leftovers = append(leftovers, ix)
		} else {
			others = append(others, ix)
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, fmt.Errorf("db: finding invalid indexes: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("db: finding invalid indexes: %w", err)
	}

	var done []string
	// Neither statement can run in a transaction block; each is a statement of its own on this connection.
	for _, ix := range leftovers {
		if _, err := conn.ExecContext(ctx, "DROP INDEX CONCURRENTLY IF EXISTS "+ix.quoted); err != nil {
			return done, fmt.Errorf("db: dropping the leftover index %s: %w", ix.name, err)
		}
		done = append(done, ix.name)
	}
	for _, ix := range others {
		if _, err := conn.ExecContext(ctx, "REINDEX INDEX CONCURRENTLY "+ix.quoted); err != nil {
			return done, fmt.Errorf("db: rebuilding the invalid index %s: %w", ix.name, err)
		}
		done = append(done, ix.name)
	}
	return done, nil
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
