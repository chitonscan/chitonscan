//go:build integration

package db_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/crypt"
	"github.com/chitonscan/chitonscan/internal/db"
	"github.com/chitonscan/chitonscan/internal/db/dbtest"
)

func TestMigrate(t *testing.T) {
	name := dbtest.NewDatabase(t)
	pool := dbtest.Open(t, "chitond_migrate", name)
	for range 2 {
		if err := db.Migrate(t.Context(), pool); err != nil {
			t.Fatal(err)
		}
	}
	var versions []int64
	rows, _ := pool.Query(t.Context(), "SELECT version_id FROM goose_db_version WHERE version_id > 0 ORDER BY id")
	versions, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil || !slices.Equal(versions, []int64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14}) {
		t.Errorf("applied %v, %v; want each migration once", versions, err)
	}

	// Two at once: one waits for the other.
	name = dbtest.NewDatabase(t)
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range 2 {
		p := dbtest.Open(t, "chitond_migrate", name)
		wg.Go(func() { errs[i] = db.Migrate(t.Context(), p) })
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
	var n int
	_ = dbtest.Open(t, "chitond_migrate", name).QueryRow(t.Context(), "SELECT count(*) FROM goose_db_version WHERE version_id = 1").Scan(&n)
	if n != 1 {
		t.Errorf("migration 1 recorded %d times", n)
	}
	_ = dbtest.Open(t, "chitond_migrate", name).QueryRow(t.Context(), "SELECT count(*) FROM goose_db_version WHERE version_id = 2").Scan(&n)
	if n != 1 {
		t.Errorf("migration 2 recorded %d times", n)
	}
}

// TestMigrateRebuildsAnInterruptedSearchIndex: a concurrent build that was interrupted leaves an invalid index of the
// same name, which running the migration again replaces.
func TestMigrateRebuildsAnInterruptedSearchIndex(t *testing.T) {
	name := migratedTo(t, 10)
	ctx := t.Context()
	// As before 00010 was recorded. Later migrations do not run twice, so none is applied yet.
	dbtest.AdminExec(t, name, "DROP INDEX scans_search", "DELETE FROM goose_db_version WHERE version_id = 10")
	connect := func() *pgx.Conn {
		c, err := pgx.Connect(ctx, dbtest.ConnString(t, "postgres", name))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close(context.Background()) })
		return c
	}
	exec := func(c *pgx.Conn, sql string) {
		if _, err := c.Exec(ctx, sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	// A concurrent build waits for the writers of the table, so one that stays open lets it be interrupted.
	writer, builder := connect(), connect()
	exec(writer, "BEGIN")
	exec(writer, "LOCK TABLE scans IN ROW EXCLUSIVE MODE")
	exec(builder, "SET statement_timeout = '1s'")
	if _, err := builder.Exec(ctx, "CREATE INDEX CONCURRENTLY scans_search ON scans (id)"); err == nil {
		t.Fatal("the build was not interrupted")
	}
	exec(writer, "ROLLBACK")

	pool := dbtest.Open(t, "chitond_migrate", name)
	index := func() (valid bool, def string) {
		err := pool.QueryRow(ctx, `SELECT indisvalid, pg_get_indexdef(indexrelid) FROM pg_index
			WHERE indexrelid = 'scans_search'::regclass`).Scan(&valid, &def)
		if err != nil {
			t.Fatal(err)
		}
		return valid, def
	}
	if valid, _ := index(); valid {
		t.Fatal("the interrupted build left a valid index")
	}
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if valid, def := index(); !valid || !strings.Contains(def, "gin_trgm_ops") {
		t.Errorf("after migrating, valid %v: %s", valid, def)
	}
}

// interrupted runs statement (a concurrent index build or rebuild) on scans while a writer holds the table, so that its
// statement_timeout cancels it and it leaves what an interrupted run leaves.
func interrupted(t *testing.T, name, statement string) {
	t.Helper()
	ctx := t.Context()
	connect := func() *pgx.Conn {
		c, err := pgx.Connect(ctx, dbtest.ConnString(t, "postgres", name))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close(context.Background()) })
		return c
	}
	writer, builder := connect(), connect()
	for _, sql := range []string{"BEGIN", "LOCK TABLE scans IN ROW EXCLUSIVE MODE"} {
		if _, err := writer.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := builder.Exec(ctx, "SET statement_timeout = '1s'"); err != nil {
		t.Fatal(err)
	}
	if _, err := builder.Exec(ctx, statement); err == nil {
		t.Fatalf("%s was not interrupted", statement)
	}
	if _, err := writer.Exec(ctx, "ROLLBACK"); err != nil {
		t.Fatal(err)
	}
}

// indexState is whether the index of that name is valid, and its definition; ok is false when there is none.
func indexState(t *testing.T, pool *pgxpool.Pool, index string) (valid bool, def string, ok bool) {
	t.Helper()
	err := pool.QueryRow(t.Context(), `SELECT i.indisvalid, pg_get_indexdef(i.indexrelid) FROM pg_index i
		JOIN pg_class c ON c.oid = i.indexrelid WHERE c.relname = $1 AND c.relnamespace = current_schema()::regnamespace`,
		index).Scan(&valid, &def)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, "", false
	}
	if err != nil {
		t.Fatal(err)
	}
	return valid, def, true
}

// interruptBuild drops index and builds it again, interrupted, so that it is invalid with its definition unchanged.
func interruptBuild(t *testing.T, pool *pgxpool.Pool, name, index string) (def string) {
	t.Helper()
	_, def, ok := indexState(t, pool, index)
	if !ok {
		t.Fatalf("no index %s", index)
	}
	dbtest.AdminExec(t, name, "DROP INDEX "+index)
	interrupted(t, name, strings.Replace(def, "CREATE INDEX", "CREATE INDEX CONCURRENTLY", 1))
	if valid, got, ok := indexState(t, pool, index); !ok || valid || got != def {
		t.Fatalf("after the interrupted build of %s: exists %v, valid %v, %s", index, ok, valid, got)
	}
	return def
}

// TestRebuildInvalidIndexes: the indexes that migrations 00003 to 00009 build concurrently, interrupted, with their
// migrations recorded as applied (so migrating again skips them), are rebuilt with the definitions they had.
func TestRebuildInvalidIndexes(t *testing.T) {
	for _, index := range []string{"scans_callback_pending", "scans_placement_pending_at", "scans_placement_held",
		"scans_sha256_completed", "scans_received"} {
		t.Run(index, func(t *testing.T) {
			name := dbtest.Migrated(t)
			pool := dbtest.Open(t, "chitond_migrate", name)
			def := interruptBuild(t, pool, name, index)
			if err := db.Migrate(t.Context(), pool); err != nil {
				t.Fatal(err)
			}
			if valid, _, _ := indexState(t, pool, index); valid {
				t.Fatal("migrating again repaired the index; the test does not show the problem")
			}
			rebuilt, err := db.RebuildInvalidIndexes(t.Context(), pool)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(rebuilt, []string{index}) {
				t.Errorf("rebuilt %v, want [%s]", rebuilt, index)
			}
			if valid, got, _ := indexState(t, pool, index); !valid || got != def {
				t.Errorf("after rebuilding, valid %v: %s, want %s", valid, got, def)
			}
		})
	}
}

// TestRebuildInvalidIndexesAfterMigrate: with the migration of the index not recorded, Migrate runs it again, skips the
// invalid index, and RebuildInvalidIndexes then repairs it.
func TestRebuildInvalidIndexesAfterMigrate(t *testing.T) {
	name := migratedTo(t, 9)
	pool := dbtest.Open(t, "chitond_migrate", name)
	def := interruptBuild(t, pool, name, "scans_received")
	dbtest.AdminExec(t, name, "DELETE FROM goose_db_version WHERE version_id = 9")
	if err := db.Migrate(t.Context(), pool); err != nil {
		t.Fatal(err)
	}
	if valid, _, _ := indexState(t, pool, "scans_received"); valid {
		t.Fatal("migrating repaired the index; the test does not show the problem")
	}
	rebuilt, err := db.RebuildInvalidIndexes(t.Context(), pool)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(rebuilt, []string{"scans_received"}) {
		t.Errorf("rebuilt %v, want [scans_received]", rebuilt)
	}
	if valid, got, _ := indexState(t, pool, "scans_received"); !valid || got != def {
		t.Errorf("after rebuilding, valid %v: %s, want %s", valid, got, def)
	}
}

// TestRebuildInvalidIndexesDropsReindexLeftovers: an interrupted REINDEX CONCURRENTLY leaves an invalid _ccnew copy next
// to the original, which stays valid. The copy is dropped, not rebuilt.
func TestRebuildInvalidIndexesDropsReindexLeftovers(t *testing.T) {
	name := dbtest.Migrated(t)
	pool := dbtest.Open(t, "chitond_migrate", name)
	_, def, _ := indexState(t, pool, "scans_received")
	interrupted(t, name, "REINDEX INDEX CONCURRENTLY scans_received")
	var leftover string
	if err := pool.QueryRow(t.Context(), `SELECT c.relname FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
		WHERE NOT i.indisvalid AND c.relname LIKE 'scans_received\_cc%'`).Scan(&leftover); err != nil {
		t.Fatalf("the interrupted reindex left no invalid copy: %v", err)
	}
	rebuilt, err := db.RebuildInvalidIndexes(t.Context(), pool)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(rebuilt, []string{leftover}) {
		t.Errorf("rebuilt %v, want [%s]", rebuilt, leftover)
	}
	if _, _, ok := indexState(t, pool, leftover); ok {
		t.Errorf("%s was not dropped", leftover)
	}
	if valid, got, ok := indexState(t, pool, "scans_received"); !ok || !valid || got != def {
		t.Errorf("the original: exists %v, valid %v: %s, want %s", ok, valid, got, def)
	}
}

// TestRebuildInvalidIndexesHealthy: with no invalid index nothing is rebuilt.
func TestRebuildInvalidIndexesHealthy(t *testing.T) {
	pool := dbtest.Open(t, "chitond_migrate", dbtest.Migrated(t))
	rebuilt, err := db.RebuildInvalidIndexes(t.Context(), pool)
	if err != nil || len(rebuilt) != 0 {
		t.Errorf("rebuilt %v, %v; want nothing", rebuilt, err)
	}
}

func TestCheckVersion(t *testing.T) {
	name := dbtest.Migrated(t)
	ingress := dbtest.Open(t, "chitond_ingress", name)
	if err := db.CheckVersion(t.Context(), ingress); err != nil {
		t.Errorf("equal version: %v", err)
	}
	dbtest.AdminExec(t, name, "INSERT INTO goose_db_version (version_id, is_applied) VALUES (3, true)")
	if err := db.CheckVersion(t.Context(), ingress); err != nil {
		t.Errorf("higher version: %v", err)
	}
	dbtest.AdminExec(t, name, "DELETE FROM goose_db_version WHERE version_id >= 2")
	if err := db.CheckVersion(t.Context(), ingress); !errors.Is(err, db.ErrSchemaTooOld) {
		t.Errorf("lower version: %v", err)
	}
}

// migratedTo is a database with the migrations up to version.
func migratedTo(t *testing.T, version int64) string {
	t.Helper()
	name := dbtest.NewDatabase(t)
	sqlDB := stdlib.OpenDBFromPool(dbtest.Open(t, "chitond_migrate", name))
	t.Cleanup(func() { _ = sqlDB.Close() })
	p, err := goose.NewProvider(goose.DialectPostgres, sqlDB, os.DirFS("migrations"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.UpTo(t.Context(), version); err != nil {
		t.Fatal(err)
	}
	return name
}

// grants is Database access in the system design: per role, "table:PRIVS" for every column or "table(c, …):PRIVS"
// for some, with S, I, U and D for SELECT, INSERT, UPDATE and DELETE.
var grants = map[string][]string{
	"chitond_ingress": {
		"goose_db_version:S", "settings:S", "storage_locations:S",
		"users(id,username,oidc_issuer,password_change_required,disabled_at):S",
		"groups:S", "memberships:S", "permission_levels:S", "sessions:S", "sessions(last_seen):U",
		"oidc_grants(user_id):S",
		"api_tokens(id,kind,ident,token_hash,owner_id,group_id,permission,expires_at,revoked_at,last_used_at):S",
		"api_tokens(last_used_at):U", "scans:SID", "scans(resume,stored_at):U", "scan_findings:S",
		"result_corrections:S",
	},
	"chitond_worker": {
		"goose_db_version:S", "settings:S", "storage_locations:S",
		"scans:SIUD", "scan_findings:SIUD", "scan_events:SIUD",
		"api_tokens(id,callback_secret,revoked_at,expires_at):S", "groups:SD",
		"hash_blocklist:S", "hash_blocklist_version:S", "result_corrections:S",
	},
	"chitond_web": {
		"goose_db_version:S",
		"users:SIUD", "recovery_codes:SIUD", "sessions:SIUD", "oidc_grants:SIUD", "groups:SIUD", "memberships:SIUD",
		"api_tokens:SIUD", "settings:SIUD", "storage_locations:SIUD", "oidc_group_map:SIUD", "hash_blocklist:SIUD",
		"hash_blocklist_version:SU", "permission_levels:S", "scan_findings:S", "scan_events:SI", "scans:SU",
		"audit_log:SI", "result_corrections:SIUD",
	},
}

func TestGrants(t *testing.T) {
	name := dbtest.Migrated(t)
	admin, err := pgx.Connect(t.Context(), dbtest.ConnString(t, "postgres", name))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = admin.Close(context.Background()) }()

	rows, _ := admin.Query(t.Context(), `SELECT table_name, column_name FROM information_schema.columns
		WHERE table_schema = 'public' ORDER BY table_name, ordinal_position`)
	columns := map[string][]string{}
	var table, column string
	if _, err := pgx.ForEachRow(rows, []any{&table, &column}, func() error {
		columns[table] = append(columns[table], column)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	privs := map[byte]string{'S': "SELECT", 'I': "INSERT", 'U': "UPDATE", 'D': "DELETE"}
	for role, list := range grants {
		want := map[string]bool{}
		for _, g := range list {
			target, ps, _ := strings.Cut(g, ":")
			tbl, cols, some := strings.Cut(strings.TrimSuffix(target, ")"), "(")
			if _, ok := columns[tbl]; !ok {
				t.Fatalf("%s: no table %s", role, tbl)
			}
			for _, p := range []byte(ps) {
				if p == 'D' {
					want[tbl+":D"] = true
					continue
				}
				names := columns[tbl]
				if some {
					names = strings.Split(cols, ",")
				}
				for _, c := range names {
					want[tbl+"."+c+":"+string(p)] = true
				}
			}
		}
		got := map[string]bool{}
		for _, tbl := range slices.Sorted(maps.Keys(columns)) {
			var del bool
			if err := admin.QueryRow(t.Context(), "SELECT has_table_privilege($1, $2, 'DELETE')", role, "public."+tbl).Scan(&del); err != nil {
				t.Fatal(err)
			}
			if del {
				got[tbl+":D"] = true
			}
			for _, c := range columns[tbl] {
				for _, p := range []byte("SIU") {
					var ok bool
					if err := admin.QueryRow(t.Context(), "SELECT has_column_privilege($1, $2, $3, $4)", role, "public."+tbl, c, privs[p]).Scan(&ok); err != nil {
						t.Fatal(err)
					}
					if ok {
						got[tbl+"."+c+":"+string(p)] = true
					}
				}
			}
		}
		for k := range want {
			if !got[k] {
				t.Errorf("%s lacks %s", role, k)
			}
		}
		for k := range got {
			if !want[k] {
				t.Errorf("%s has %s, which Database access does not give it", role, k)
			}
		}
		var exec bool
		_ = admin.QueryRow(t.Context(), "SELECT has_function_privilege($1, 'public.purge_audit()', 'EXECUTE')", role).Scan(&exec)
		if exec != (role == "chitond_web") {
			t.Errorf("%s may execute purge_audit(): %v", role, exec)
		}
	}
}

// TestRefusals runs, as each role, what the system design says it must be refused.
func TestRefusals(t *testing.T) {
	name := dbtest.Migrated(t)
	dbtest.AdminExec(t, name,
		`INSERT INTO users (id, username, display_name, totp_secret) VALUES ('00000000-0000-0000-0000-000000000001', 'u', 'U', 'x')`,
		`INSERT INTO oidc_grants VALUES ('00000000-0000-0000-0000-000000000001', 'r', now())`,
		`INSERT INTO storage_locations VALUES ('loc', '{"flow": "move"}')`)
	web := dbtest.Open(t, "chitond_web", name)
	if _, err := web.Exec(t.Context(), "INSERT INTO audit_log (actor_name, action, target) VALUES ('t', 'test', 'x')"); err != nil {
		t.Fatalf("web adding to the audit log: %v", err)
	}
	refused := map[string][]string{
		"chitond_ingress": {
			"SELECT totp_secret FROM users", "SELECT password_hash FROM users", "SELECT refresh FROM oidc_grants",
			"SELECT callback_secret FROM api_tokens",
			"SELECT * FROM audit_log", "INSERT INTO audit_log (actor_name, action, target) VALUES ('t', 'x', 'x')",
		},
		"chitond_worker": {"SELECT * FROM users", "SELECT * FROM sessions", "SELECT * FROM audit_log"},
		"chitond_web":    {"UPDATE audit_log SET action = 'changed'", "DELETE FROM audit_log", "TRUNCATE audit_log"},
	}
	for _, role := range []string{"chitond_ingress", "chitond_worker"} {
		refused[role] = append(refused[role], "UPDATE audit_log SET action = 'changed'", "DELETE FROM audit_log")
	}
	for role, statements := range refused {
		pool := dbtest.Open(t, role, name)
		for _, s := range statements {
			if _, err := pool.Exec(t.Context(), s); err == nil || !strings.Contains(err.Error(), "permission denied") {
				t.Errorf("%s: %s: %v", role, s, err)
			}
		}
	}

	// purge_audit() deletes only rows older than audit.retention_days.
	if _, err := web.Exec(t.Context(), `INSERT INTO audit_log (at, actor_name, action, target) VALUES
		(now() - interval '31 days', 't', 'old', 'x'), (now() - interval '29 days', 't', 'recent', 'x')`); err != nil {
		t.Fatal(err)
	}
	if _, err := web.Exec(t.Context(), "SELECT purge_audit()"); err != nil {
		t.Fatal(err)
	}
	rows, _ := web.Query(t.Context(), "SELECT action FROM audit_log ORDER BY action")
	left, _ := pgx.CollectRows(rows, pgx.RowTo[string])
	if !slices.Equal(left, []string{"recent", "test"}) {
		t.Errorf("after purge_audit(): %v", left)
	}
	if _, err := web.Exec(t.Context(), `INSERT INTO settings (key, value) VALUES ('audit.retention_days', '7')`); err != nil {
		t.Fatal(err)
	}
	_, _ = web.Exec(t.Context(), "SELECT purge_audit()")
	rows, _ = web.Query(t.Context(), "SELECT action FROM audit_log ORDER BY action")
	left, _ = pgx.CollectRows(rows, pgx.RowTo[string])
	if !slices.Equal(left, []string{"test"}) {
		t.Errorf("after purge_audit() with 7 days: %v", left)
	}
}

func seedConfig(t *testing.T, name string) {
	t.Helper()
	dbtest.AdminExec(t, name,
		`INSERT INTO settings (key, value) VALUES ('scan.timeout', '"1h"'), ('archive.depth', '4')`,
		`INSERT INTO storage_locations VALUES ('archive', '{"group": "g", "flow": "tag"}')`,
		`INSERT INTO groups (id, name) VALUES ('00000000-0000-0000-0000-0000000000aa', 'admins')`,
		`INSERT INTO oidc_group_map VALUES ('ops', '00000000-0000-0000-0000-0000000000aa', 'submit')`,
		`UPDATE hash_blocklist_version SET version = 7`)
}

func TestLoad(t *testing.T) {
	name := dbtest.Migrated(t)
	seedConfig(t, name)
	for _, role := range []config.Role{config.RoleIngress, config.RoleWorker, config.RoleWeb} {
		raw, err := db.NewConfigSource(dbtest.Open(t, "chitond_"+string(role), name)).Load(t.Context(), role)
		if err != nil {
			t.Errorf("%s: %v", role, err)
			continue
		}
		if !strings.Contains(string(raw.Settings), `"scan.timeout": "1h"`) || len(raw.Locations) != 1 {
			t.Errorf("%s: settings %s, locations %v", role, raw.Settings, raw.Locations)
		}
		if !strings.Contains(string(raw.Locations["archive"]), `"flow": "tag"`) {
			t.Errorf("%s: location %s", role, raw.Locations["archive"])
		}
		wantVersion, wantMap := int64(0), 0
		if role != config.RoleIngress {
			wantVersion = 7
		}
		if role == config.RoleWeb {
			wantMap = 1
		}
		if raw.BlocklistVersion != wantVersion || len(raw.GroupMap) != wantMap {
			t.Errorf("%s: blocklist version %d, group map %v", role, raw.BlocklistVersion, raw.GroupMap)
		}
		if role == config.RoleWeb && raw.GroupMap[0] != (config.GroupMapping{ClaimValue: "ops", GroupID: "00000000-0000-0000-0000-0000000000aa", Permission: "submit"}) {
			t.Errorf("group map %+v", raw.GroupMap)
		}
	}
	// With no rows, the settings are an empty object.
	raw, err := db.NewConfigSource(dbtest.Open(t, "chitond_worker", dbtest.Migrated(t))).Load(t.Context(), config.RoleWorker)
	if err != nil || string(raw.Settings) != "{}" {
		t.Errorf("no rows: %s, %v", raw.Settings, err)
	}
}

func notify(t *testing.T, pool *pgxpool.Pool, commit bool) {
	t.Helper()
	tx, err := pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(t.Context(), "NOTIFY chitond_config"); err != nil {
		t.Fatal(err)
	}
	if commit {
		err = tx.Commit(t.Context())
	} else {
		err = tx.Rollback(t.Context())
	}
	if err != nil {
		t.Fatal(err)
	}
}

func nextWithin(n *db.ConfigNotifier, d time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	return n.Next(ctx)
}

func TestNotifier(t *testing.T) {
	name := dbtest.Migrated(t)
	web := dbtest.Open(t, "chitond_web", name)
	n := db.NewConfigNotifier(dbtest.URLFile(t, "chitond_worker", name), slog.New(slog.DiscardHandler))
	defer n.Close()

	if err := nextWithin(n, 5*time.Second); err != nil {
		t.Fatalf("first Next: %v", err)
	}
	notify(t, web, true)
	if err := nextWithin(n, 5*time.Second); err != nil {
		t.Errorf("after a committed NOTIFY: %v", err)
	}
	notify(t, web, false)
	if err := nextWithin(n, 500*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("after a rolled-back NOTIFY: %v", err)
	}

	dbtest.AdminExec(t, name, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity
		WHERE usename = 'chitond_worker' AND query = 'LISTEN chitond_config'`)
	start := time.Now()
	if err := nextWithin(n, 10*time.Second); err != nil {
		t.Fatalf("after the connection was killed: %v", err)
	}
	t.Logf("listening again after %v", time.Since(start).Round(time.Millisecond))
	notify(t, web, true)
	if err := nextWithin(n, 5*time.Second); err != nil {
		t.Errorf("a NOTIFY after reconnecting: %v", err)
	}
}

func TestConnectionString(t *testing.T) {
	name := dbtest.Migrated(t)
	file := dbtest.URLFile(t, "chitond_web", name)
	pool, err := db.Open(t.Context(), file)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	user := func() string {
		var u string
		if err := pool.QueryRow(t.Context(), "SELECT current_user").Scan(&u); err != nil {
			t.Fatal(err)
		}
		return u
	}
	if u := user(); u != "chitond_web" {
		t.Fatalf("connected as %s", u)
	}
	if err := os.WriteFile(file, []byte(dbtest.ConnString(t, "chitond_worker", name)), 0o600); err != nil {
		t.Fatal(err)
	}
	if u := user(); u != "chitond_web" {
		t.Errorf("an open connection changed to %s", u)
	}
	pool.Reset() // the next query makes a new connection
	if u := user(); u != "chitond_worker" {
		t.Errorf("a new connection is %s, want chitond_worker", u)
	}

	if err := os.WriteFile(file, []byte("postgres://u:hunter2@[::1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Open(t.Context(), file); err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("a bad connection string: %v", err)
	}
}

func TestReloading(t *testing.T) {
	name := dbtest.Migrated(t)
	dep := testDeployment(t)
	web := dbtest.Open(t, "chitond_web", name)
	n := db.NewConfigNotifier(dbtest.URLFile(t, "chitond_worker", name), slog.New(slog.DiscardHandler))
	r := config.NewReloader(config.RoleWorker, dep, db.NewConfigSource(dbtest.Open(t, "chitond_worker", name)), n, slog.New(slog.DiscardHandler))
	changed := make(chan *config.Snapshot, 10)
	r.OnChange(func(_, s *config.Snapshot) { changed <- s })
	if err := r.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	defer func() { cancel(); <-done; n.Close() }() // Run has returned, so Next is not using the connection
	timeout := func(d time.Duration) time.Duration {
		select {
		case s := <-changed:
			return time.Duration(s.Settings.ScanTimeout)
		case <-time.After(10 * time.Second):
			t.Fatal("no reload")
			return 0
		}
	}
	timeout(0) // the first Next, on connecting

	// A change committed with NOTIFY reaches the Reloader.
	if _, err := web.Exec(t.Context(), `INSERT INTO settings (key, value) VALUES ('scan.timeout', '"1h"')`); err != nil {
		t.Fatal(err)
	}
	notify(t, web, true)
	if got := timeout(0); got != time.Hour {
		t.Errorf("scan.timeout %v after NOTIFY", got)
	}

	// A change without NOTIFY, then the listening connection killed: the reload on reconnecting finds it.
	if _, err := web.Exec(t.Context(), `UPDATE settings SET value = '"30m"' WHERE key = 'scan.timeout'`); err != nil {
		t.Fatal(err)
	}
	dbtest.AdminExec(t, name, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity
		WHERE usename = 'chitond_worker' AND query = 'LISTEN chitond_config'`)
	if got := timeout(0); got != 30*time.Minute {
		t.Errorf("scan.timeout %v after reconnecting", got)
	}
}

func testDeployment(t *testing.T) *config.Deployment {
	t.Helper()
	dir := t.TempDir()
	var files []string
	for _, f := range []string{"db", "key", "valkey", "s3", "tls.crt", "tls.key"} {
		p := filepath.Join(dir, f)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		files = append(files, p)
	}
	cfg := filepath.Join(dir, "config.yaml")
	yaml := fmt.Sprintf(`
database: {url_file: %s}
encryption: {key_file: %s}
valkey: {address: "valkey:6379", password_file: %s}
s3: {url: "http://seaweedfs:8333/work", credentials_file: %s}
tls: {cert_file: %s, key_file: %s}
web: {public_url: "https://scan.example"}
net: {cluster_ranges: [10.42.0.0/16]}
`, files[0], files[1], files[2], files[3], files[4], files[5])
	if err := os.WriteFile(cfg, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	dep, err := config.LoadDeployment(cfg, config.RoleWorker, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return dep
}

func TestRekey(t *testing.T) {
	name := dbtest.Migrated(t)
	keyFile := filepath.Join(t.TempDir(), "key")
	key := func(b byte) string { return strings.Repeat(string(rune('A'+b)), 43) + "=" }
	if err := os.WriteFile(keyFile, []byte("1:"+key(0)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := crypt.New(keyFile)
	enc := func(s string) []byte {
		v, err := c.Encrypt([]byte(s))
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	migrate := dbtest.Open(t, "chitond_migrate", name)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := migrate.Exec(t.Context(), sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	uid := "00000000-0000-0000-0000-000000000001"
	exec(`INSERT INTO users (id, username, display_name, totp_secret) VALUES ($1, 'u', 'U', $2)`, uid, enc("totp"))
	exec(`INSERT INTO users (id, username, display_name) VALUES ('00000000-0000-0000-0000-000000000002', 'none', 'N')`)
	exec(`INSERT INTO oidc_grants VALUES ($1, $2, now())`, uid, enc("refresh"))
	exec(`INSERT INTO api_tokens (id, kind, ident, token_hash, label, owner_id, callback_secret, expires_at)
		VALUES ('00000000-0000-0000-0000-0000000000f1', 'personal', 'abcd1234', '\x00', 't', $1, $2, now() + interval '1 day')`, uid, enc("whsec"))
	// More tokens than one batch.
	for i := range 599 {
		exec(`INSERT INTO api_tokens (id, kind, ident, token_hash, label, owner_id, callback_secret, expires_at)
			VALUES ($1, 'personal', $2, $3, 't', $4, $5, now() + interval '1 day')`,
			fmt.Sprintf("00000000-0000-0000-0001-%012d", i), fmt.Sprintf("i%07d", i), []byte(fmt.Sprintf("h%d", i)), uid,
			enc(fmt.Sprintf("secret%d", i)))
	}

	if err := os.WriteFile(keyFile, []byte("1:"+key(0)+"\n2:"+key(1)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	changed, remaining, err := db.Rekey(t.Context(), migrate, c)
	if err != nil || changed != 602 || remaining != 0 {
		t.Fatalf("Rekey = %d, %d, %v; want 602, 0", changed, remaining, err)
	}
	for _, q := range []string{"SELECT totp_secret FROM users WHERE totp_secret IS NOT NULL", "SELECT refresh FROM oidc_grants",
		"SELECT callback_secret FROM api_tokens WHERE ident = 'i0000598'"} {
		var v []byte
		if err := migrate.QueryRow(t.Context(), q).Scan(&v); err != nil {
			t.Fatal(err)
		}
		if cur, err := c.Current(v); !cur || err != nil {
			t.Errorf("%s: not on the new key", q)
		}
		if _, err := c.Decrypt(v); err != nil {
			t.Errorf("%s: %v", q, err)
		}
	}
	var plain []byte
	_ = migrate.QueryRow(t.Context(), "SELECT callback_secret FROM api_tokens WHERE ident = 'i0000042'").Scan(&plain)
	if got, _ := c.Decrypt(plain); string(got) != "secret42" {
		t.Errorf("token 42 decrypts to %q", got)
	}
	if changed, remaining, err := db.Rekey(t.Context(), migrate, c); err != nil || changed != 0 || remaining != 0 {
		t.Errorf("second Rekey = %d, %d, %v", changed, remaining, err)
	}
}

func TestLocks(t *testing.T) {
	name := dbtest.Migrated(t)
	podA, podB := dbtest.Open(t, "chitond_web", name), dbtest.Open(t, "chitond_web", name)
	const key = 4242
	// held takes the lock and registers its release as a cleanup, so a test that stops early still returns the
	// connection: the pool's Close, also a cleanup, waits for every acquired connection.
	held := func(pool *pgxpool.Pool, what string) func() {
		t.Helper()
		release, ok, err := db.TryLock(t.Context(), pool, key)
		if err != nil || !ok {
			t.Fatalf("%s: %v, %v", what, ok, err)
		}
		var once sync.Once
		f := func() { once.Do(release) }
		t.Cleanup(f)
		return f
	}
	releaseA := held(podA, "first TryLock")
	if _, ok, err := db.TryLock(t.Context(), podB, key); err != nil || ok {
		t.Fatalf("second TryLock while held: %v, %v", ok, err)
	}
	releaseA()
	releaseB := held(podB, "TryLock after release")

	// The holder's connection is terminated: the lock goes with it. pg_terminate_backend only signals the backend
	// unless given a timeout, and the backend holds the lock until it has exited, so wait for that.
	admin, err := pgx.Connect(t.Context(), dbtest.ConnString(t, "postgres", name))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = admin.Close(context.Background()) }()
	var terminated bool
	if err := admin.QueryRow(t.Context(), "SELECT pg_terminate_backend(pid, 5000) FROM pg_locks "+
		"WHERE locktype = 'advisory' AND objid = $1", key).Scan(&terminated); err != nil || !terminated {
		t.Fatalf("terminating the holder: %v, %v", terminated, err)
	}
	held(podA, "TryLock after the holder was terminated")()
	releaseB() // its connection is gone; release must not hang or panic
}
