//go:build integration

package db

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
)

// recorder is a pgx tracer that keeps every statement and argument the administrator's connection sends.
type recorder struct {
	mu   sync.Mutex
	sent []string
	args [][]any
}

func (r *recorder) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sent = append(r.sent, d.SQL)
	r.args = append(r.args, d.Args)
	return ctx
}

func (r *recorder) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// setupServer is the compose stack's second PostgreSQL, which has none of the four roles: setting the roles up on the
// one the other tests use would change the passwords they log in with. The test is skipped without it.
func setupServer(t *testing.T) (host string, port uint16) {
	t.Helper()
	addr := os.Getenv("CHITOND_TEST_POSTGRES_SETUP")
	if addr == "" {
		t.Skip("CHITOND_TEST_POSTGRES_SETUP is not set")
	}
	cfg, err := pgx.ParseConfig("postgres://postgres:postgres@" + addr + "/postgres?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	return cfg.Host, cfg.Port
}

func adminConfig(t *testing.T, host string, port uint16) *pgx.ConnConfig {
	t.Helper()
	cfg, err := pgx.ParseConfig(fmt.Sprintf("postgres://postgres:postgres@%s:%d/postgres?sslmode=disable", host, port))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func login(host string, port uint16, user, password, database string) error {
	cfg, err := pgx.ParseConfig(fmt.Sprintf("postgres://%s@%s:%d/%s?sslmode=disable", "x", host, port, database))
	if err != nil {
		return err
	}
	cfg.User, cfg.Password = user, password // as given, not escaped into a URL
	conn, err := pgx.ConnectConfig(context.Background(), cfg)
	if err != nil {
		return err
	}
	return conn.Close(context.Background())
}

const setupDatabaseName = "chitonscan_setup_test"

var setupNames = []string{"chitond_migrate", "chitond_ingress", "chitond_worker", "chitond_web"}

func cleanSetup(t *testing.T, host string, port uint16) {
	t.Helper()
	drop := func() {
		conn, err := pgx.ConnectConfig(context.Background(), adminConfig(t, host, port))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close(context.Background()) }()
		_, _ = conn.Exec(context.Background(), "DROP DATABASE IF EXISTS "+setupDatabaseName)
		for _, n := range setupNames {
			_, _ = conn.Exec(context.Background(), "DROP ROLE IF EXISTS "+n)
		}
	}
	drop()
	t.Cleanup(drop)
}

func TestSetupDatabase(t *testing.T) {
	host, port := setupServer(t)
	cleanSetup(t, host, port)
	ctx := t.Context()
	// Characters a URL would percent-encode, and ones SQL quoting must handle.
	passwords := []string{`p%a'ss\w d`, `a@b:c/d?e#f`, `x"y;z--`, `$$ q $$`, `\\\'\\`}
	roles := func(pw []string) []SetupRole {
		var out []SetupRole
		for i, n := range setupNames {
			out = append(out, SetupRole{Name: n, Password: pw[i]})
		}
		return out
	}
	run := func(pw []string) (*recorder, []string) {
		cfg := adminConfig(t, host, port)
		rec := &recorder{}
		cfg.Tracer = rec
		var said []string
		if err := Setup(ctx, cfg, roles(pw), setupDatabaseName, "chitond_migrate", func(s string) { said = append(said, s) }); err != nil {
			t.Fatal(err)
		}
		return rec, said
	}

	rec, said := run(passwords)
	for _, w := range []string{"created role chitond_migrate", "created role chitond_web", "created database " + setupDatabaseName} {
		if !strings.Contains(strings.Join(said, "\n"), w) {
			t.Errorf("first run said %q, want %q", said, w)
		}
	}
	for i, n := range setupNames {
		if err := login(host, port, n, passwords[i], setupDatabaseName); err != nil {
			t.Errorf("%s does not log in with its original password: %v", n, err)
		}
		if login(host, port, n, passwords[i]+"x", setupDatabaseName) == nil {
			t.Errorf("%s logs in with a wrong password", n)
		}
	}

	// What was sent: no plaintext anywhere, and PostgreSQL stored the verifier it was given.
	var verifiers []string
	for i := range rec.sent {
		text := rec.sent[i] + fmt.Sprint(rec.args[i]...)
		for _, p := range passwords {
			if strings.Contains(text, p) {
				t.Errorf("a statement or argument holds a password: %.40q", text)
			}
		}
		for _, a := range rec.args[i] {
			if s, ok := a.(string); ok && strings.HasPrefix(s, "SCRAM-SHA-256$4096:") {
				verifiers = append(verifiers, s)
			}
		}
	}
	if len(verifiers) != len(setupNames) {
		t.Fatalf("%d verifiers were sent, want %d", len(verifiers), len(setupNames))
	}
	admin, err := pgx.ConnectConfig(ctx, adminConfig(t, host, port))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = admin.Close(context.Background()) }()
	for i, n := range setupNames {
		var stored string
		if err := admin.QueryRow(ctx, "SELECT rolpassword FROM pg_authid WHERE rolname = $1", n).Scan(&stored); err != nil {
			t.Fatal(err)
		}
		if stored != verifiers[i] {
			t.Errorf("%s: PostgreSQL stored %q, not the verifier sent", n, stored)
		}
	}
	var owner string
	if err := admin.QueryRow(ctx, "SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = $1", setupDatabaseName).Scan(&owner); err != nil || owner != "chitond_migrate" {
		t.Errorf("the database's owner is %q, %v", owner, err)
	}

	// A second run, and then a changed password.
	again, said := run(passwords)
	seen := map[string]bool{}
	for _, v := range verifiers {
		seen[v] = true
	}
	for i := range again.args {
		for _, a := range again.args[i] {
			if v, ok := a.(string); ok && strings.HasPrefix(v, "SCRAM-SHA-256$") && seen[v] {
				t.Errorf("a verifier was sent twice: the salt is not random: %.30s", v)
			}
		}
	}
	if !strings.Contains(strings.Join(said, "\n"), "updated role chitond_worker") || !strings.Contains(strings.Join(said, "\n"), "updated database") {
		t.Errorf("second run said %q", said)
	}
	for i, n := range setupNames {
		if err := login(host, port, n, passwords[i], setupDatabaseName); err != nil {
			t.Errorf("after a second run, %s: %v", n, err)
		}
	}
	changed := append([]string{}, passwords...)
	changed[2] = `new'pass%word`
	run(changed)
	if err := login(host, port, "chitond_worker", changed[2], setupDatabaseName); err != nil {
		t.Errorf("the changed password does not log in: %v", err)
	}
	if login(host, port, "chitond_worker", passwords[2], setupDatabaseName) == nil {
		t.Error("the old password still logs in")
	}
}
