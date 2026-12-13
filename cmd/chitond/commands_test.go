//go:build integration

// The commands, run as the real binary against the compose stack's PostgreSQL.
package main_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chitonscan/chitonscan/internal/db/dbtest"
)

// command runs chitond to its end and returns its exit code and output.
func command(t *testing.T, bin, role, cfg string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), bin, args...) //nolint:gosec // the binary just built
	cmd.Env = append(os.Environ(), "CHITOND_ROLE="+role, "CHITOND_CONFIG="+cfg)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	return cmd.ProcessState.ExitCode(), out.String(), errOut.String()
}

func TestCommands(t *testing.T) {
	bin := build(t)
	dir := t.TempDir()
	database := dbtest.NewDatabase(t)
	certFile, keyFile, _ := certificate(t, dir)
	migrateCfg := deployment(t, dir, "migrate", "chitond_migrate", database, "", "")
	webCfg := deployment(t, dir, "web", "chitond_web", database, certFile, keyFile)
	// A migrate configuration that names the working bucket, on the same key.
	withS3 := filepath.Join(dir, "migrate-s3.yaml")
	base, err := os.ReadFile(migrateCfg) //nolint:gosec // just written
	if err != nil {
		t.Fatal(err)
	}
	write(t, withS3, string(base)+`s3: {url: "http://127.0.0.1:8333/work"}`+"\n")

	ok := func(role, cfg string, args ...string) string {
		t.Helper()
		code, stdout, stderr := command(t, bin, role, cfg, args...)
		if code != 0 {
			t.Fatalf("chitond %s exited %d:\n%s%s", strings.Join(args, " "), code, stdout, stderr)
		}
		return stdout
	}
	refused := func(want int, says, role, cfg string, args ...string) {
		t.Helper()
		code, stdout, stderr := command(t, bin, role, cfg, args...)
		if code != want || !strings.Contains(stdout+stderr, says) {
			t.Errorf("chitond %s as %s exited %d, want %d saying %q:\n%s%s", strings.Join(args, " "), role, code, want, says, stdout, stderr)
		}
	}
	apply := func(content string) string {
		t.Helper()
		path := filepath.Join(dir, "apply.yaml")
		write(t, path, content)
		return path
	}
	ok("migrate", migrateCfg, "migrate")

	type printed struct {
		Settings  map[string]any            `json:"settings"`
		Locations map[string]map[string]any `json:"storage_locations"`
	}
	get := func() (printed, string) {
		t.Helper()
		out := ok("web", webCfg, "config", "get")
		var p printed
		if err := json.Unmarshal([]byte(out), &p); err != nil {
			t.Fatalf("config get: %v\n%s", err, out)
		}
		return p, out
	}
	count := func(query string) int {
		t.Helper()
		pool := dbtest.Open(t, "chitond_migrate", database)
		var n int
		if err := pool.QueryRow(t.Context(), query).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	first := apply(`settings: {audit.retention_days: 90, api.sync_max: 1M}
storage_locations:
  archive:
    type: s3
    url: https://s3.example/archive
    deliver: true
    credentials: {accessKey: a, secretKey: the-secret-key}
`)
	refused(1, "s3.url", "migrate", migrateCfg, "config", "apply", first)
	ok("migrate", withS3, "config", "apply", first)
	p, out := get()
	if p.Settings["audit.retention_days"] != float64(90) || p.Settings["api.sync_max"] != "1M" || p.Locations["archive"]["url"] != "https://s3.example/archive" {
		t.Errorf("config get after apply:\n%s", out)
	}
	if p.Settings["records.retention"] == nil {
		t.Error("config get leaves out a setting that has its default")
	}
	if strings.Contains(out, "the-secret-key") || p.Locations["archive"]["credentials"] != nil {
		t.Errorf("config get prints credentials:\n%s", out)
	}
	if n := count("SELECT count(*) FROM storage_locations WHERE position('the-secret-key'::bytea IN credentials) = 0"); n != 1 {
		t.Error("the credentials are not stored encrypted")
	}
	if n := count("SELECT count(*) FROM audit_log WHERE actor_name = 'system' AND action IN ('setting.set', 'storage.set')"); n != 3 {
		t.Errorf("%d audit rows for two settings and a location", n)
	}
	if n := count("SELECT count(*) FROM audit_log WHERE detail::text LIKE '%the-secret-key%'"); n != 0 {
		t.Error("the audit log holds the credentials")
	}

	// Only what is unset, unless --overwrite; and what does not change is not written again.
	second := apply(`settings: {audit.retention_days: 60, scan.timeout: 1h}`)
	ok("migrate", migrateCfg, "config", "apply", second)
	if p, _ := get(); p.Settings["audit.retention_days"] != float64(90) || p.Settings["scan.timeout"] != "1h" {
		t.Errorf("apply without --overwrite: %v, %v", p.Settings["audit.retention_days"], p.Settings["scan.timeout"])
	}
	ok("migrate", migrateCfg, "config", "apply", second, "--overwrite")
	if p, _ := get(); p.Settings["audit.retention_days"] != float64(60) {
		t.Errorf("apply --overwrite: %v", p.Settings["audit.retention_days"])
	}
	rows := count("SELECT count(*) FROM audit_log")
	ok("migrate", withS3, "config", "apply", "--overwrite", apply(`settings: {audit.retention_days: 60}
storage_locations:
  archive:
    type: s3
    url: https://s3.example/archive
    deliver: true
    credentials: {accessKey: a, secretKey: the-secret-key}
`))
	if n := count("SELECT count(*) FROM audit_log"); n != rows {
		t.Errorf("applying what is stored wrote %d audit rows", n-rows)
	}

	// A file that breaks a rule, or names what does not exist, writes nothing.
	refused(1, "audit_retention", "migrate", migrateCfg, "config", "apply", "--overwrite",
		apply(`settings: {audit.retention_days: 0, scan.timeout: 2h}`))
	refused(1, "unknown setting", "migrate", migrateCfg, "config", "apply", "--overwrite",
		apply(`settings: {scan.timeout: 2h, scan.timout: 3h}`))
	if p, _ := get(); p.Settings["scan.timeout"] != "1h" {
		t.Errorf("a refused file changed scan.timeout to %v", p.Settings["scan.timeout"])
	}

	if out := ok("migrate", migrateCfg, "rekey"); out != "changed: 0\nremaining: 0\n" {
		t.Errorf("rekey printed %q", out)
	}
	if out := ok("web", webCfg, "admin", "reset"); len(out) != 21 || strings.Count(out, "\n") != 1 {
		t.Errorf("admin reset printed %q to standard output, want the password alone", out)
	}
	if n := count("SELECT count(*) FROM users WHERE username = 'admin' AND password_change_required"); n != 1 {
		t.Error("admin reset made no administrator")
	}

	// The wrong role, and mistakes in the command line.
	refused(1, "CHITOND_ROLE=migrate", "web", webCfg, "config", "apply", first)
	refused(1, "CHITOND_ROLE=migrate", "web", webCfg, "rekey")
	refused(1, "CHITOND_ROLE=web", "migrate", migrateCfg, "admin", "reset")
	refused(1, "CHITOND_ROLE=worker", "web", webCfg, "clamd-config")
	refused(2, "usage", "migrate", migrateCfg, "config", "apply")
	refused(2, "usage", "migrate", migrateCfg, "rekey", "now")
	refused(2, "unknown command", "migrate", migrateCfg, "config", "delete")
}
