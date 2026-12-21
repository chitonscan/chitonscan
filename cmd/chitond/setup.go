package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/db"
	"github.com/chitonscan/chitonscan/internal/store"
)

// The setup commands provision what the deployment must have before the service runs. They read no deployment file,
// and take the administrative credential they need as a file named by a flag, so no running role has it.

// setupRoles are the login roles of the system design's Database access, in the order they are set up, with the flag
// that names each one's connection string. The first owns the database.
var setupRoles = []struct{ name, flag string }{
	{"chitond_migrate", "migrate-url-file"},
	{"chitond_ingress", "ingress-url-file"},
	{"chitond_worker", "worker-url-file"},
	{"chitond_web", "web-url-file"},
}

// setupDatabase is chitond setup database.
func setupDatabase(ctx context.Context, e env, args []string) error {
	const synopsis = "setup database --admin-url-file F --migrate-url-file F --ingress-url-file F " +
		"--worker-url-file F --web-url-file F"
	fs := flag.NewFlagSet("setup database", flag.ContinueOnError)
	files := map[string]*string{"admin-url-file": fs.String("admin-url-file", "", "an administrator's connection string")}
	for _, r := range setupRoles {
		files[r.flag] = fs.String(r.flag, "", "the connection string of "+r.name)
	}
	if _, err := e.parse(fs, args, synopsis, 0); err != nil {
		return err
	}
	values := map[string]string{}
	order := []string{"admin-url-file"}
	for _, r := range setupRoles {
		order = append(order, r.flag)
	}
	for _, name := range order {
		p := files[name]
		if *p == "" {
			_, _ = fmt.Fprintf(e.stderr, "chitond setup database: --%s is required\n", name)
			return flag.ErrHelp
		}
		b, err := os.ReadFile(*p)
		if err != nil {
			return fmt.Errorf("--%s: %w", name, errors.Unwrap(err))
		}
		values[name] = strings.TrimSpace(string(b))
	}
	cfg, roles, database, err := parseSetupDatabase(values)
	if err != nil {
		return err
	}
	return db.Setup(ctx, cfg, roles, database, setupRoles[0].name, func(s string) { _, _ = fmt.Fprintln(e.stdout, s) })
}

// parseSetupDatabase checks the five connection strings, by the name of the flag that gave each, and returns the
// administrator's connection, the four roles with the passwords their URLs hold, and the database they name. An error
// names the flag and the fault, never a password.
func parseSetupDatabase(values map[string]string) (*pgx.ConnConfig, []db.SetupRole, string, error) {
	cfg, err := pgx.ParseConfig(values["admin-url-file"])
	if err != nil {
		return nil, nil, "", errors.New("--admin-url-file: not a PostgreSQL connection string")
	}
	var roles []db.SetupRole
	var first *url.URL
	for _, r := range setupRoles {
		u, err := url.Parse(values[r.flag])
		if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.User == nil {
			return nil, nil, "", fmt.Errorf("--%s: not a postgres:// URL with a user", r.flag)
		}
		if u.User.Username() != r.name {
			return nil, nil, "", fmt.Errorf("--%s: the user must be %s", r.flag, r.name)
		}
		password, ok := u.User.Password()
		if !ok || password == "" {
			return nil, nil, "", fmt.Errorf("--%s: the URL has no password", r.flag)
		}
		for _, c := range []byte(password) {
			if c < 0x20 || c > 0x7e {
				return nil, nil, "", fmt.Errorf("--%s: the password must be printable ASCII", r.flag)
			}
		}
		if first == nil {
			first = u
			if strings.Trim(u.Path, "/") == "" {
				return nil, nil, "", fmt.Errorf("--%s: the URL names no database", r.flag)
			}
		} else if u.Host != first.Host || u.Path != first.Path {
			return nil, nil, "", fmt.Errorf("--%s: the host, port and database must be those of --%s",
				r.flag, setupRoles[0].flag)
		}
		roles = append(roles, db.SetupRole{Name: r.name, Password: password})
	}
	return cfg, roles, strings.Trim(first.Path, "/"), nil
}

// setupBucket is chitond setup bucket.
func setupBucket(ctx context.Context, e env, args []string) error {
	fs := flag.NewFlagSet("setup bucket", flag.ContinueOnError)
	target := fs.String("url", "", "the working bucket, as s3.url")
	creds := fs.String("credentials-file", "", "an administrative key pair, as s3.credentials_file")
	working := fs.Int("working-days", 2, "days before a working object expires")
	held := fs.Int("held-days", 30, "days before a held upload expires")
	const synopsis = "setup bucket --url URL --credentials-file F [--working-days N] [--held-days N]"
	if _, err := e.parse(fs, args, synopsis, 0); err != nil {
		return err
	}
	if *target == "" || *creds == "" {
		name := "url"
		if *target != "" {
			name = "credentials-file"
		}
		_, _ = fmt.Fprintf(e.stderr, "chitond setup bucket: --%s is required\n", name)
		return flag.ErrHelp
	}
	u, err := config.ParseS3URL(*target)
	if err != nil {
		return fmt.Errorf("--url: %w", err)
	}
	dep := &config.Deployment{S3Target: u}
	dep.S3.CredentialsFile = *creds
	st, err := store.New(dep)
	if err != nil {
		return err
	}
	if err := st.SetLifecycle(ctx, int32(*working), int32(*held)); err != nil { //nolint:gosec // days, small
		return err
	}
	_, _ = fmt.Fprintf(e.stdout, "set the lifecycle rules: working %d days, held %d days\n", *working, *held)
	return nil
}
