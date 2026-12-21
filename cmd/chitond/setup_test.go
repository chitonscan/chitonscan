package main

import (
	"strings"
	"testing"
)

func setupFiles() map[string]string {
	//nolint:gosec // test passwords
	return map[string]string{
		"admin-url-file":   "postgres://postgres:adminpw@db:5432/postgres",
		"migrate-url-file": "postgres://chitond_migrate:m%25igrate@db:5432/chitonscan",
		"ingress-url-file": "postgres://chitond_ingress:ingress@db:5432/chitonscan",
		"worker-url-file":  "postgres://chitond_worker:wor%27ker@db:5432/chitonscan",
		"web-url-file":     "postgres://chitond_web:w%5Ceb@db:5432/chitonscan",
	}
}

func TestSetupDatabaseTakesPasswordsFromTheURLs(t *testing.T) {
	cfg, roles, database, err := parseSetupDatabase(setupFiles())
	if err != nil {
		t.Fatal(err)
	}
	if database != "chitonscan" || cfg.User != "postgres" || cfg.Password != "adminpw" {
		t.Errorf("database %q, administrator %q", database, cfg.User)
	}
	want := map[string]string{"chitond_migrate": "m%igrate", "chitond_ingress": "ingress", "chitond_worker": "wor'ker", "chitond_web": `w\eb`}
	if len(roles) != 4 || roles[0].Name != "chitond_migrate" {
		t.Fatalf("roles %v: the migrations role must come first, as it owns the database", roles)
	}
	for _, r := range roles {
		if r.Password != want[r.Name] {
			t.Errorf("%s: the password is not the decoded one from its URL", r.Name)
		}
	}
}

func TestSetupDatabaseRefusals(t *testing.T) {
	for _, tc := range []struct {
		name, key, value, want string
	}{
		{"the wrong user", "worker-url-file", "postgres://chitond_web:x@db:5432/chitonscan", "--worker-url-file: the user must be chitond_worker"},
		{"another database", "web-url-file", "postgres://chitond_web:x@db:5432/other", "--web-url-file: the host, port and database must be those of --migrate-url-file"},
		{"another host", "web-url-file", "postgres://chitond_web:x@other:5432/chitonscan", "--web-url-file: the host, port and database must be those"},
		{"no password", "ingress-url-file", "postgres://chitond_ingress@db:5432/chitonscan", "--ingress-url-file: the URL has no password"},
		{"an empty password", "ingress-url-file", "postgres://chitond_ingress:@db:5432/chitonscan", "--ingress-url-file: the URL has no password"},
		{"a non-ASCII password", "ingress-url-file", "postgres://chitond_ingress:caf%C3%A9@db:5432/chitonscan", "--ingress-url-file: the password must be printable ASCII"},
		{"a control character", "ingress-url-file", "postgres://chitond_ingress:a%0Ab@db:5432/chitonscan", "--ingress-url-file: the password must be printable ASCII"},
		{"not a URL", "migrate-url-file", "host=db user=chitond_migrate", "--migrate-url-file: not a postgres:// URL"},
		{"no database", "migrate-url-file", "postgres://chitond_migrate:x@db:5432", "--migrate-url-file: the URL names no database"},
		{"a bad administrator", "admin-url-file", "postgres://u:p@[bad", "--admin-url-file: not a PostgreSQL connection string"},
	} {
		files := setupFiles()
		files[tc.key] = tc.value
		_, _, _, err := parseSetupDatabase(files)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
			continue
		}
		for _, secret := range []string{"adminpw", "wor'ker", "m%igrate", ":x@"} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("%s: the error holds %q: %v", tc.name, secret, err)
			}
		}
	}
}
