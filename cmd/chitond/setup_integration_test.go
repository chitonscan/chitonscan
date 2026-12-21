//go:build integration

package main_test

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/jackc/pgx/v5"
)

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil { //nolint:gosec // the test's own directory
		t.Fatal(err)
	}
	return p
}

// The setup commands, run as the real binary, with no role and no deployment file.
func TestSetupCommands(t *testing.T) {
	addr, s3addr := os.Getenv("CHITOND_TEST_POSTGRES_SETUP"), os.Getenv("CHITOND_TEST_S3")
	if addr == "" || s3addr == "" {
		t.Skip("CHITOND_TEST_POSTGRES_SETUP and CHITOND_TEST_S3 are not both set")
	}
	bin := build(t)
	dir := t.TempDir()

	// A database of a name no other test uses, on the server that has none of the four roles.
	passwords := map[string]string{"chitond_migrate": `m%gr'te\`, "chitond_ingress": "in gress", "chitond_worker": `w@rk:r/?#`, "chitond_web": `w"eb;--`}
	files := map[string]string{"--admin-url-file": writeFile(t, dir, "admin", "postgres://postgres:postgres@"+addr+"/postgres?sslmode=disable\n")}
	for role, flag := range map[string]string{"chitond_migrate": "--migrate-url-file", "chitond_ingress": "--ingress-url-file", "chitond_worker": "--worker-url-file", "chitond_web": "--web-url-file"} {
		u := url.URL{Scheme: "postgres", User: url.UserPassword(role, passwords[role]), Host: addr, Path: "/chitonscan_cmd_test", RawQuery: "sslmode=disable"}
		files[flag] = writeFile(t, dir, role, u.String()+"\n")
	}
	var args []string
	for flag, file := range files {
		args = append(args, flag, file)
	}
	t.Cleanup(func() {
		conn, err := pgx.Connect(context.Background(), "postgres://postgres:postgres@"+addr+"/postgres?sslmode=disable")
		if err != nil {
			return
		}
		defer func() { _ = conn.Close(context.Background()) }()
		_, _ = conn.Exec(context.Background(), "DROP DATABASE IF EXISTS chitonscan_cmd_test")
		for role := range passwords {
			_, _ = conn.Exec(context.Background(), "DROP ROLE IF EXISTS "+role)
		}
	})

	for run := 1; run <= 2; run++ {
		code, out, errOut := command(t, bin, "", "", append([]string{"setup", "database"}, args...)...)
		if code != 0 {
			t.Fatalf("run %d: exit %d: %s", run, code, errOut)
		}
		for _, secret := range append([]string{"postgres:postgres"}, mapValues(passwords)...) {
			if strings.Contains(out+errOut, secret) {
				t.Errorf("run %d: the output holds a password: %q", run, out+errOut)
			}
		}
		if want := map[int]string{1: "created database chitonscan_cmd_test", 2: "updated database chitonscan_cmd_test"}[run]; !strings.Contains(out, want) {
			t.Errorf("run %d said %q, want %q", run, out, want)
		}
	}
	for role, password := range passwords {
		cfg, err := pgx.ParseConfig("postgres://x@" + addr + "/chitonscan_cmd_test?sslmode=disable")
		if err != nil {
			t.Fatal(err)
		}
		cfg.User, cfg.Password = role, password
		conn, err := pgx.ConnectConfig(t.Context(), cfg)
		if err != nil {
			t.Errorf("%s does not log in with its original password: %v", role, err)
			continue
		}
		_ = conn.Close(t.Context())
	}
	if code, _, errOut := command(t, bin, "", "", "setup", "database", "--admin-url-file", files["--admin-url-file"]); code != 2 || !strings.Contains(errOut, "--migrate-url-file is required") {
		t.Errorf("a missing flag: exit %d, %q", code, errOut)
	}

	// The bucket: made by the test, as the administrator would have, then given its rules.
	creds := writeFile(t, dir, "s3.json", `{"accessKey":"chitonscan","secretKey":"chitonscan-test-secret"}`)
	bucket := "cmd-setup-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	client := s3.New(s3.Options{BaseEndpoint: aws.String(s3addr), Region: "us-east-1", UsePathStyle: true,
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: "chitonscan", SecretAccessKey: "chitonscan-test-secret"}, nil
		}),
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired, ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired})
	if _, err := client.CreateBucket(t.Context(), &s3.CreateBucketInput{Bucket: &bucket}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = client.DeleteBucketLifecycle(context.Background(), &s3.DeleteBucketLifecycleInput{Bucket: &bucket})
		_, _ = client.DeleteBucket(context.Background(), &s3.DeleteBucketInput{Bucket: &bucket})
	})
	for run := 1; run <= 2; run++ {
		code, out, errOut := command(t, bin, "", "", "setup", "bucket", "--url", s3addr+"/"+bucket+"/p", "--credentials-file", creds, "--working-days", "3", "--held-days", "20")
		if code != 0 || !strings.Contains(out, "working 3 days, held 20 days") {
			t.Fatalf("run %d: exit %d: %q %q", run, code, out, errOut)
		}
	}
	got, err := client.GetBucketLifecycleConfiguration(t.Context(), &s3.GetBucketLifecycleConfigurationInput{Bucket: &bucket})
	if err != nil || len(got.Rules) != 4 {
		t.Fatalf("the bucket's rules: %v, %v", got, err)
	}
	if code, out, errOut := command(t, bin, "", "", "setup", "bucket", "--url", s3addr+"/"+bucket+"/p", "--credentials-file", creds, "--working-days", "5", "--held-days", "2"); code != 1 || !strings.Contains(out+errOut, "held days") {
		t.Errorf("held days shorter than working days: exit %d, %q %q", code, out, errOut)
	}
	if code, _, errOut := command(t, bin, "", "", "setup", "bucket", "--url", s3addr+"/"+bucket); code != 2 || !strings.Contains(errOut, "--credentials-file is required") {
		t.Errorf("a missing flag: exit %d, %q", code, errOut)
	}
}

func mapValues(m map[string]string) []string {
	var out []string
	for _, v := range m {
		out = append(out, v)
	}
	return out
}
