//go:build integration

// The real binary, as ingress and as web, against the compose stack: each becomes ready, answers its health server over
// TLS only, follows a change in the database and stops cleanly.
package main_test

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/db/dbtest"
)

// build compiles chitond into a temporary directory.
func build(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "chitond")
	out, err := exec.CommandContext(t.Context(), "go", "build", "-o", bin, ".").CombinedOutput() //nolint:gosec // bin is the test's own temporary path
	if err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	return bin
}

// deployment writes a deployment file for role whose database login is user.
func deployment(t *testing.T, dir, role, user, database, certFile, keyFile string) string {
	t.Helper()
	keyBytes := make([]byte, 32)
	_, _ = rand.Read(keyBytes)
	keyPath := filepath.Join(dir, "key")
	write(t, keyPath, "1:"+base64.StdEncoding.EncodeToString(keyBytes)+"\n")
	yaml := fmt.Sprintf("database: {url_file: %s}\nencryption: {key_file: %s}\n", dbtest.URLFile(t, user, database), keyPath)
	if role != "migrate" {
		// The compose stack's Valkey; S3 is not called at start.
		address := os.Getenv("CHITOND_TEST_VALKEY")
		if address == "" {
			t.Skip("CHITOND_TEST_VALKEY is not set")
		}
		valkey, s3 := filepath.Join(dir, "valkey"), filepath.Join(dir, "s3")
		write(t, valkey, "valkey")
		write(t, s3, "{}")
		yaml += fmt.Sprintf(`valkey: {address: %q, tls: false, password_file: %s}
s3: {url: "http://127.0.0.1:8333/work", credentials_file: %s}
tls: {cert_file: %s, key_file: %s}
web: {public_url: "https://scan.example"}
net: {cluster_ranges: [10.42.0.0/16]}
admin: {password_file: %s}
log: {level: debug}
`, address, valkey, s3, certFile, keyFile, filepath.Join(dir, "admin"))
	}
	path := filepath.Join(dir, role+".yaml")
	write(t, path, yaml)
	return path
}

// process is a running chitond.
type process struct {
	cmd *exec.Cmd
	out bytes.Buffer
}

func start(t *testing.T, bin, role, cfg string, args ...string) *process {
	t.Helper()
	p := &process{cmd: exec.Command(bin, args...)} //nolint:noctx,gosec // the binary just built; stopped with SIGTERM, which is what is tested
	p.cmd.Env = append(os.Environ(), "CHITOND_ROLE="+role, "CHITOND_CONFIG="+cfg)
	p.cmd.Stdout, p.cmd.Stderr = &p.out, &p.out
	if err := p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if p.cmd.ProcessState == nil {
			_ = p.cmd.Process.Kill()
			_ = p.cmd.Wait()
		}
	})
	return p
}

// wait waits for the process to exit, at most d, and returns its exit code.
func (p *process) wait(t *testing.T, d time.Duration) int {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- p.cmd.Wait() }()
	select {
	case err := <-done:
		var exit *exec.ExitError
		if err != nil && !errors.As(err, &exit) {
			t.Fatal(err)
		}
		return p.cmd.ProcessState.ExitCode()
	case <-time.After(d):
		_ = p.cmd.Process.Kill()
		err := <-done
		t.Fatalf("still running after %s (killed: %v); output:\n%s", d, err, p.out.String())
		return -1
	}
}

// databaseUser is the database role a chitond role connects as: the copy worker is a worker there.
func databaseUser(role string) string {
	if role == "copy" {
		return "chitond_worker"
	}
	return "chitond_" + role
}

func TestRoles(t *testing.T) {
	bin := build(t)
	dir := t.TempDir()
	database := dbtest.NewDatabase(t)
	certFile, keyFile, roots := certificate(t, dir)
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}}

	migrateCfg := deployment(t, dir, "migrate", "chitond_migrate", database, "", "")
	t.Run("migrate", func(t *testing.T) {
		// Not a server role: with no command it refuses to start.
		// The reason is checked: a later step failing would also exit non-zero.
		refused := start(t, bin, "migrate", migrateCfg)
		if code := refused.wait(t, 30*time.Second); code == 0 || !strings.Contains(refused.out.String(), "starts ingress, worker, web or copy") {
			t.Errorf("chitond with CHITOND_ROLE=migrate and no command exited %d:\n%s", code, refused.out.String())
		}
		p := start(t, bin, "migrate", migrateCfg, "migrate")
		if code := p.wait(t, 60*time.Second); code != 0 {
			t.Fatalf("chitond migrate exited %d:\n%s", code, p.out.String())
		}
	})

	// The worker, whose files and sockets are at fixed paths, is checked the same way in the compose profile (see
	// deployed_test.go).
	for _, role := range []string{"ingress", "web", "copy"} {
		t.Run(role, func(t *testing.T) {
			p := start(t, bin, role, deployment(t, dir, role, databaseUser(role), database, certFile, keyFile))
			checkRole(t, client, "https://127.0.0.1:9090", role, database, 30*time.Second, p.out.String)
			if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
				t.Fatal(err)
			}
			code := p.wait(t, 15*time.Second)
			checkStopped(t, role, code, p.out.String())
		})
	}
}
