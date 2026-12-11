//go:build integration

// The M0 exit test: the real binary, as each role, against the compose stack.
package main_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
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

// certificate writes a self-signed certificate for 127.0.0.1 and its key, and returns their paths and a pool that
// trusts it.
func certificate(t *testing.T, dir string) (certFile, keyFile string, roots *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "chitond test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	roots = x509.NewCertPool()
	roots.AddCert(cert)
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile = filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	write(t, certFile, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	write(t, keyFile, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})))
	return certFile, keyFile, roots
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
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
		// Valkey and S3 are not used yet; their files need only be readable.
		valkey, s3 := filepath.Join(dir, "valkey"), filepath.Join(dir, "s3")
		write(t, valkey, "valkey")
		write(t, s3, "{}")
		yaml += fmt.Sprintf(`valkey: {address: "127.0.0.1:6379", tls: false, password_file: %s}
s3: {url: "http://127.0.0.1:8333/work", credentials_file: %s}
tls: {cert_file: %s, key_file: %s}
web: {public_url: "https://scan.example"}
net: {cluster_ranges: [10.42.0.0/16]}
admin: {password_file: %s}
log: {level: debug}
`, valkey, s3, certFile, keyFile, filepath.Join(dir, "admin"))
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

const base = "https://127.0.0.1:9090"

// get fetches path from the health server.
func get(t *testing.T, client *http.Client, path string) (int, []byte, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, base+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	return resp.StatusCode, body, err
}

// within polls ok every 100 ms until it holds, failing the test after d.
func within(t *testing.T, d time.Duration, what string, p *process, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("%s: not within %s; output:\n%s", what, d, p.out.String())
}

type status struct {
	Role   string `json:"role"`
	Config struct {
		LoadedAt   time.Time `json:"loadedAt"`
		Violations []struct {
			Rule string `json:"rule"`
		} `json:"violations"`
	} `json:"config"`
}

func readStatus(t *testing.T, client *http.Client) status {
	t.Helper()
	code, body, err := get(t, client, "/status")
	if err != nil || code != http.StatusOK {
		t.Fatalf("/status: %d, %v", code, err)
	}
	var s status
	if err := json.Unmarshal(body, &s); err != nil {
		t.Fatalf("/status: %v\n%s", err, body)
	}
	return s
}

func violations(s status) []string {
	var rules []string
	for _, v := range s.Config.Violations {
		rules = append(rules, v.Rule)
	}
	return rules
}

func TestExit(t *testing.T) {
	bin := build(t)
	dir := t.TempDir()
	database := dbtest.NewDatabase(t)
	certFile, keyFile, roots := certificate(t, dir)
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}}

	migrateCfg := deployment(t, dir, "migrate", "chitond_migrate", database, "", "")
	t.Run("migrate", func(t *testing.T) {
		// Not a server role: with no command it refuses to start.
		if p := start(t, bin, "migrate", migrateCfg); p.wait(t, 30*time.Second) == 0 {
			t.Errorf("chitond with CHITOND_ROLE=migrate and no command exited 0")
		}
		p := start(t, bin, "migrate", migrateCfg, "migrate")
		if code := p.wait(t, 60*time.Second); code != 0 {
			t.Fatalf("chitond migrate exited %d:\n%s", code, p.out.String())
		}
	})

	for i, role := range []string{"ingress", "worker", "web"} {
		t.Run(role, func(t *testing.T) {
			p := start(t, bin, role, deployment(t, dir, role, "chitond_"+role, database, certFile, keyFile))

			// It loads its configuration and becomes ready.
			within(t, 30*time.Second, "/readyz 200", p, func() bool {
				code, _, err := get(t, client, "/readyz")
				return err == nil && code == http.StatusOK
			})
			for _, path := range []string{"/healthz", "/metrics"} {
				if code, _, err := get(t, client, path); err != nil || code != http.StatusOK {
					t.Errorf("%s: %d, %v", path, code, err)
				}
			}
			if _, body, _ := get(t, client, "/metrics"); !bytes.Contains(body, []byte("chitond_")) {
				t.Error("/metrics has no chitond_ metric")
			}
			if s := readStatus(t, client); s.Role != role || s.Config.LoadedAt.IsZero() {
				t.Errorf("/status: %+v", s)
			}
			// Only over TLS.
			plain, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1:9090/healthz", nil)
			if err != nil {
				t.Fatal(err)
			}
			if resp, err := http.DefaultClient.Do(plain); err == nil {
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					t.Error("/healthz answered over plain HTTP")
				}
			}

			// A change made in the database is reloaded: one that breaks a rule shows in /status, and putting it
			// right clears it.
			set := func(days int) {
				dbtest.AdminExec(t, database, fmt.Sprintf(`INSERT INTO settings (key, value) VALUES ('audit.retention_days', '%d')
					ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`, days), "NOTIFY chitond_config")
			}
			set(0)
			within(t, 15*time.Second, "the broken rule in /status", p, func() bool {
				return slices.Contains(violations(readStatus(t, client)), "audit_retention")
			})
			set(30 + i)
			within(t, 15*time.Second, "the rule cleared in /status", p, func() bool {
				return len(violations(readStatus(t, client))) == 0
			})

			// It stops cleanly on SIGTERM.
			if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
				t.Fatal(err)
			}
			if code := p.wait(t, 15*time.Second); code != 0 {
				t.Errorf("exited %d on SIGTERM:\n%s", code, p.out.String())
			}
			if out := p.out.String(); strings.Contains(out, `"level":"ERROR"`) {
				t.Errorf("logged an error:\n%s", out)
			}
		})
	}
}
