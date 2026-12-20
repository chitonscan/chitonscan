//go:build integration || deployed

// What the deployed tests and the role tests share.
package main_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/db/dbtest"
)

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
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil { //nolint:gosec // the test's own paths
		t.Fatal(err)
	}
}

// get fetches path from the health server at base.
func get(t *testing.T, client *http.Client, base, path string) (int, []byte, error) {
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
func within(t *testing.T, d time.Duration, what string, output func() string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("%s: not within %s; output:\n%s", what, d, output())
}

type status struct {
	Role   string `json:"role"`
	Config struct {
		LoadedAt   time.Time `json:"loadedAt"`
		Violations []struct {
			Rule string `json:"rule"`
		} `json:"violations"`
		Pending []string `json:"pending"`
	} `json:"config"`
}

func readStatus(t *testing.T, client *http.Client, base string) status {
	t.Helper()
	code, body, err := get(t, client, base, "/status")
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

// checkRole is the check of a running role, whose health server is at base and whose database is database: it
// becomes ready within d, answers over TLS only, and reloads a change made in the database.
func checkRole(t *testing.T, client *http.Client, base, role, database string, d time.Duration, output func() string) {
	t.Helper()
	// It loads its configuration and becomes ready.
	within(t, d, role+" /readyz 200", output, func() bool {
		code, _, err := get(t, client, base, "/readyz")
		return err == nil && code == http.StatusOK
	})
	for _, path := range []string{"/healthz", "/metrics"} {
		if code, _, err := get(t, client, base, path); err != nil || code != http.StatusOK {
			t.Errorf("%s: %d, %v", path, code, err)
		}
	}
	if _, body, _ := get(t, client, base, "/metrics"); !bytes.Contains(body, []byte("chitond_")) {
		t.Error("/metrics has no chitond_ metric")
	}
	if s := readStatus(t, client, base); s.Role != role || s.Config.LoadedAt.IsZero() {
		t.Errorf("/status: %+v", s)
	}
	// Only over TLS.
	plain, err := http.NewRequestWithContext(t.Context(), http.MethodGet, strings.Replace(base, "https", "http", 1)+"/healthz", nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := http.DefaultClient.Do(plain); err == nil {
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Error("/healthz answered over plain HTTP")
		}
	}

	// A change made in the database is reloaded: one that breaks a rule shows in /status, and putting it right
	// clears it.
	set := func(days int) {
		dbtest.AdminExec(t, database, fmt.Sprintf(`INSERT INTO settings (key, value) VALUES ('audit.retention_days', '%d')
			ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`, days), "NOTIFY chitond_config")
	}
	set(0)
	within(t, 15*time.Second, "the broken rule in /status", output, func() bool {
		return slices.Contains(violations(readStatus(t, client, base)), "audit_retention")
	})
	set(30)
	within(t, 15*time.Second, "the rule cleared in /status", output, func() bool {
		return len(violations(readStatus(t, client, base))) == 0
	})
}

// checkStopped checks how a role stopped on SIGTERM. A test that wiped Valkey under running tasks names their scans in
// wiped: asynq's errors that it could not move one of those tasks are what the wipe does, and no other error is let by.
func checkStopped(t *testing.T, role string, code int, output string, wiped ...string) {
	t.Helper()
	if code != 0 {
		t.Errorf("%s exited %d on SIGTERM:\n%s", role, code, output)
	}
	if errs := unexpectedErrors(output, wiped); len(errs) > 0 {
		t.Errorf("%s logged an error:\n%s", role, strings.Join(errs, "\n"))
	}
}

// unexpectedErrors is the lines of output that log an error, but for asynq's failures to move a task of a scan in
// wiped, which is what asynq logs for a task whose keys the wipe took, if it is stopped while it still tries again.
func unexpectedErrors(output string, wiped []string) []string {
	var errs []string
	for line := range strings.SplitSeq(output, "\n") {
		if !strings.Contains(line, `"level":"ERROR"`) {
			continue
		}
		if strings.Contains(line, `"component":"asynq"`) && slices.ContainsFunc(wiped, func(id string) bool {
			return strings.Contains(line, `"msg":"Could not move task id=`+id+`:`)
		}) {
			continue
		}
		errs = append(errs, line)
	}
	return errs
}
