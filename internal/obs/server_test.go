package obs

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestServerPaths(t *testing.T) {
	s := NewServer("worker", "", "", slog.New(slog.DiscardHandler))
	ready := errors.New("clamd has not answered")
	s.SetReady(func() error { return ready })
	s.AddStatus("slots", func() any { return map[string]int{"total": 2} })
	ScansRequested.WithLabelValues("webhook").Inc()
	h := s.handler()

	get := func(path string) (int, string) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
		return rec.Code, rec.Body.String()
	}

	if code, _ := get("/healthz"); code != http.StatusOK {
		t.Errorf("/healthz = %d", code)
	}
	if code, body := get("/readyz"); code != http.StatusServiceUnavailable || !strings.Contains(body, ready.Error()) {
		t.Errorf("/readyz = %d %q, want 503 with the error", code, body)
	}
	ready = nil
	if code, _ := get("/readyz"); code != http.StatusOK {
		t.Errorf("/readyz = %d once ready", code)
	}
	code, body := get("/status")
	var status map[string]any
	if err := json.Unmarshal([]byte(body), &status); code != http.StatusOK || err != nil {
		t.Fatalf("/status = %d %q: %v", code, body, err)
	}
	if status["role"] != "worker" || status["version"] == "" {
		t.Errorf("/status = %v", status)
	}
	if slots, _ := status["slots"].(map[string]any); slots["total"] != 2.0 {
		t.Errorf("/status slots = %v", status["slots"])
	}
	if code, body := get("/metrics"); code != http.StatusOK || !strings.Contains(body, `chitond_scans_requested_total{via="webhook"}`) {
		t.Errorf("/metrics = %d, without the counter: %s", code, body)
	}

	s.stopping.Store(true)
	if code, _ := get("/readyz"); code != http.StatusServiceUnavailable {
		t.Errorf("/readyz = %d while stopping", code)
	}
}

func TestReadyzWithoutCheck(t *testing.T) {
	rec := httptest.NewRecorder()
	NewServer("web", "", "", slog.New(slog.DiscardHandler)).handler().ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("/readyz = %d without a ready function", rec.Code)
	}
}

func TestRun(t *testing.T) {
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	writeCert(t, cert, key, "first")
	s := NewServer("ingress", cert, key, slog.New(slog.DiscardHandler))
	s.SetReady(func() error { return nil })

	// Run on a listener of its own address: find a free port first.
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.addr = ln.Addr().String()
	_ = ln.Close()

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()

	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // the test's own certificate
	var res *http.Response
	for range 50 {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+s.addr+"/readyz", nil)
		if res, err = client.Do(req); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, res.Body)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK || res.TLS.PeerCertificates[0].Subject.CommonName != "first" {
		t.Errorf("/readyz over TLS = %d, certificate %q", res.StatusCode, res.TLS.PeerCertificates[0].Subject.CommonName)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Run = %v after ctx ended", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after ctx ended")
	}
}

func TestTLSConfigReadsEachHandshake(t *testing.T) {
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	cfg := TLSConfig(cert, key)
	if _, err := cfg.GetCertificate(&tls.ClientHelloInfo{}); err == nil {
		t.Error("no error without the files")
	}
	for _, cn := range []string{"first", "renewed"} {
		writeCert(t, cert, key, cn)
		c, err := cfg.GetCertificate(&tls.ClientHelloInfo{})
		if err != nil {
			t.Fatal(err)
		}
		if c.Leaf.Subject.CommonName != cn {
			t.Errorf("certificate %q, want %q", c.Leaf.Subject.CommonName, cn)
		}
	}
}

func writeCert(t *testing.T, certFile, keyFile, cn string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestVersion: the version is what the build set, and (devel) when it set none.
func TestVersion(t *testing.T) {
	was := version
	t.Cleanup(func() { version = was })
	for _, c := range []struct{ set, want string }{{"", "(devel)"}, {"v0.8.0", "v0.8.0"}, {"v0.8.0-3-gabc1234-dirty", "v0.8.0-3-gabc1234-dirty"}} {
		version = c.set
		if got := Version(); got != c.want {
			t.Errorf("version %q: Version() = %q, want %q", c.set, got, c.want)
		}
	}
}
