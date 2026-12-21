package kube

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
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

type seen struct {
	method, path, auth, ctype string
	body                      map[string]any
}

// cluster is a TLS API server answering status, and the pod's directory and environment for it.
func cluster(t *testing.T, status int, ns, pod string) (*seen, string, func(string) string, *httptest.Server) {
	t.Helper()
	got := &seen{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got.method, got.path, got.auth, got.ctype = r.Method, r.URL.EscapedPath(), r.Header.Get("Authorization"), r.Header.Get("Content-Type")
		_ = json.Unmarshal(b, &got.body)
		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	for name, v := range map[string]string{"token": "tok-1\n", "ca.crt": string(ca), "namespace": ns, "pod-name": pod} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	host, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	return got, dir, func(k string) string {
		return map[string]string{"KUBERNETES_SERVICE_HOST": host, "KUBERNETES_SERVICE_PORT": port}[k]
	}, srv
}

func TestRequest(t *testing.T) {
	got, dir, env, _ := cluster(t, 200, "scan", "chitond-worker-abc")
	c, err := Open(dir, env)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.PatchAnnotation(context.Background(), "controller.kubernetes.io/pod-deletion-cost", "3"); err != nil {
		t.Fatal(err)
	}
	if got.method != "PATCH" || got.path != "/api/v1/namespaces/scan/pods/chitond-worker-abc" ||
		got.auth != "Bearer tok-1" || got.ctype != "application/merge-patch+json" {
		t.Errorf("request: %+v", got)
	}
	want := map[string]any{"metadata": map[string]any{"annotations": map[string]any{"controller.kubernetes.io/pod-deletion-cost": "3"}}}
	if a, b := mustJSON(got.body), mustJSON(want); a != b {
		t.Errorf("body %s, want %s", a, b)
	}
}

func mustJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

func TestRotatedToken(t *testing.T) {
	got, dir, env, _ := cluster(t, 200, "scan", "p")
	c, _ := Open(dir, env)
	if err := c.PatchAnnotation(context.Background(), "k", "1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "token"), []byte("tok-2"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := c.PatchAnnotation(context.Background(), "k", "2"); err != nil {
		t.Fatal(err)
	}
	if got.auth != "Bearer tok-2" {
		t.Errorf("the second call sent %q", got.auth)
	}
}

func TestAnswers(t *testing.T) {
	for _, status := range []int{403, 404, 422, 500} {
		_, dir, env, _ := cluster(t, status, "scan", "p")
		c, _ := Open(dir, env)
		var e *Error
		if err := c.PatchAnnotation(context.Background(), "k", "1"); !errors.As(err, &e) || e.Status != status {
			t.Errorf("%d: %v", status, err)
		}
	}
	_, dir, env, srv := cluster(t, 200, "scan", "p")
	c, _ := Open(dir, env)
	srv.Close()
	err := c.PatchAnnotation(context.Background(), "k", "1")
	if err == nil || strings.Contains(err.Error(), "tok-1") {
		t.Errorf("a refused connection: %v", err)
	}
}

// selfSigned is a certificate for 127.0.0.1 that no other test server shares: httptest's own servers all use one.
func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestOnlyThatCA(t *testing.T) {
	_, dir, _, _ := cluster(t, 200, "scan", "p")
	other := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	other.TLS = &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}}
	other.StartTLS()
	t.Cleanup(other.Close)
	host, port, _ := net.SplitHostPort(other.Listener.Addr().String())
	c, err := Open(dir, func(k string) string {
		return map[string]string{"KUBERNETES_SERVICE_HOST": host, "KUBERNETES_SERVICE_PORT": port}[k]
	})
	if err != nil {
		t.Fatal(err)
	}
	err = c.PatchAnnotation(context.Background(), "k", "1")
	if err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Errorf("a server another authority signed: %v", err)
	}
}

func TestNotInCluster(t *testing.T) {
	_, dir, env, _ := cluster(t, 200, "scan", "p")
	for _, name := range []string{"token", "ca.crt", "namespace", "pod-name"} {
		for _, empty := range []bool{false, true} {
			d := t.TempDir()
			for _, f := range []string{"token", "ca.crt", "namespace", "pod-name"} {
				b, _ := os.ReadFile(filepath.Join(dir, f)) //nolint:gosec // the test's own directory
				if f == name {
					if !empty {
						continue
					}
					b = nil
				}
				_ = os.WriteFile(filepath.Join(d, f), b, 0o600) //nolint:gosec // the test's own directory
			}
			if _, err := Open(d, env); !errors.Is(err, ErrNotInCluster) {
				t.Errorf("%s (empty %v): %v", name, empty, err)
			}
		}
	}
	for _, drop := range []string{"KUBERNETES_SERVICE_HOST", "KUBERNETES_SERVICE_PORT"} {
		if _, err := Open(dir, func(k string) string {
			if k == drop {
				return ""
			}
			return env(k)
		}); !errors.Is(err, ErrNotInCluster) {
			t.Errorf("%s absent: %v", drop, err)
		}
	}
}

func TestNames(t *testing.T) {
	got, dir, env, _ := cluster(t, 200, "a/b?c", "x/../y")
	c, _ := Open(dir, env)
	if err := c.PatchAnnotation(context.Background(), "k", "1"); err != nil {
		t.Fatal(err)
	}
	if got.path != "/api/v1/namespaces/a%2Fb%3Fc/pods/x%2F..%2Fy" {
		t.Errorf("path %q", got.path)
	}
}
