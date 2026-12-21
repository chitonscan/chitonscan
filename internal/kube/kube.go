// Package kube is the worker's one use of the Kubernetes API: writing an annotation on its own Pod. It uses only the
// standard library, so the service carries no Kubernetes client library.
package kube

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ErrNotInCluster says the pod has no service account, or does not know its own name: the feature is off.
var ErrNotInCluster = errors.New("kube: no service account in this pod")

// requestTimeout is how long one request may take.
const requestTimeout = 5 * time.Second

// Error is the API's answer when it was not a success. It carries no token.
type Error struct{ Status int }

func (e *Error) Error() string { return fmt.Sprintf("kube: the API server answered %d", e.Status) }

// Client patches its own Pod.
type Client struct {
	http      *http.Client
	tokenFile string
	base      string // https://host:port/api/v1/namespaces/{namespace}/pods/{pod}
}

// Open reads the pod's identity from dir, which holds the files token, ca.crt, namespace and pod-name, and the API
// server's address from env (KUBERNETES_SERVICE_HOST and KUBERNETES_SERVICE_PORT). It returns ErrNotInCluster when any
// of them is absent or empty. The namespace, the pod name and the CA are read once; the token on every call.
func Open(dir string, env func(string) string) (*Client, error) {
	host, port := env("KUBERNETES_SERVICE_HOST"), env("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, ErrNotInCluster
	}
	read := func(name string) (string, error) {
		b, err := os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // the pod's own service account directory
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return "", ErrNotInCluster
			}
			return "", err
		}
		if v := strings.TrimSpace(string(b)); v != "" {
			return v, nil
		}
		return "", ErrNotInCluster
	}
	var files [4]string
	for i, name := range []string{"token", "ca.crt", "namespace", "pod-name"} {
		v, err := read(name)
		if err != nil {
			return nil, err
		}
		files[i] = v
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(files[1])) {
		return nil, errors.New("kube: ca.crt holds no certificate")
	}
	return &Client{
		http: &http.Client{
			Timeout:       requestTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport:     &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}},
		},
		tokenFile: filepath.Join(dir, "token"),
		base: "https://" + net.JoinHostPort(host, port) + "/api/v1/namespaces/" + url.PathEscape(files[2]) +
			"/pods/" + url.PathEscape(files[3]),
	}, nil
}

// PatchAnnotation sets one annotation of the pod's own Pod, with a merge patch: nothing is read first.
func (c *Client) PatchAnnotation(ctx context.Context, key, value string) error {
	token, err := os.ReadFile(c.tokenFile)
	if err != nil {
		return fmt.Errorf("kube: reading the token: %w", err)
	}
	body, err := json.Marshal(map[string]any{"metadata": map[string]any{"annotations": map[string]string{key: value}}})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPatch, c.base, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	req.Header.Set("Content-Type", "application/merge-patch+json")
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("kube: patching the pod: %w", errors.Unwrap(err))
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != http.StatusOK {
		return &Error{Status: resp.StatusCode}
	}
	return nil
}
