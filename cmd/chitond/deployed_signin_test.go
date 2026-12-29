//go:build deployed

// Sign-in as deployed: a user signs in through Dex, which reads a test directory, and has the group the directory group is
// mapped to; with a personal token made through the session they submit a scan; when the directory removes them from
// the group the token is refused for it; and a configuration change that breaks a rule is refused while one that does
// not reaches both web pods. It starts its own project, chitonscan-deployed-signin, from the same
// compose profile as the other deployed tests, so none of them may run together.
//
//	go test -tags deployed -timeout 30m -run '^TestDeployedSignIn$' ./cmd/chitond
package main_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"html"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/db/dbtest"
	"github.com/chitonscan/chitonscan/internal/identity"
)

const (
	publicHost     = "chitonscan.test" // the one public host name, for the sign-in and the API
	directoryGroup = "scanners"        // the directory group, and the ChitonScan group it is mapped to
	gatewayIngress = "127.0.0.1:8443"
	dexPort        = "127.0.0.1:5557"
	webHealthA     = "https://127.0.0.1:9093"
	webHealthB     = "https://127.0.0.1:9094"
	// oidcRefresh is the constant config.OIDCRefresh. A change at the provider shows after the grant refresh and the
	// scan recheck, each once an interval, so the checks wait two intervals and a margin.
	removalDeadline = 2*config.OIDCRefresh + 2*time.Minute
)

// gateway stands in for the cluster's gateway: /v1/* goes to ingress and the rest to a web pod, under the public host
// name, and Dex is reached by the name the pods use for it.
type gateway struct {
	ingress, dex *http.Transport
	webs         []*http.Transport
	next         atomic.Uint32
}

func fixed(addr string, c *tls.Config) *http.Transport {
	return &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
		TLSClientConfig: c,
	}
}

func (g *gateway) RoundTrip(r *http.Request) (*http.Response, error) {
	switch r.URL.Hostname() {
	case "dex":
		return g.dex.RoundTrip(r)
	case publicHost:
		if strings.HasPrefix(r.URL.Path, "/v1/") {
			return g.ingress.RoundTrip(r)
		}
		return g.webs[int(g.next.Add(1))%len(g.webs)].RoundTrip(r)
	}
	return nil, &net.DNSError{Err: "no such host in the deployed test", Name: r.URL.Hostname(), IsNotFound: true}
}

// publicCertificate is the certificate of every pod: its own authority, for the public host name and the loopback
// address the health servers are reached by.
func publicCertificate(t *testing.T, dir string) *x509.CertPool {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(4), Subject: pkix.Name{CommonName: publicHost}, DNSNames: []string{publicHost},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(4 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	crt := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	write(t, filepath.Join(dir, "tls.crt"), crt)
	write(t, filepath.Join(dir, "ca.crt"), crt)
	write(t, filepath.Join(dir, "tls.key"), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})))
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return pool
}

// gatewayClient is what the checks share.
type gatewayClient struct {
	t      *testing.T
	s      stack
	user   *http.Client // the signed-in session, one cookie jar for both services
	plain  *http.Client // the same gateway, no cookies: for a token
	health *http.Client
}

func (m *gatewayClient) public(path string) string { return "https://" + publicHost + path }

// send sends a request to any address the gateway knows, and returns the response.
func (m *gatewayClient) send(c *http.Client, method, target string, body io.Reader, contentType string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(m.t.Context(), method, target, body)
	if err != nil {
		return nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	return c.Do(req)
}

// do sends a request and returns the status and body.
func (m *gatewayClient) do(c *http.Client, method, path string, body []byte, header map[string]string) (int, []byte) {
	m.t.Helper()
	req, err := http.NewRequestWithContext(m.t.Context(), method, m.public(path), bytes.NewReader(body))
	if err != nil {
		m.t.Fatal(err)
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		m.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

var formAction = regexp.MustCompile(`<form[^>]*action="([^"]+)"`)

// signIn goes through the sign-in as a browser would: to the provider, its login form, and back to the callback.
func (m *gatewayClient) signIn(username, password string) {
	m.t.Helper()
	resp, err := m.send(m.user, http.MethodGet, m.public("/auth/oidc/login"), nil, "")
	if err != nil {
		m.t.Fatalf("the sign-in: %v", err)
	}
	page, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	match := formAction.FindSubmatch(page)
	if match == nil {
		m.t.Fatalf("no login form at %s (%d):\n%.600s", resp.Request.URL, resp.StatusCode, page)
	}
	action, err := resp.Request.URL.Parse(html.UnescapeString(string(match[1])))
	if err != nil {
		m.t.Fatal(err)
	}
	resp, err = m.send(m.user, http.MethodPost, action.String(),
		strings.NewReader(url.Values{"login": {username}, "password": {password}}.Encode()), "application/x-www-form-urlencoded")
	if err != nil {
		m.t.Fatalf("the login: %v", err)
	}
	_ = resp.Body.Close()
	u, _ := url.Parse(m.public("/"))
	for _, c := range m.user.Jar.Cookies(u) {
		if c.Name == identity.CookieName {
			return
		}
	}
	m.t.Fatalf("no session after the sign-in; it ended at %s (%d)", resp.Request.URL, resp.StatusCode)
}

// groups is the names of the user's groups, as the UI API says.
func (m *gatewayClient) groups() []string {
	m.t.Helper()
	status, body := m.do(m.user, http.MethodGet, "/ui/api/me", nil, nil)
	if status != http.StatusOK {
		m.t.Fatalf("/ui/api/me: %d %s", status, body)
	}
	var me struct {
		Groups []struct {
			Group      string `json:"group"`
			Permission string `json:"permission"`
		} `json:"groups"`
	}
	if err := json.Unmarshal(body, &me); err != nil {
		m.t.Fatal(err)
	}
	var out []string
	for _, g := range me.Groups {
		out = append(out, g.Group+":"+g.Permission)
	}
	return out
}

// submit sends a small clean file to the group with the token, and returns the status, the problem's code and the id.
func (m *gatewayClient) submit(token string) (status int, code, scanID string) {
	m.t.Helper()
	status, body := m.do(m.plain, http.MethodPost, "/v1/scans?async=true&group="+directoryGroup, []byte("a clean file\n"),
		map[string]string{"Authorization": "Bearer " + token, "Content-Type": "application/octet-stream"})
	var out struct {
		ScanID string `json:"scanId"`
		Code   string `json:"code"`
	}
	_ = json.Unmarshal(body, &out)
	return status, out.Code, out.ScanID
}

// ldapmodify changes the test directory, in its container.
func (m *gatewayClient) ldapmodify(ldif string) {
	m.t.Helper()
	cmd := m.s.command(m.t.Context(), "exec", "-T", "slapd", "ldapmodify", "-x", "-H", "ldap://localhost",
		"-D", "cn=admin,dc=example,dc=org", "-w", "admin-secret")
	cmd.Stdin = strings.NewReader(ldif)
	if out, err := cmd.CombinedOutput(); err != nil {
		m.t.Fatalf("ldapmodify: %v\n%s", err, out)
	}
}

// until polls ok every two seconds until it holds, failing the test after d.
func until(t *testing.T, d time.Duration, what string, output func() string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(2 * time.Second) {
		if ok() {
			return
		}
	}
	t.Fatalf("%s: not within %s; output:\n%s", what, d, output())
}

// idOptions is what differs between the deployed tests that run the sign-in project.
type idOptions struct {
	project  string
	settings string            // what config apply is given, with any storage locations
	files    map[string]string // more files for the containers, by name
	append   map[string]string // what is added to a role's deployment file, by name
	compose  []string          // more compose files, merged with the profile
	env      []string          // more environment for compose
	services []string          // more services to start with the application's
	// beforeApp runs once the services the application needs are up and before it starts: a test makes its buckets here.
	beforeApp func(t *testing.T)
}

// idStack is the sign-in project, up and with the group the directory group is mapped to: Dex over the test directory,
// two web pods, ingress and a worker, and the gateway that stands in for the cluster's.
type idStack struct {
	s      stack
	dir    string
	health *http.Client
	web    *pgxpool.Pool // as the web role
	gw     *gateway
	output func(service string) func() string
}

// startIdentityStack starts the project and waits until every role is healthy and the web pods have read the group map.
// It stops the project when the test ends, and prints its logs if the test failed.
func startIdentityStack(t *testing.T, o idOptions) *idStack {
	t.Helper()
	t.Setenv("CHITOND_TEST_POSTGRES", "127.0.0.1:5432")
	dir := t.TempDir()
	s := stack{dir: dir, project: o.project, files: o.compose, env: o.env}

	_, _, _ = deployedFilesWith(t, dir, o.settings, "net: {cluster_ranges: [10.42.0.0/16]}\n")
	roots := publicCertificate(t, dir)
	// The web pods: the public address, and the provider.
	webYAML, err := os.ReadFile(filepath.Join(dir, "web.yaml")) //nolint:gosec // the test's own path
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "web.yaml"), strings.ReplaceAll(string(webYAML), apiURL, "https://"+publicHost)+
		"oidc: {issuer: \"http://dex:5556/dex\", client_id: chitonscan, client_secret_file: /etc/chitond/oidc-secret, "+
		"groups_claim: groups}\n")
	write(t, filepath.Join(dir, "oidc-secret"), "chitonscan-test-secret\n")
	for name, more := range o.append {
		have, err := os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // the test's own path
		if err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(dir, name), string(have)+more)
	}
	names := []string{"web.yaml", "oidc-secret", "tls.crt", "tls.key", "ca.crt"}
	for name, content := range o.files {
		write(t, filepath.Join(dir, name), content)
		names = append(names, name)
	}
	// The files are read by the containers, which run as another user.
	for _, f := range names {
		if err := os.Chmod(filepath.Join(dir, f), 0o644); err != nil { //nolint:gosec // test credentials
			t.Fatal(err)
		}
	}

	s.run(t, "down", "-v", "--remove-orphans")
	t.Cleanup(func() {
		if t.Failed() {
			t.Log(s.logs())
		}
		if out, err := s.command(context.Background(), "down", "-v", "--remove-orphans").CombinedOutput(); err != nil {
			t.Errorf("docker compose down: %v\n%s", err, out)
		}
	})
	s.run(t, "build", "migrate", "inspector", "slapd")
	s.run(t, "up", "-d", "--wait", "postgres", "valkey", "seaweedfs", "slapd")
	workingBucket(t)
	if o.beforeApp != nil {
		o.beforeApp(t)
	}
	s.run(t, append([]string{"up", "-d", "worker", "ingress", "web-a", "web-b"}, o.services...)...)
	health := &http.Client{Timeout: 5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}}
	output := func(service string) func() string { return func() string { return s.logs(service) } }
	checkRole(t, health, ingressHealth, "ingress", "chitonscan", time.Minute, output("ingress"))
	checkRole(t, health, workerHealth, "worker", "chitonscan", 2*time.Minute, output("worker"))
	checkRole(t, health, webHealthA, "web", "chitonscan", time.Minute, output("web-a"))
	checkRole(t, health, webHealthB, "web", "chitonscan", time.Minute, output("web-b"))
	s.run(t, "run", "--rm", "-T", "admin-reset")

	// The group the directory group is mapped to, made as the web role, before anyone signs in.
	web := dbtest.Open(t, "chitond_web", "chitonscan")
	if _, err := web.Exec(t.Context(), `WITH g AS (INSERT INTO groups (id, name) VALUES (gen_random_uuid(), $1) RETURNING id)
		INSERT INTO oidc_group_map (claim_value, group_id, permission) SELECT $1, id, 'submit' FROM g`, directoryGroup); err != nil {
		t.Fatalf("the group and its mapping: %v", err)
	}
	// The pods read the group map with the rest of the configuration, on a notification.
	notified := time.Now()
	if _, err := web.Exec(t.Context(), "NOTIFY chitond_config"); err != nil {
		t.Fatal(err)
	}
	for name, base := range map[string]string{"web-a": webHealthA, "web-b": webHealthB} {
		within(t, time.Minute, name+" reloaded the group map", output(name), func() bool {
			return readStatus(t, health, base).Config.LoadedAt.After(notified)
		})
	}

	tlsConfig := &tls.Config{RootCAs: roots, ServerName: publicHost, MinVersion: tls.VersionTLS12}
	gw := &gateway{ingress: fixed(gatewayIngress, tlsConfig), dex: fixed(dexPort, nil),
		webs: []*http.Transport{fixed("127.0.0.1:8444", tlsConfig), fixed("127.0.0.1:8445", tlsConfig)}}
	return &idStack{s: s, dir: dir, health: health, web: web, gw: gw, output: output}
}

// newGatewayClient is a client of the gateway with a cookie jar of its own, which is a user's browser.
func (st *idStack) newGatewayClient(t *testing.T) *gatewayClient {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &gatewayClient{t: t, s: st.s, health: st.health, user: &http.Client{Transport: st.gw, Jar: jar, Timeout: 30 * time.Second},
		plain: &http.Client{Transport: st.gw, Timeout: 30 * time.Second}}
}

func TestDeployedSignIn(t *testing.T) {
	// The two configuration changes of check 3.
	st := startIdentityStack(t, idOptions{project: "chitonscan-deployed-signin", settings: corpusSettings,
		files: map[string]string{"bad.yaml": "settings:\n  auth.session_idle: 48h\n",
			"good.yaml": "settings:\n  auth.session_idle: 30m\n"}})
	s, health, web, output := st.s, st.health, st.web, st.output
	m := st.newGatewayClient(t)

	// 1. Sign in through Dex, which reads the directory. The mapped group is theirs, and a token made with the session
	// submits a clean file to it.
	within(t, 2*time.Minute, "Dex answers", output("deployed-dex"), func() bool {
		resp, err := m.send(m.plain, http.MethodGet, "http://dex:5556/dex/.well-known/openid-configuration", nil, "")
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	})
	m.signIn("tester", "password")
	if got := m.groups(); len(got) != 1 || got[0] != directoryGroup+":submit" {
		t.Fatalf("the user's groups: %v, want [%s:submit]", got, directoryGroup)
	}
	body, _ := json.Marshal(map[string]any{"label": "deployed sign-in test", "expiresAt": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
	status, made := m.do(m.user, http.MethodPost, "/ui/api/tokens", body, map[string]string{"Content-Type": "application/json"})
	var created struct {
		Token string `json:"token"`
	}
	if status != http.StatusCreated || json.Unmarshal(made, &created) != nil || created.Token == "" {
		t.Fatalf("making a token: %d %s", status, made)
	}
	status, code, id := m.submit(created.Token)
	if status != http.StatusAccepted || id == "" {
		t.Fatalf("a scan with the token: %d %q", status, code)
	}
	until(t, 2*time.Minute, "the scan ends clean", output("worker"), func() bool {
		_, b := m.do(m.plain, http.MethodGet, "/v1/scans/"+id, nil, map[string]string{"Authorization": "Bearer " + created.Token})
		var r struct{ Outcome string }
		_ = json.Unmarshal(b, &r)
		return r.Outcome == "clean"
	})

	// 2. The directory removes the user from the group, the only one they are in. The provider's refresh shows it within
	// two intervals and a margin: the group goes, and the token is refused for it. Dex leaves an empty groups claim out,
	// and the service asked for the groups scope, so the missing claim is the answer that there are none.
	m.ldapmodify("dn: cn=" + directoryGroup + ",ou=groups,dc=example,dc=org\nchangetype: modify\ndelete: member\n" +
		"member: uid=tester,ou=people,dc=example,dc=org\n")
	until(t, removalDeadline, "the user's group is gone", func() string { return s.logs("web-a", "web-b", "deployed-dex") },
		func() bool { return len(m.groups()) == 0 })
	if status, code, _ := m.submit(created.Token); status != http.StatusForbidden || code != "group_forbidden" {
		t.Errorf("the token after the removal: %d %q, want 403 group_forbidden", status, code)
	}

	// 3. A change that breaks a rule is refused, naming it, and nothing is written. One that does not reaches both pods.
	apply := func(file string) (string, error) {
		out, err := s.command(t.Context(), "run", "--rm", "-T", "config-apply", "config", "apply",
			"/etc/chitond/"+file, "--overwrite").CombinedOutput()
		return string(out), err
	}
	if out, err := apply("bad.yaml"); err == nil || !strings.Contains(out, "session_idle") {
		t.Errorf("a change that breaks a rule: %v\n%s", err, out)
	}
	var stored int
	if err := web.QueryRow(t.Context(), `SELECT count(*) FROM settings WHERE key = 'auth.session_idle'`).Scan(&stored); err != nil || stored != 0 {
		t.Errorf("the refused change wrote %d rows, %v", stored, err)
	}
	changed := time.Now()
	if out, err := apply("good.yaml"); err != nil {
		t.Fatalf("a change that keeps the rules: %v\n%s", err, out)
	}
	for name, base := range map[string]string{"web-a": webHealthA, "web-b": webHealthB} {
		within(t, time.Minute, name+" reloaded", output(name), func() bool {
			st := readStatus(t, health, base)
			return st.Config.LoadedAt.After(changed) && len(st.Config.Violations) == 0 && len(st.Config.Pending) == 0
		})
	}

	for _, role := range []string{"web-a", "web-b", "worker", "ingress"} {
		code := s.stop(t, role)
		checkStopped(t, role, code, s.logs(role))
	}
}
