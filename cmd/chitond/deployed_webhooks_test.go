//go:build deployed

// Webhooks as deployed: the service takes a webhook through the real fetch and netguard to a callback the Standard
// Webhooks library verifies, refuses what the SSRF protection refuses, refuses at its queue limit and recovers, and
// ends every scan Valkey's data was wiped under as lost, with its callback still sent. It starts its own project,
// chitonscan-deployed-webhooks, from the same compose profile as TestDeployed, so the two must not run together.
//
//	go test -tags deployed -timeout 30m -run '^TestDeployedWebhooks$' ./cmd/chitond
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
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	standardwebhooks "github.com/standard-webhooks/standard-webhooks/libraries/go"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/crypt"
	"github.com/chitonscan/chitonscan/internal/db/dbtest"
	"github.com/chitonscan/chitonscan/internal/identity"
)

// webhookSettings gives admission a queue limit of 3, all of it to one owner.
const webhookSettings = `settings:
  admission.queue_limit: 3
  admission.owner_share: 100
`

const (
	eicarText = `X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-` + `ANTIVIRUS-TEST-FILE!$H+H*`
	hostName  = "receiver.test" // the host the worker reaches the test's servers by
	otherName = "private.test"  // a name that resolves to a private address, which net.allow does not hold
)

// receiver is the test's artefact host and callback receiver.
type receiver struct {
	t      *testing.T
	secret string
	port   int

	mu        sync.Mutex
	gates     map[string]chan struct{} // held artefacts, released by closing
	arrived   map[string]int           // requests that reached a held artefact
	callbacks map[string][]callback    // by scan id
	hosts     []string                 // the Host of every request the test's server saw
}

// callback is one the receiver took and verified.
type callback struct {
	body map[string]any
	id   string
}

// serve starts the receiver on l, over TLS with cert.
func serve(t *testing.T, l net.Listener, cert tls.Certificate, secret string) *receiver {
	t.Helper()
	r := &receiver{t: t, secret: secret, port: l.Addr().(*net.TCPAddr).Port, gates: map[string]chan struct{}{},
		arrived: map[string]int{}, callbacks: map[string][]callback{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/artefact/eicar", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, eicarText) })
	mux.HandleFunc("/artefact/clean", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "clean") })
	mux.HandleFunc("/artefact/held/", r.held)
	mux.HandleFunc("/artefact/redirect", func(w http.ResponseWriter, req *http.Request) {
		http.Redirect(w, req, "https://"+otherName+":"+strconv.Itoa(r.port)+"/artefact/clean", http.StatusFound)
	})
	mux.HandleFunc("/hook", r.hook)
	srv := &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) { r.record(q.Host); mux.ServeHTTP(w, q) }),
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		ReadHeaderTimeout: time.Minute,
	}
	go func() { _ = srv.ServeTLS(l, "", "") }()
	t.Cleanup(func() {
		r.release("")
		_ = srv.Close()
	})
	return r
}

func (r *receiver) record(host string) { r.mu.Lock(); r.hosts = append(r.hosts, host); r.mu.Unlock() }

// held serves an artefact once its gate is released.
func (r *receiver) held(w http.ResponseWriter, req *http.Request) {
	id := strings.TrimPrefix(req.URL.Path, "/artefact/held/")
	r.mu.Lock()
	gate := r.gates[id]
	r.arrived[id]++
	r.mu.Unlock()
	if gate != nil {
		select {
		case <-gate:
		case <-req.Context().Done():
			return
		}
	}
	_, _ = io.WriteString(w, "clean")
}

// hold makes the artefact held/id wait until it is released.
func (r *receiver) hold(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.gates[id] = make(chan struct{})
}

// release lets the held artefact id, or every one when id is empty, go.
func (r *receiver) release(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, g := range r.gates {
		if id == "" || id == k {
			select {
			case <-g:
			default:
				close(g)
			}
		}
	}
}

// waiting reports whether a request has reached one of the held artefacts. The worker has as many slots as it has, so
// not every held scan need be in its fetch; each is admitted, which is what counts against the queue limit.
func (r *receiver) waiting(ids ...string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, id := range ids {
		if r.arrived[id] > 0 {
			return true
		}
	}
	return false
}

// hook takes a callback and verifies its signature with the Standard Webhooks library.
func (r *receiver) hook(w http.ResponseWriter, req *http.Request) {
	body, err := io.ReadAll(req.Body)
	if err != nil {
		http.Error(w, "read", http.StatusBadRequest)
		return
	}
	wh, err := standardwebhooks.NewWebhook(r.secret)
	if err == nil {
		err = wh.Verify(body, req.Header)
	}
	if err != nil {
		r.t.Errorf("a callback that does not verify: %v", err)
		http.Error(w, "signature", http.StatusUnauthorized)
		return
	}
	var b map[string]any
	if err := json.Unmarshal(body, &b); err != nil {
		r.t.Errorf("a callback that is not JSON: %v", err)
		return
	}
	id, _ := b["scanId"].(string)
	r.mu.Lock()
	r.callbacks[id] = append(r.callbacks[id], callback{body: b, id: req.Header.Get("webhook-id")})
	r.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

// callback waits for the verified callback of a scan.
func (r *receiver) callback(t *testing.T, scanID string, d time.Duration, output func() string) callback {
	t.Helper()
	var got callback
	within(t, d, "the callback of "+scanID, output, func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		if cs := r.callbacks[scanID]; len(cs) > 0 {
			got = cs[0]
			return true
		}
		return false
	})
	return got
}

func (r *receiver) callbacksOf(scanID string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.callbacks[scanID])
}

// asked is how many requests were made for the host name, whatever its port.
func (r *receiver) asked(name string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, h := range r.hosts {
		if strings.HasPrefix(h, name+":") || h == name {
			n++
		}
	}
	return n
}

// hostCertificate writes a certificate for name, and its key, trusted as its own root: the CA the worker's net.ca names.
func hostCertificate(t *testing.T, dir, name string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(2 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "ca.crt"), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// webhookRun is what the scenarios share.
type webhookRun struct {
	t      *testing.T
	s      stack
	client *http.Client
	token  string
	rcv    *receiver
	pool   *pgxpool.Pool
	logs   func(service string) func() string
	seq    int
}

// submit posts a webhook scan, and returns the status, the problem's code (if any) and the scan id (if accepted).
func (m *webhookRun) submit(artefact, callbackURL string) (status int, code, scanID string) {
	m.t.Helper()
	m.seq++
	body, _ := json.Marshal(map[string]any{
		"artefactUrl": artefact, "callbackUrl": callbackURL, "jobId": fmt.Sprintf("webhook-%d", m.seq),
		"expiresAt": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	})
	req, err := http.NewRequestWithContext(m.t.Context(), http.MethodPost, apiURL+"/v1/webhook", bytes.NewReader(body))
	if err != nil {
		m.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+m.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := m.client.Do(req)
	if err != nil {
		m.t.Fatalf("POST /v1/webhook: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	var out struct {
		ScanID string `json:"scanId"`
		Code   string `json:"code"`
	}
	_ = json.Unmarshal(b, &out)
	return resp.StatusCode, out.Code, out.ScanID
}

func (m *webhookRun) url(path string) string {
	return "https://" + hostName + ":" + strconv.Itoa(m.rcv.port) + path
}

// accepted submits a scan that must be accepted.
func (m *webhookRun) accepted(artefact, callbackURL string) string {
	m.t.Helper()
	status, code, id := m.submit(artefact, callbackURL)
	if status != http.StatusAccepted || id == "" {
		m.t.Fatalf("POST /v1/webhook %s: %d %q, want 202", artefact, status, code)
	}
	return id
}

type row struct{ outcome, reason, detail, callback string }

func (m *webhookRun) row(scanID string) row {
	var r row
	err := m.pool.QueryRow(m.t.Context(), `SELECT coalesce(outcome, ''), coalesce(reason, ''), coalesce(detail, ''),
		coalesce(callback_state, '') FROM scans WHERE id = $1`, scanID).Scan(&r.outcome, &r.reason, &r.detail, &r.callback)
	if err != nil {
		m.t.Fatalf("the row of %s: %v", scanID, err)
	}
	return r
}

// settled waits for the scan to complete, and returns its row.
func (m *webhookRun) settled(scanID string, d time.Duration) row {
	m.t.Helper()
	var r row
	within(m.t, d, "scan "+scanID+" completed", m.logs("worker"), func() bool {
		r = m.row(scanID)
		return r.outcome != ""
	})
	return r
}

// delivered waits for the callback to be settled in the row, and checks what the receiver verified.
func (m *webhookRun) delivered(scanID string, want row) callback {
	m.t.Helper()
	cb := m.rcv.callback(m.t, scanID, 3*time.Minute, m.logs("worker"))
	within(m.t, time.Minute, "the callback of "+scanID+" recorded delivered", m.logs("worker"), func() bool {
		return m.row(scanID).callback == "delivered"
	})
	got := m.row(scanID)
	if got.outcome != want.outcome || got.reason != want.reason {
		m.t.Errorf("scan %s: %s %q, want %s %q", scanID, got.outcome, got.reason, want.outcome, want.reason)
	}
	if cb.body["outcome"] != want.outcome || (want.reason != "" && cb.body["reason"] != want.reason) ||
		cb.body["scanId"] != scanID {
		m.t.Errorf("scan %s: callback body %v", scanID, cb.body)
	}
	if !strings.HasPrefix(cb.id, "msg_") {
		m.t.Errorf("scan %s: webhook-id %q", scanID, cb.id)
	}
	return cb
}

var lostMetric = regexp.MustCompile(`(?m)^chitond_scans_lost_total\{[^}]*\} ([0-9.e+]+)`)

// lostCount is the sum of the worker's scans_lost_total.
func (m *webhookRun) lostCount() float64 {
	m.t.Helper()
	_, body, err := get(m.t, m.client, workerHealth, "/metrics")
	if err != nil {
		m.t.Fatalf("/metrics: %v", err)
	}
	var sum float64
	for _, match := range lostMetric.FindAllSubmatch(body, -1) {
		v, _ := strconv.ParseFloat(string(match[1]), 64)
		sum += v
	}
	return sum
}

func TestDeployedWebhooks(t *testing.T) {
	t.Setenv("CHITOND_TEST_POSTGRES", "127.0.0.1:5432")
	dir := t.TempDir()
	s := stack{dir: dir, project: "chitonscan-deployed-webhooks"}

	// The test's servers first, so that the files can name their port.
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	cert := hostCertificate(t, dir, hostName)
	port := l.Addr().(*net.TCPAddr).Port
	netYAML := "net: {cluster_ranges: [10.42.0.0/16], allow: [" + hostName + "], ca: /etc/chitond/ca.crt, " +
		"egress_ports: [80, 443, 8080, 8081, 8082, 8443, " + strconv.Itoa(port) + "]}\n"
	keyFile, _, client := deployedFilesWith(t, dir, webhookSettings, netYAML)

	s.run(t, "down", "-v", "--remove-orphans")
	t.Cleanup(func() {
		if t.Failed() {
			t.Log(s.logs())
		}
		if out, err := s.command(context.Background(), "down", "-v", "--remove-orphans").CombinedOutput(); err != nil {
			t.Errorf("docker compose down: %v\n%s", err, out)
		}
	})
	s.run(t, "build", "migrate", "inspector")
	s.run(t, "up", "-d", "--wait", "postgres", "valkey", "seaweedfs")
	workingBucket(t)
	s.run(t, "up", "-d", "worker", "ingress")
	output := func(service string) func() string { return func() string { return s.logs(service) } }
	checkRole(t, client, ingressHealth, "ingress", "chitonscan", time.Minute, output("ingress"))
	checkRole(t, client, workerHealth, "worker", "chitonscan", 2*time.Minute, output("worker"))
	s.run(t, "run", "--rm", "-T", "admin-reset")

	// A token, and the secret its callbacks are signed with.
	web := dbtest.Open(t, "chitond_web", "chitonscan")
	var admin string
	if err := web.QueryRow(t.Context(), "SELECT id FROM users WHERE username = 'admin'").Scan(&admin); err != nil {
		t.Fatalf("the administrator: %v", err)
	}
	ids := identity.New(identity.Deps{Pool: web, Crypt: crypt.New(keyFile), Role: config.RoleWeb,
		Config: func() *config.Snapshot { return &config.Snapshot{Settings: config.Defaults()} }})
	token, secret, err := ids.CreatePersonalToken(t.Context(), admin, "deployed webhooks test", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}

	m := &webhookRun{t: t, s: s, client: client, token: token, rcv: serve(t, l, cert, secret), logs: output,
		pool: web}
	hook := m.url("/hook")

	// 1. A webhook scan through the real fetch and netguard, to a callback the library verifies.
	eicarScan := m.accepted(m.url("/artefact/eicar"), hook)
	cleanScan := m.accepted(m.url("/artefact/clean"), hook)
	cb := m.delivered(eicarScan, row{outcome: "infected"})
	if f, _ := cb.body["findings"].([]any); len(f) == 0 {
		t.Errorf("the infected scan's callback has no findings: %v", cb.body)
	}
	m.delivered(cleanScan, row{outcome: "clean"})
	if n := m.rcv.callbacksOf(eicarScan); n != 1 {
		t.Errorf("the callback of the infected scan was sent %d times", n)
	}

	// 2. The deployed SSRF refusals.
	if status, code, _ := m.submit("https://10.1.2.3/artefact", hook); status != http.StatusBadRequest || code != "bad_address" {
		t.Errorf("an artefact at an address: %d %q, want 400 bad_address", status, code)
	}
	private := m.accepted("https://"+otherName+":"+strconv.Itoa(m.rcv.port)+"/artefact/clean", hook)
	redirected := m.accepted(m.url("/artefact/redirect"), hook)
	for name, id := range map[string]string{"a name that resolves to a private address": private,
		"a redirect to one": redirected} {
		r := m.settled(id, 2*time.Minute)
		if r.outcome != "failed" || r.reason != "fetch_failed" || r.detail != "address not allowed" {
			t.Errorf("%s: %+v, want failed fetch_failed, 'address not allowed'", name, r)
		}
		m.delivered(id, row{outcome: "failed", reason: "fetch_failed"})
	}
	// The redirect's own request reached the test's server; nothing was ever sent to the private name.
	if m.rcv.asked(otherName) != 0 {
		t.Errorf("the test's server was asked for %s", otherName)
	}
	// A callback to the private name is refused as the first try, and is final.
	refusedCallback := m.accepted(m.url("/artefact/clean"), "https://"+otherName+":"+strconv.Itoa(m.rcv.port)+"/hook")
	within(t, 2*time.Minute, "the refused callback failed", output("worker"), func() bool {
		return m.row(refusedCallback).callback == "failed"
	})
	if r := m.row(refusedCallback); r.outcome != "clean" || m.rcv.callbacksOf(refusedCallback) != 0 {
		t.Errorf("a callback to a refused address: %+v, delivered %d", r, m.rcv.callbacksOf(refusedCallback))
	}

	// 3. Admission at its limit of 3, and recovery.
	held := func(prefix string) []string {
		var scans []string
		for i := range 3 {
			id := fmt.Sprintf("%s%d", prefix, i)
			m.rcv.hold(id)
			scans = append(scans, m.accepted(m.url("/artefact/held/"+id), hook))
		}
		within(t, time.Minute, "a fetch held", output("worker"), func() bool {
			return m.rcv.waiting(prefix+"0", prefix+"1", prefix+"2")
		})
		return scans
	}
	admission := held("a")
	var wg sync.WaitGroup
	var admitted, refused sync.Map
	for i := range 8 {
		wg.Go(func() {
			status, code, id := m.submit(m.url("/artefact/clean"), hook)
			if status == http.StatusAccepted {
				admitted.Store(i, id)
			} else if status == http.StatusServiceUnavailable && code == "queue_full" {
				refused.Store(i, true)
			} else {
				t.Errorf("a submission at the limit: %d %q", status, code)
			}
		})
	}
	wg.Wait()
	n := 0
	refused.Range(func(any, any) bool { n++; return true })
	if n != 8 {
		t.Errorf("%d of 8 submissions at the limit were refused with 503 queue_full", n)
	}
	m.rcv.release("")
	for _, id := range admission {
		m.delivered(id, row{outcome: "clean"})
	}
	m.delivered(m.accepted(m.url("/artefact/clean"), hook), row{outcome: "clean"})

	// 4. Valkey's data wiped under three held scans: each ends lost, and its callback is still sent.
	lostBefore := m.lostCount()
	wiped := held("b")
	rdb := redis.NewClient(&redis.Options{Addr: "127.0.0.1:6379", Password: "valkey"})
	defer func() { _ = rdb.Close() }()
	if err := rdb.FlushAll(t.Context()).Err(); err != nil {
		t.Fatal(err)
	}
	for _, id := range wiped {
		m.delivered(id, row{outcome: "failed", reason: "lost"})
	}
	if got := m.lostCount() - lostBefore; got != 3 {
		t.Errorf("scans_lost_total rose by %v, want 3", got)
	}
	m.rcv.release("")
	m.delivered(m.accepted(m.url("/artefact/clean"), hook), row{outcome: "clean"})

	for _, role := range []string{"worker", "ingress"} {
		code := s.stop(t, role)
		checkStopped(t, role, code, s.logs(role), wiped...)
	}
}
