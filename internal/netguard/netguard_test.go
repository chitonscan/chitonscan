package netguard

import (
	"context"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
)

// deployment loads a worker's deployment file with netYAML as the body of its net block, so the tests see the defaults
// and the parsing that a pod does.
func deployment(t *testing.T, netYAML string) *config.Deployment {
	t.Helper()
	dir := t.TempDir()
	f := filepath.Join(dir, "f")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	y := strings.ReplaceAll(`
database: {url_file: F}
encryption: {key_file: F}
valkey: {address: "valkey:6379", password_file: F}
s3: {url: "https://s3.example/b", credentials_file: F}
tls: {cert_file: F, key_file: F}
web: {public_url: "https://scan.example"}
net:
  cluster_ranges: ["10.244.0.0/16", "fd00:10::/48"]
`, "F", f) + netYAML
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := config.LoadDeployment(path, config.RoleWorker, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func guard(t *testing.T, netYAML string, opts ...Option) *Guard {
	t.Helper()
	g, err := New(deployment(t, netYAML), opts...)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// answers is a resolver that gives each host its lists in turn, the last one for ever.
type answers struct {
	mu sync.Mutex
	m  map[string][][]string
}

func (a *answers) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	lists := a.m[host]
	if len(lists) == 0 {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	if len(lists) > 1 {
		a.m[host] = lists[1:]
	}
	var out []netip.Addr
	for _, s := range lists[0] {
		out = append(out, netip.MustParseAddr(s))
	}
	return out, nil
}

const public = "203.0.113.10"

func TestCheckURL(t *testing.T) {
	plain := guard(t, "")
	open := guard(t, "  allow_http: true\n  allow_ip_literals: true\n")
	listed := guard(t, `  allowed_hosts: ["repo.example.org", "*.internal.example"]`+"\n")
	for _, c := range []struct {
		g    *Guard
		url  string
		want error
	}{
		{plain, "https://repo.example.org/a", nil},
		{plain, "https://repo.example.org:8443/a?sig=x", nil},
		{plain, "http://repo.example.org/a", ErrBadAddress},
		{plain, "ftp://repo.example.org/a", ErrBadAddress},
		{plain, "file:///etc/passwd", ErrBadAddress},
		{plain, "https://user:pw@repo.example.org/a", ErrBadAddress},
		{plain, "https://user@repo.example.org/a", ErrBadAddress},
		{plain, "https:opaque", ErrBadAddress},
		{plain, "https:///a", ErrBadAddress},
		{plain, "/a", ErrBadAddress},
		{plain, "https://203.0.113.10/a", ErrBadAddress},
		{plain, "https://[2001:db8::1]/a", ErrBadAddress},
		{plain, "https://[fe80::1%25eth0]/a", ErrBadAddress},
		{plain, "https://repo.example.org:22/a", ErrBadAddress},
		{plain, "https://repo.example.org:99999999999999999999/a", ErrBadAddress},
		{open, "http://repo.example.org/a", nil},
		{open, "http://203.0.113.10:8080/a", nil},
		{open, "ftp://repo.example.org/a", ErrBadAddress},
		{listed, "https://repo.example.org/a", nil},
		{listed, "https://REPO.example.org./a", nil},
		{listed, "https://a.internal.example/a", nil},
		{listed, "https://a.b.internal.example/a", nil},
		{listed, "https://internal.example/a", ErrHostNotAllowed},
		{listed, "https://evilinternal.example/a", ErrHostNotAllowed},
		{listed, "https://repo.example.org.evil.test/a", ErrHostNotAllowed},
	} {
		if _, err := c.g.CheckURL(c.url); !errors.Is(err, c.want) || (c.want == nil) != (err == nil) {
			t.Errorf("%s: %v, want %v", c.url, err, c.want)
		}
	}
}

func TestAddresses(t *testing.T) {
	denied := func(g *Guard, addr string) bool {
		return errors.Is(g.CheckAddrs(context.Background(), addr), ErrDenied)
	}
	g := guard(t, "")
	for _, a := range []string{
		"0.0.0.0", "0.1.2.3", "127.0.0.1", "127.9.9.9", "169.254.169.254", "224.0.0.1", "255.255.255.255",
		"10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.1", "100.64.0.1", "::", "::1", "fe80::1", "fe80::1%eth0",
		"ff02::1", "fd00::1", "fd00::1%eth0", "fc00::1", "10.244.1.1", "fd00:10::1",
		"::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254",
		"64:ff9b::a00:1", "64:ff9b::7f00:1", "64:ff9b::cb00:710a",
		"64:ff9b:1::a00:1", "64:ff9b:1:ffff:ffff:ffff:cb00:710a", "2002:a00:1::1", "2002:cb00:710a::1",
	} {
		if !denied(g, a) {
			t.Errorf("%s is let through", a)
		}
	}
	for _, a := range []string{public, "1.1.1.1", "172.32.0.1", "2001:db8::1", "::ffff:203.0.113.10", "64:ff9b:2::1"} {
		if denied(g, a) {
			t.Errorf("%s is denied", a)
		}
	}

	allowed := guard(t, `  allow: ["192.168.5.0/24", "fd12::/64"]`+"\n")
	for _, a := range []string{"192.168.5.7", "::ffff:192.168.5.7", "fd12::7"} {
		if denied(allowed, a) {
			t.Errorf("net.allow: %s is denied", a)
		}
	}
	if !denied(allowed, "192.168.6.7") {
		t.Error("net.allow: a range outside it is let through")
	}

	// The configuration refuses these in net.allow; the guard does not rely on it.
	d := deployment(t, "")
	d.AllowNets = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
	d.AllowHosts = []string{"all.example"}
	wide, err := New(d, WithNetwork(&answers{m: map[string][][]string{}}, nil))
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{"0.0.0.0", "::", "127.0.0.1", "::1", "169.254.169.254", "fe80::1%eth0", "10.244.1.1", "fd00:10::1"} {
		if !denied(wide, a) {
			t.Errorf("net.allow re-allows %s", a)
		}
		byName := &answers{m: map[string][][]string{"all.example": {{a}}}}
		wide.resolver = byName
		if !denied(wide, "all.example") {
			t.Errorf("a host name in net.allow re-allows %s", a)
		}
	}
}

// A host name in net.allow allows the addresses of that host only.
func TestAllowedHostName(t *testing.T) {
	r := &answers{m: map[string][][]string{"repo.internal": {{"10.1.2.3"}}, "other.internal": {{"10.1.2.3"}}}}
	g := guard(t, `  allow: ["repo.internal"]`+"\n", WithNetwork(r, nil))
	if err := g.CheckAddrs(context.Background(), "repo.internal"); err != nil {
		t.Errorf("repo.internal: %v", err)
	}
	if err := g.CheckAddrs(context.Background(), "other.internal"); !errors.Is(err, ErrDenied) {
		t.Errorf("other.internal: %v", err)
	}
}

// dialled records what the guard connects to, and connects to server instead.
type dialled struct {
	mu      sync.Mutex
	to      []string
	servers map[string]string // by port
}

func (d *dialled) dial(ctx context.Context, network, address string) (net.Conn, error) {
	d.mu.Lock()
	d.to = append(d.to, address)
	_, port, _ := net.SplitHostPort(address)
	server := d.servers[port]
	d.mu.Unlock()
	return (&net.Dialer{}).DialContext(ctx, network, server)
}

func TestMixedAnswersAndRebinding(t *testing.T) {
	r := &answers{m: map[string][][]string{
		"mixed.example":  {{public, "10.0.0.1"}},
		"rebind.example": {{public}, {"127.0.0.1"}},
		"ports.example":  {{public}},
	}}
	d := &dialled{}
	g := guard(t, "", WithNetwork(r, d.dial))
	if err := g.CheckAddrs(context.Background(), "mixed.example"); !errors.Is(err, ErrDenied) {
		t.Errorf("mixed answers: %v", err)
	}
	if err := g.CheckAddrs(context.Background(), "rebind.example"); err != nil {
		t.Fatalf("first answer: %v", err)
	}
	for _, host := range []string{"rebind.example", "mixed.example"} {
		resp, err := get(g.Client(time.Second, 0), "https://"+host+"/")
		if err == nil {
			_ = resp.Body.Close()
		}
		if !errors.Is(err, ErrDenied) {
			t.Errorf("%s: %v", host, err)
		}
	}
	// A port that is not allowed is refused at the connect too, for a request no URL check saw.
	resp, err := get(g.Client(time.Second, 0), "https://ports.example:22/")
	if err == nil {
		_ = resp.Body.Close()
	}
	if !errors.Is(err, ErrDenied) {
		t.Errorf("port 22: %v", err)
	}
	if len(d.to) != 0 {
		t.Errorf("connected to %v", d.to)
	}
}

// The check made as the connection is made, whatever was looked up before it.
func TestControl(t *testing.T) {
	g := guard(t, "")
	check := g.control(false)
	for address, ok := range map[string]bool{
		public + ":443": true, public + ":22": false, "127.0.0.1:443": false, "[::1]:443": false,
		"[fe80::1%eth0]:443": false, "10.0.0.1:443": false, "nonsense": false,
	} {
		if err := check("tcp", address, nil); (err == nil) != ok {
			t.Errorf("%s: %v", address, err)
		}
	}
}

// The default connect refuses a denied address by itself, with no name check before it.
func TestDefaultDialChecks(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0") //nolint:noctx // a test
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	g := guard(t, "")
	g.ports = []int{int(netip.MustParseAddrPort(l.Addr().String()).Port())}
	conn, err := g.dialer(time.Second, false).DialContext(context.Background(), "tcp", l.Addr().String())
	if err == nil {
		_ = conn.Close()
	}
	if !errors.Is(err, ErrDenied) {
		t.Errorf("%v", err)
	}
}

func get(c *http.Client, url string, headers ...string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	return c.Do(req)
}

// redirector serves /to?<url> as a redirect there and anything else as 200, recording the headers of each request.
type redirector struct {
	mu   sync.Mutex
	seen []http.Header
	host []string
}

func (h *redirector) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	h.seen = append(h.seen, r.Header.Clone())
	h.host = append(h.host, r.Host)
	h.mu.Unlock()
	if r.URL.Path == "/to" {
		http.Redirect(w, r, r.URL.Query().Get("u"), http.StatusFound) //nolint:gosec // the test says where to
		return
	}
	_, _ = io.WriteString(w, "ok")
}

func (h *redirector) reset() { h.mu.Lock(); h.seen, h.host = nil, nil; h.mu.Unlock() }

// chain is a URL that redirects through each of urls in turn.
func chain(urls ...string) string {
	out := urls[len(urls)-1]
	for i := len(urls) - 2; i >= 0; i-- {
		out = urls[i] + "/to?u=" + escape(out)
	}
	return out
}

func escape(s string) string {
	return strings.NewReplacer("%", "%25", "&", "%26", "?", "%3F", "=", "%3D").Replace(s)
}

func TestRedirects(t *testing.T) {
	h := &redirector{}
	srv := httptest.NewServer(h)
	defer srv.Close()
	at := srv.Listener.Addr().String()
	d := &dialled{servers: map[string]string{"80": at, "8080": at, "443": at}}
	r := &answers{m: map[string][][]string{"a.example": {{public}}, "b.example": {{public}}, "bad.example": {{"10.0.0.1"}}}}
	g := guard(t, "  allow_http: true\n", WithNetwork(r, d.dial))
	fetch := g.Client(time.Second, 3)
	const a, b = "http://a.example", "http://b.example"
	run := func(c *http.Client, url string) (int, error) {
		h.reset()
		resp, err := get(c, url, "Authorization", "Bearer secret")
		if resp == nil {
			return 0, err
		}
		_ = resp.Body.Close()
		return resp.StatusCode, err
	}

	if code, err := run(fetch, chain(a, a, a, a)); err != nil || code != http.StatusOK || len(h.seen) != 4 {
		t.Errorf("three redirects: %v, %d requests", err, len(h.seen))
	}
	for i, hd := range h.seen {
		if hd.Get("Authorization") != "Bearer secret" {
			t.Errorf("same origin, request %d: Authorization %q", i, hd.Get("Authorization"))
		}
		if hd.Get("Referer") != "" {
			t.Errorf("request %d sends a Referer", i)
		}
	}
	if _, err := run(fetch, chain(a, a, a, a, a)); !errors.Is(err, ErrRedirects) || len(h.seen) != 4 {
		t.Errorf("a fourth redirect: %v, %d requests", err, len(h.seen))
	}

	// Another host, or the same host on another port, is another origin, and going back does not restore the header.
	for _, other := range []string{b, "http://a.example:8080"} {
		if _, err := run(fetch, chain(a, other, a)); err != nil || len(h.seen) != 3 {
			t.Fatalf("%s: %v, %d requests", other, err, len(h.seen))
		}
		for i, want := range []string{"Bearer secret", "", ""} {
			if got := h.seen[i].Get("Authorization"); got != want {
				t.Errorf("through %s, request %d: Authorization %q, want %q", other, i, got, want)
			}
		}
	}

	for url, want := range map[string]error{
		"http://bad.example/":       ErrDenied,
		"http://10.0.0.1/":          ErrBadAddress,
		"ftp://b.example/":          ErrBadAddress,
		"https://a.example/":        ErrBadAddress, // another scheme
		"http://user:pw@b.example/": ErrBadAddress,
		"http://b.example:22/":      ErrBadAddress,
	} {
		if _, err := run(fetch, chain(a, url)); !errors.Is(err, want) || len(h.seen) != 1 {
			t.Errorf("a redirect to %s: %v, %d requests", url, err, len(h.seen))
		}
	}

	code, err := run(g.Client(time.Second, 0), chain(a, b))
	if err != nil || code != http.StatusFound || len(h.seen) != 1 {
		t.Errorf("with no redirects: %d %v, %d requests", code, err, len(h.seen))
	}
}

func TestPrivateCA(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	block := &pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}
	if err := os.WriteFile(ca, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	// The test server's certificate names example.com.
	r := &answers{m: map[string][][]string{"example.com": {{public}}}}
	d := &dialled{servers: map[string]string{"443": srv.Listener.Addr().String()}}
	for netYAML, ok := range map[string]bool{"": false, "  ca: " + ca + "\n": true} {
		resp, err := get(guard(t, netYAML, WithNetwork(r, d.dial)).Client(time.Second, 0), "https://example.com/")
		if err == nil {
			_ = resp.Body.Close()
		}
		if (err == nil) != ok {
			t.Errorf("with %q: %v", netYAML, err)
		}
	}

	bad := deployment(t, "")
	bad.Net.CA = filepath.Join(t.TempDir(), "none")
	if _, err := New(bad); err == nil {
		t.Error("a net.ca that cannot be read")
	}
	if err := os.WriteFile(ca, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	bad.Net.CA = ca
	if _, err := New(bad); err == nil {
		t.Error("a net.ca with no certificate")
	}
}
