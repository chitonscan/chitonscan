package web

import (
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/chitonscan/chitonscan/internal/problem"
	"github.com/chitonscan/chitonscan/internal/records"
)

func nets(s ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range s {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}

func TestClientAddr(t *testing.T) {
	proxies := nets("10.0.0.0/8", "192.0.2.9/32")
	cases := []struct {
		name    string
		peer    string
		forward []string
		trusted []netip.Prefix
		want    string
	}{
		{"no proxy trusted: the peer", "203.0.113.5:1", []string{"198.51.100.1"}, nil, "203.0.113.5"},
		{"a peer that is not a proxy is the client, whatever it says", "203.0.113.5:1", []string{"198.51.100.1"}, proxies, "203.0.113.5"},
		{"a proxy with no header", "10.1.2.3:1", nil, proxies, "10.1.2.3"},
		{"a proxy gives the client", "10.1.2.3:1", []string{"198.51.100.1"}, proxies, "198.51.100.1"},
		{"the right-most that is not a proxy, not the first", "10.1.2.3:1", []string{"6.6.6.6, 198.51.100.1, 10.9.9.9"}, proxies, "198.51.100.1"},
		{"headers are joined", "10.1.2.3:1", []string{"6.6.6.6", "198.51.100.1, 192.0.2.9"}, proxies, "198.51.100.1"},
		{"all proxies: the peer", "10.1.2.3:1", []string{"10.4.4.4, 192.0.2.9"}, proxies, "10.1.2.3"},
		{"a header that is not addresses is not believed", "10.1.2.3:1", []string{"198.51.100.1, garbage"}, proxies, "10.1.2.3"},
		{"an IPv4 peer as IPv6", "[::ffff:10.1.2.3]:1", []string{"198.51.100.1"}, proxies, "198.51.100.1"},
		{"an IPv6 client", "10.1.2.3:1", []string{"2001:db8::7"}, proxies, "2001:db8::7"},
	}
	for _, c := range cases {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		r.RemoteAddr = c.peer
		for _, f := range c.forward {
			r.Header.Add("X-Forwarded-For", f)
		}
		if got := clientAddr(r, c.trusted); got.String() != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	r.RemoteAddr = "not an address"
	if got := clientAddr(r, nil); got.IsValid() {
		t.Errorf("a peer that is not an address: %s", got)
	}
}

func TestSecurityHeadersOnEveryResponse(t *testing.T) {
	h := securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) }))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil))
	want := map[string]string{"Content-Security-Policy": "default-src 'self'", "X-Frame-Options": "DENY",
		"Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff"}
	for k, v := range want {
		if rec.Header().Get(k) != v {
			t.Errorf("%s: %q", k, rec.Header().Get(k))
		}
	}
}

func TestSPA(t *testing.T) {
	site := fstest.MapFS{
		"index.html":         {Data: []byte("<html>app</html>")},
		"assets/app-1a2b.js": {Data: []byte("js")},
		"favicon.svg":        {Data: []byte("<svg/>")},
	}
	h := spaOf(site)
	get := func(method, path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), method, path, nil))
		return rec
	}
	if r := get("GET", "/"); r.Code != 200 || !strings.Contains(r.Body.String(), "app") || r.Header().Get("Cache-Control") != "no-cache" {
		t.Errorf("/: %d %q %v", r.Code, r.Body, r.Header())
	}
	// A client-side route gets the page, so that a reload works.
	for _, p := range []string{"/scans/abc", "/admin/users", "/assets/missing.js"} {
		if r := get("GET", p); r.Code != 200 || !strings.Contains(r.Body.String(), "app") || r.Header().Get("Cache-Control") != "no-cache" {
			t.Errorf("%s: %d %q %v", p, r.Code, r.Body, r.Header())
		}
	}
	if r := get("GET", "/assets/app-1a2b.js"); r.Code != 200 || r.Body.String() != "js" ||
		r.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" {
		t.Errorf("asset: %d %q %v", r.Code, r.Body, r.Header())
	}
	if r := get("GET", "/favicon.svg"); r.Code != 200 || r.Body.String() != "<svg/>" || r.Header().Get("Cache-Control") != "" {
		t.Errorf("a file that is not hashed: %d %v", r.Code, r.Header())
	}
	if r := get("POST", "/"); r.Code != http.StatusNotFound {
		t.Errorf("POST: %d", r.Code)
	}
	// With no build, only the placeholder: the pages are unavailable, with a problem.
	empty := spaOf(fstest.MapFS{"placeholder.txt": {Data: []byte("x")}})
	for _, p := range []string{"/", "/scans/abc", "/placeholder.txt"} {
		rec := httptest.NewRecorder()
		empty.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), "GET", p, nil))
		if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), problem.DependencyUnavailable) {
			t.Errorf("%s with no build: %d %s", p, rec.Code, rec.Body)
		}
	}
}

func TestBlocklistParsing(t *testing.T) {
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	rows, err := parseBlocklist([]byte(a + " 12\r\n\n  " + strings.ToUpper(b) + "  \n" + a + "\n"))
	if err != nil || len(rows) != 2 || rows[0][0] != a || rows[0][1] != int64(12) || rows[1][0] != b || rows[1][1] != nil {
		t.Errorf("%v %v", rows, err)
	}
	if rows, err := parseBlocklist(nil); err != nil || len(rows) != 0 {
		t.Errorf("an empty list: %v %v", rows, err)
	}
	detail := func(err error) string {
		var p *problem.Error
		if !errors.As(err, &p) || p.Code != problem.Schema {
			return ""
		}
		return p.Detail
	}
	for _, bad := range []string{"x", a[:63], a + "0", a + " x", a + " -3", "\n\n" + a + "\nbad"} {
		_, err := parseBlocklist([]byte(bad))
		if !strings.HasPrefix(detail(err), "line ") {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if _, err := parseBlocklist([]byte("\n\n" + a + "\nbad")); !strings.HasPrefix(detail(err), "line 4:") {
		t.Errorf("the line number: %v", err)
	}
}

func TestSameJSON(t *testing.T) {
	for _, c := range []struct {
		a, b string
		same bool
	}{
		{`1`, `1`, true}, {`"3h"`, `"3h"`, true}, {`{"a":1,"b":2}`, `{"b":2, "a":1}`, true}, {`1`, `1.0`, false},
		{`"a"`, `"b"`, false}, {`[1,2]`, `[2,1]`, false}, {`true`, `"true"`, false}, {`not json`, `not json`, true},
	} {
		if got := sameJSON([]byte(c.a), []byte(c.b)); got != c.same {
			t.Errorf("%s %s: %v", c.a, c.b, got)
		}
	}
}

func TestCursor(t *testing.T) {
	at := time.Date(2026, 12, 1, 10, 0, 0, 123456789, time.UTC)
	c := records.Cursor{ReceivedAt: at, ID: "00000000-0000-4000-8000-000000000001"}
	got, err := decodeCursor(encodeCursor(c))
	if err != nil || !got.ReceivedAt.Equal(at) || got.ID != c.ID {
		t.Errorf("round trip: %+v %v", got, err)
	}
	enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	for name, bad := range map[string]string{
		"not base64": "!!", "no separator": enc("2026-12-01T10:00:00Z"), "no time": enc("yesterday|" + c.ID),
		"no id": enc("2026-12-01T10:00:00Z|x"), "empty": "",
	} {
		if _, err := decodeCursor(bad); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestLimit(t *testing.T) {
	for q, want := range map[string]int{"": 50, "limit=1": 1, "limit=200": 200} {
		r := httptest.NewRequestWithContext(t.Context(), "GET", "/?"+q, nil)
		if got, err := limitOf(r, 200); err != nil || got != want {
			t.Errorf("%q: %d %v", q, got, err)
		}
	}
	for _, q := range []string{"limit=0", "limit=201", "limit=-1", "limit=x", "limit="} {
		r := httptest.NewRequestWithContext(t.Context(), "GET", "/?"+q, nil)
		got, err := limitOf(r, 200)
		if q == "limit=" {
			if err != nil || got != 50 {
				t.Errorf("%q: %d %v", q, got, err)
			}
			continue
		}
		if err == nil {
			t.Errorf("%q accepted", q)
		}
	}
}
