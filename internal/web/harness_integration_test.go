//go:build integration

package web

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers"
	"github.com/getkin/kin-openapi/routers/gorillamux"
	"github.com/jackc/pgx/v5"
	"github.com/redis/go-redis/v9"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/crypt"
	"github.com/chitonscan/chitonscan/internal/db/dbtest"
	"github.com/chitonscan/chitonscan/internal/identity"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/records"
	"github.com/chitonscan/chitonscan/internal/storage"
)

// valkeyDB is this package's Valkey database: a test here queues tasks, and the task servers of other packages' tests
// must not take them (see queue's testValkey). The compose stack has 32 databases for it.
const valkeyDB = 16

// A harness is the web server on the real identity, queue and records, over PostgreSQL and Valkey of the compose
// stack, with a database of its own.
type harness struct {
	t      *testing.T
	db     string
	vk     *redis.Client
	ids    *identity.Service
	queue  *queue.Client
	recs   *records.Store
	srv    *Server
	deps   Deps
	snap   *config.Snapshot
	dep    *config.Deployment
	router routers.Router
	uniq   int
	remote string // this test's source address: the sign-in throttle counts by it, in a Valkey the tests share
}

type option func(*harness)

func newHarness(t *testing.T, opts ...option) *harness {
	t.Helper()
	addr := os.Getenv("CHITOND_TEST_VALKEY")
	if addr == "" {
		t.Skip("CHITOND_TEST_VALKEY is not set")
	}
	h := &harness{t: t, db: dbtest.Migrated(t), snap: &config.Snapshot{Settings: config.Defaults()},
		dep: &config.Deployment{}}
	var ip [3]byte
	_, _ = rand.Read(ip[:])
	h.remote = fmt.Sprintf("10.%d.%d.%d", ip[0], ip[1], ip[2])
	for _, o := range opts {
		o(h)
	}
	h.vk = redis.NewClient(&redis.Options{Addr: addr, Password: "valkey", DB: valkeyDB})
	if err := h.vk.FlushDB(t.Context()).Err(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = h.vk.FlushDB(context.Background()).Err()
		_ = h.vk.Close()
	})
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte("1:"+base64.StdEncoding.EncodeToString(key)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	keys := crypt.New(keyFile)
	pool := dbtest.Open(t, "chitond_web", h.db)
	cfg := func() *config.Snapshot { return h.snap }
	h.queue = queue.NewClient(h.vk).WithLogger(quietLog())
	h.recs = records.New(pool)
	h.ids = identity.New(identity.Deps{Pool: pool, Valkey: h.vk, Crypt: keys, Role: config.RoleWeb, Config: cfg,
		Deployment: h.dep, Canceller: h.queue})
	h.deps = Deps{Identity: h.ids, Queue: h.queue, Records: h.recs, Pool: pool, Valkey: h.vk, Crypt: keys,
		Locations: storage.New(storage.Deps{Config: cfg}), Deployment: h.dep, Config: cfg, Log: quietLog()}
	h.srv = New(h.deps)
	doc, err := openapi3.NewLoader().LoadFromFile("../../api/openapi-ui.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := doc.Validate(t.Context()); err != nil {
		t.Fatalf("api/openapi-ui.yaml: %v", err)
	}
	doc.Servers = nil
	if h.router, err = gorillamux.NewRouter(doc); err != nil {
		t.Fatal(err)
	}
	return h
}

// name is a name no other test uses.
func (h *harness) name(prefix string) string {
	h.uniq++
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%s-%s-%d", prefix, hex.EncodeToString(b), h.uniq)
}

// sql runs statements as the superuser.
func (h *harness) sql(stmts ...string) { h.t.Helper(); dbtest.AdminExec(h.t, h.db, stmts...) }

// one runs a query as the superuser and scans its one row.
func (h *harness) one(query string, dest ...any) {
	h.t.Helper()
	conn, err := pgx.Connect(h.t.Context(), dbtest.ConnString(h.t, "postgres", h.db))
	if err != nil {
		h.t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	if err := conn.QueryRow(h.t.Context(), query).Scan(dest...); err != nil {
		h.t.Fatalf("%s: %v", query, err)
	}
}

func (h *harness) count(query string) int { h.t.Helper(); var n int; h.one(query, &n); return n }

// user makes a user with the flags given and returns its id.
func (h *harness) user(flags ...string) string {
	h.t.Helper()
	name := h.name("u")
	var id string
	h.one(fmt.Sprintf(`INSERT INTO users (id, username, display_name) VALUES (gen_random_uuid(), '%s', '%s') RETURNING id`,
		name, name), &id)
	for _, f := range flags {
		h.sql(fmt.Sprintf("UPDATE users SET %s WHERE id = '%s'", f, id))
	}
	return id
}

func (h *harness) group(extra ...string) string {
	h.t.Helper()
	var id string
	h.one(fmt.Sprintf("INSERT INTO groups (id, name) VALUES (gen_random_uuid(), '%s') RETURNING id", h.name("g")), &id)
	for _, x := range extra {
		h.sql(fmt.Sprintf("UPDATE groups SET %s WHERE id = '%s'", x, id))
	}
	return id
}

func (h *harness) member(user, group, level string) {
	h.t.Helper()
	h.sql(fmt.Sprintf(`INSERT INTO memberships (user_id, group_id, permission) VALUES ('%s', '%s', '%s')
		ON CONFLICT (user_id, group_id) DO UPDATE SET permission = '%s'`, user, group, level, level))
}

// session makes a session for the user and returns its cookie. mfaDone false makes one that owes its second factor.
func (h *harness) session(user string, mfaDone bool) string {
	h.t.Helper()
	c := h.name("ck")
	h.sql(fmt.Sprintf(`INSERT INTO sessions (id_hash, user_id, expires_at, mfa_done)
		VALUES (sha256('%s'::bytea), '%s', now() + interval '1 hour', %v)`, c, user, mfaDone))
	return c
}

// who is a user, with the cookie of a session of theirs.
type who struct {
	id, cookie string
}

func (h *harness) as(flags ...string) who {
	u := h.user(flags...)
	return who{u, h.session(u, true)}
}

func (h *harness) admin() who { return h.as("is_admin = true") }

// answer is a response.
type answer struct {
	status int
	header http.Header
	body   []byte
}

func (a answer) into(t *testing.T, v any) {
	t.Helper()
	if err := json.Unmarshal(a.body, v); err != nil {
		t.Fatalf("%v: %s", err, a.body)
	}
}

func (a answer) problem(t *testing.T) (code string) {
	t.Helper()
	var p struct{ Code string }
	a.into(t, &p)
	return p.Code
}

// do sends a request as the actor (none: no cookie) and checks the answer against the contract. body is JSON unless it
// is a string, which is sent as it is.
func (h *harness) do(a *who, method, path string, body any) answer {
	h.t.Helper()
	return h.doAs(a, method, path, body, nil)
}

func (h *harness) doAs(a *who, method, path string, body any, header map[string]string) answer {
	h.t.Helper()
	var rd io.Reader
	ctype := ""
	switch b := body.(type) {
	case nil:
	case string:
		rd, ctype = strings.NewReader(b), "text/plain"
	default:
		raw, err := json.Marshal(b)
		if err != nil {
			h.t.Fatal(err)
		}
		rd, ctype = bytes.NewReader(raw), "application/json"
	}
	req := httptest.NewRequestWithContext(h.t.Context(), method, "https://scan.test"+path, rd)
	req.RemoteAddr = h.remote + ":4000"
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	if a != nil && a.cookie != "" {
		req.AddCookie(&http.Cookie{Name: identity.CookieName, Value: a.cookie}) //nolint:gosec // a request cookie
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(rec, req)
	res := answer{rec.Code, rec.Header(), rec.Body.Bytes()}
	h.checkContract(req, res, body)
	return res
}

// checkContract holds the answer to api/openapi-ui.yaml: its status and its JSON body. Text and streams are not
// described by it beyond their status.
func (h *harness) checkContract(req *http.Request, a answer, body any) {
	h.t.Helper()
	if strings.HasPrefix(req.URL.Path, "/ui/api/events") || !strings.HasPrefix(req.URL.Path, "/ui/api/") && !strings.HasPrefix(req.URL.Path, "/auth/") {
		return
	}
	if strings.HasPrefix(req.URL.Path, "/ui/api/admin/blocklists/") && req.Method == http.MethodPut {
		return
	}
	probe := req.Clone(req.Context())
	probe.URL.Host, probe.URL.Scheme = "scan.test", "https"
	probe.Body = nil
	route, params, err := h.router.FindRoute(probe)
	if err != nil {
		if strings.Contains(req.URL.Path, "/nothing") {
			return
		}
		h.t.Errorf("%s %s is not in api/openapi-ui.yaml: %v", req.Method, req.URL.Path, err)
		return
	}
	in := &openapi3filter.ResponseValidationInput{
		RequestValidationInput: &openapi3filter.RequestValidationInput{Request: probe, Route: route, PathParams: params},
		Status:                 a.status, Header: a.header,
		Options: &openapi3filter.Options{IncludeResponseStatus: true},
	}
	in.SetBodyBytes(a.body)
	if err := openapi3filter.ValidateResponse(h.t.Context(), in); err != nil {
		h.t.Errorf("%s %s: %d is not in api/openapi-ui.yaml: %v\n%s", req.Method, req.URL.Path, a.status, err, a.body)
	}
}

func quietLog() *slog.Logger { return slog.New(slog.DiscardHandler) }

// scan makes a scan row for a user (and a group), as ingress would, and returns its id.
func (h *harness) scan(user, group, via string, state string) string {
	h.t.Helper()
	var id string
	g := "NULL"
	if group != "" {
		g = "'" + group + "'"
	}
	h.one(fmt.Sprintf(`INSERT INTO scans (id, user_id, group_id, via, state, received_at, file_name, size, submitter)
		VALUES (gen_random_uuid(), '%s', %s, '%s', '%s', now(), 'f.txt', 3, 'someone') RETURNING id`, user, g, via, state), &id)
	return id
}
