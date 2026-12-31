//go:build integration

package main

// The emulation, end to end in one process: the real frontdoor, identity, queue, records, store and clamd, the real
// worker and pipeline, and the emulation as chitond mounts it. Only the inspector (which runs in its own container),
// the fetch of an artefact and the delivery of a callback are stood in for.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/redis/go-redis/v9"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/crypt"
	"github.com/chitonscan/chitonscan/internal/db/dbtest"
	"github.com/chitonscan/chitonscan/internal/engine"
	"github.com/chitonscan/chitonscan/internal/frontdoor"
	"github.com/chitonscan/chitonscan/internal/identity"
	"github.com/chitonscan/chitonscan/internal/inspect"
	"github.com/chitonscan/chitonscan/internal/notify"
	"github.com/chitonscan/chitonscan/internal/obs"
	"github.com/chitonscan/chitonscan/internal/pipeline"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/records"
	"github.com/chitonscan/chitonscan/internal/storage"
	"github.com/chitonscan/chitonscan/internal/store"
	"github.com/chitonscan/chitonscan/internal/worker"
)

// mdEicar is the standard test string; the compose stack's test signature is its MD5.
const mdEicar = `X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`

// mdValkeyDB is this test's Valkey database: its task server takes only its own tasks.
const mdValkeyDB = 12

const mdSevenZip = "7z\xbc\xaf\x27\x1c"

// mdInspector stands in for the inspector: it names a 7-Zip artefact by its signature, and everything else text. A
// 7-Zip artefact of this test is its signature and a JSON list of entries, each opened by the password it names.
type mdInspector struct{}

type mdEntry struct {
	Name  string `json:"name"`
	Opens string `json:"opens"`
	Data  string `json:"data"`
}

func mdArchive(entries ...mdEntry) string {
	b, _ := json.Marshal(entries)
	return mdSevenZip + string(b)
}

func (mdInspector) Detect(_ context.Context, in inspect.DetectInput) (inspect.Detection, error) {
	head := in.Head
	if in.Stream != nil {
		b, err := io.ReadAll(in.Stream)
		if err != nil {
			return inspect.Detection{}, err
		}
		head = b
	}
	if bytes.HasPrefix(head, []byte(mdSevenZip)) {
		return inspect.Detection{Type: "sevenzip", Magic: "sevenzip"}, nil
	}
	return inspect.Detection{Type: "text", Magic: "text"}, nil
}
func (mdInspector) Versions() map[string]string { return map[string]string{} }
func (mdInspector) RARVersion(context.Context, string, int64) (string, error) {
	return "", errors.New("no RAR command")
}
func (mdInspector) Ping(context.Context) error { return nil }

func mdRead(src io.Reader) ([]mdEntry, error) {
	b, err := io.ReadAll(src)
	if err != nil {
		return nil, err
	}
	var entries []mdEntry
	return entries, json.Unmarshal(bytes.TrimPrefix(b, []byte(mdSevenZip)), &entries)
}

func (mdInspector) ListContainer(_ context.Context, src io.Reader, _ inspect.Container) (inspect.Listing, error) {
	entries, err := mdRead(src)
	if err != nil {
		return inspect.Listing{}, err
	}
	var l inspect.Listing
	for _, e := range entries {
		l.Entries = append(l.Entries, inspect.Entry{Name: e.Name, Size: int64(len(e.Data)), Encrypted: e.Opens != ""})
	}
	return l, nil
}

func (mdInspector) OpenContainer(_ context.Context, src io.Reader, job inspect.Container) (inspect.Entries, error) {
	entries, err := mdRead(src)
	if err != nil {
		return nil, err
	}
	return &mdEntries{entries: entries, passwords: job.Passwords}, nil
}

// mdEntries opens each entry with the first password that opens it, as the inspector does, and ends the stream with a
// password error at the first entry that none opens.
type mdEntries struct {
	entries   []mdEntry
	passwords []obs.Secret
}

func (e *mdEntries) Next() (inspect.Entry, io.Reader, error) {
	if len(e.entries) == 0 {
		return inspect.Entry{}, nil, io.EOF
	}
	next := e.entries[0]
	e.entries = e.entries[1:]
	if next.Opens != "" && !slices.ContainsFunc(e.passwords, func(p obs.Secret) bool { return string(p) == next.Opens }) {
		return inspect.Entry{}, nil, &inspect.ContainerError{Kind: inspect.ErrorPassword, Text: "no password opens " + next.Name}
	}
	return inspect.Entry{Name: next.Name, Size: int64(len(next.Data)), Encrypted: next.Opens != ""},
		strings.NewReader(next.Data), nil
}
func (*mdEntries) Dictionary() int64      { return 0 }
func (*mdEntries) Layout() inspect.Layout { return inspect.Layout{} }
func (*mdEntries) Close() error           { return nil }

type mdNoHashes struct{}

func (mdNoHashes) Engine(int64, pipeline.Hashes) (string, bool, bool) { return "", false, false }
func (mdNoHashes) Blocklist(int64, string) (string, bool)             { return "", false }

// mdNotifier keeps what a callback would have sent.
type mdNotifier struct {
	mu   sync.Mutex
	sent map[string]notify.Payload
}

func (n *mdNotifier) Send(_ context.Context, scanID string, p notify.Payload) (notify.Result, time.Duration, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.sent[scanID] = p
	return notify.Delivered, 0, nil
}

func (n *mdNotifier) payload(scanID string) (notify.Payload, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	p, ok := n.sent[scanID]
	return p, ok
}

// mdFetcher serves the one artefact the test names.
type mdFetcher struct{}

func (mdFetcher) Fetch(_ context.Context, rawURL string, token obs.Secret, sink func(io.Reader) error) error {
	if token != "" || rawURL != "https://artefacts.test/clean.txt" {
		return errors.New("not the artefact")
	}
	return sink(strings.NewReader("an ordinary file\n"))
}

type mdAddresses struct{}

func (mdAddresses) CheckURL(raw string) (*url.URL, error) { return url.Parse(raw) }

func mdBucket(t *testing.T) *store.Store {
	t.Helper()
	addr := os.Getenv("CHITOND_TEST_S3")
	if addr == "" {
		t.Skip("CHITOND_TEST_S3 is not set")
	}
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	bucket := "mdcompat-" + hex.EncodeToString(b)
	target, err := config.ParseS3URL(addr + "/" + bucket)
	if err != nil {
		t.Fatal(err)
	}
	creds := filepath.Join(t.TempDir(), "s3.json")
	if err := os.WriteFile(creds, []byte(`{"accessKey":"chitonscan","secretKey":"chitonscan-test-secret"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	dep := &config.Deployment{S3Target: target}
	dep.S3.CredentialsFile = creds
	s, err := store.New(dep)
	if err != nil {
		t.Fatal(err)
	}
	c := s3.New(s3.Options{BaseEndpoint: aws.String(addr), Region: "us-east-1", UsePathStyle: true,
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: "chitonscan", SecretAccessKey: "chitonscan-test-secret"}, nil
		})})
	if _, err := c.CreateBucket(t.Context(), &s3.CreateBucketInput{Bucket: &bucket}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		if out, err := c.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: &bucket}); err == nil {
			for _, o := range out.Contents {
				_, _ = c.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &bucket, Key: o.Key})
			}
		}
		_, _ = c.DeleteBucket(ctx, &s3.DeleteBucketInput{Bucket: &bucket})
	})
	return s
}

// mdStack is the service, and a token to call it with.
type mdStack struct {
	url      string
	token    string
	rows     *records.Store
	web      *records.Store // as the web role, which makes a correction
	qc       *queue.Client
	notifier *mdNotifier
	change   func(func(*config.Settings)) // changes the settings, as a reload does
}

func (s *mdStack) call(t *testing.T, method, path string, body string, headers ...string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, s.url+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	res, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, b
}

// metadefender posts a file and returns its data_id.
func (s *mdStack) metadefender(t *testing.T, body string, headers ...string) string {
	t.Helper()
	status, b := s.call(t, "POST", "/metadefender/file", body, append([]string{"apikey", s.token}, headers...)...)
	var got struct {
		DataID string `json:"data_id"`
	}
	if status != 200 || json.Unmarshal(b, &got) != nil || len(got.DataID) != 32 {
		t.Fatalf("POST /metadefender/file: %d %s", status, b)
	}
	return got.DataID
}

// native posts a file to /v1/scans and returns its scan id.
func (s *mdStack) native(t *testing.T, body, name string) string {
	t.Helper()
	status, b := s.call(t, "POST", "/v1/scans?async=true&name="+url.QueryEscape(name), body,
		"Authorization", "Bearer "+s.token, "Content-Type", "application/octet-stream")
	var got struct {
		ScanID string `json:"scanId"`
	}
	if status != 202 || json.Unmarshal(b, &got) != nil || got.ScanID == "" {
		t.Fatalf("POST /v1/scans: %d %s", status, b)
	}
	return got.ScanID
}

func mdScanID(dataID string) string {
	return dataID[:8] + "-" + dataID[8:12] + "-" + dataID[12:16] + "-" + dataID[16:20] + "-" + dataID[20:]
}

// done waits for the scan's row to be completed and its job record done.
func (s *mdStack) done(t *testing.T, id string) *records.Scan {
	t.Helper()
	for end := time.Now().Add(60 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		row, err := s.rows.Get(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		job, err := s.qc.Job(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		if row.State == "completed" && job != nil && job.Phase == queue.PhaseDone {
			return row
		}
	}
	t.Fatalf("%s: not completed", id)
	return nil
}

// result is what a client reads of GET /metadefender/file/{data_id}.
type mdResult struct {
	DataID      string `json:"data_id"`
	ScanResults struct {
		I        int    `json:"scan_all_result_i"`
		A        string `json:"scan_all_result_a"`
		Progress int    `json:"progress_percentage"`
		Details  map[string]struct {
			Threat string `json:"threat_found"`
		} `json:"scan_details"`
	} `json:"scan_results"`
	ProcessInfo struct {
		Result string `json:"result"`
	} `json:"process_info"`
	Metadata       map[string]string `json:"metadata"`
	ExtractedFiles struct {
		Files []struct {
			Name string `json:"display_name"`
			I    int    `json:"scan_all_result_i"`
		} `json:"files_in_archive"`
	} `json:"extracted_files"`
}

// manyKeys is metadata of n keys.
func manyKeys(n int) string {
	pairs := make([]string, n)
	for i := range pairs {
		pairs[i] = `"k` + strconv.Itoa(i) + `":"v"`
	}
	return "{" + strings.Join(pairs, ",") + "}"
}

// raw is the result as the keys it has.
func (s *mdStack) raw(t *testing.T, dataID string) map[string]json.RawMessage {
	t.Helper()
	s.polled(t, dataID)
	_, b := s.call(t, "GET", "/metadefender/file/"+dataID, "", "apikey", s.token)
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("%s: %v", b, err)
	}
	return m
}

func (s *mdStack) polled(t *testing.T, dataID string) mdResult {
	t.Helper()
	for end := time.Now().Add(60 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		status, b := s.call(t, "GET", "/metadefender/file/"+dataID, "", "apikey", s.token)
		var r mdResult
		if status != 200 || json.Unmarshal(b, &r) != nil {
			t.Fatalf("GET /metadefender/file/%s: %d %s", dataID, status, b)
		}
		if r.ScanResults.I != 255 {
			return r
		}
	}
	t.Fatalf("%s: still in progress", dataID)
	return mdResult{}
}

func startMetadefenderStack(t *testing.T) *mdStack {
	t.Helper()
	addr, socket := os.Getenv("CHITOND_TEST_VALKEY"), os.Getenv("CHITOND_TEST_CLAMD")
	if addr == "" || socket == "" {
		t.Skip("CHITOND_TEST_VALKEY or CHITOND_TEST_CLAMD is not set")
	}
	database := dbtest.Migrated(t)
	objects := mdBucket(t)
	vk := redis.NewClient(&redis.Options{Addr: addr, Password: "valkey", DB: mdValkeyDB})
	if err := vk.FlushDB(t.Context()).Err(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = vk.FlushDB(context.Background()).Err()
		_ = vk.Close()
	})
	log := slog.New(slog.NewTextHandler(t.Output(), nil))

	keyBytes := make([]byte, 32)
	_, _ = rand.Read(keyBytes)
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte("1:"+base64.StdEncoding.EncodeToString(keyBytes)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	snap := &config.Snapshot{Settings: config.Defaults()}
	snap.Settings.MetadefenderEnabled = true
	snap.Settings.AdmissionQueueLimit = 1_000_000
	var current atomic.Pointer[config.Snapshot]
	current.Store(snap)
	cfg := current.Load
	settings := func() config.Settings { return current.Load().Settings }

	// A user with a personal token, made as web would.
	name := make([]byte, 6)
	_, _ = rand.Read(name)
	admin := dbtest.Open(t, "postgres", database)
	var userID string
	if err := admin.QueryRow(t.Context(), `INSERT INTO users (id, username, display_name)
		VALUES (gen_random_uuid(), $1, $1) RETURNING id`, "u"+hex.EncodeToString(name)).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	webIdentity := identity.New(identity.Deps{Pool: dbtest.Open(t, "chitond_web", database), Valkey: vk,
		Crypt: crypt.New(keyFile), Role: config.RoleWeb, Config: cfg})
	token, _, err := webIdentity.CreatePersonalToken(t.Context(), userID, "test", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}

	qc := queue.NewClient(vk)
	front := frontdoor.New(frontdoor.Deps{
		Addresses: mdAddresses{}, Locations: storage.New(storage.Deps{Config: cfg}),
		Auth: identity.New(identity.Deps{Pool: dbtest.Open(t, "chitond_ingress", database), Valkey: vk,
			Crypt: crypt.New(keyFile), Role: config.RoleIngress, Config: cfg}),
		Queue: qc, Records: records.New(dbtest.Open(t, "chitond_ingress", database)), Store: objects,
		Config: cfg, UploadsMax: 4, Log: log,
	})
	mountMetadefender(front, settings)
	srv := httptest.NewServer(front.Handler())
	t.Cleanup(srv.Close)

	eng := engine.New(socket, 2, 150*time.Second)
	sig := worker.NewSignatures(eng)
	sigCtx, stopSig := context.WithCancel(context.Background())
	go func() { _ = sig.Run(sigCtx) }()
	t.Cleanup(stopSig)
	for end := time.Now().Add(30 * time.Second); sig.Ready() != nil; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("clamd is not ready: %v", sig.Ready())
		}
	}
	rows := records.New(dbtest.Open(t, "chitond_worker", database))
	notifier := &mdNotifier{sent: map[string]notify.Payload{}}
	// No verdict cache: a second scan of the same bytes is scanned again, as the comparison needs.
	w := worker.New(worker.Deps{Queue: qc, Store: objects, Records: rows,
		Pipeline:  pipeline.New(mdInspector{}, eng, mdNoHashes{}, worker.Parts{Store: objects}, 2, settings),
		Inspector: mdInspector{}, Engine: eng, Signatures: sig, Fetcher: mdFetcher{}, Notifier: notifier,
		Config: cfg, Log: log, Render: renderCallback(settings)})
	tasks := queue.NewServer(vk, w.Handlers(), 2, 1, time.Second, log)
	ctx, stop := context.WithCancel(context.Background())
	stopped := make(chan error, 1)
	go func() { stopped <- tasks.Run(ctx) }()
	t.Cleanup(func() {
		stop()
		if err := <-stopped; err != nil {
			t.Error(err)
		}
	})
	change := func(f func(*config.Settings)) {
		next := *current.Load()
		f(&next.Settings)
		current.Store(&next)
	}
	web := records.New(dbtest.Open(t, "chitond_web", database))
	return &mdStack{url: srv.URL, token: token, rows: rows, web: web, qc: qc, notifier: notifier, change: change}
}

// A corrected scan, a later scan of the same content and the hash lookup of a scan made before the correction are each
// Allowed for a release. The front here reads with ingress's own database role.
func TestMetadefenderCorrections(t *testing.T) {
	s := startMetadefenderStack(t)
	first := s.metadefender(t, mdEicar, "filename", "sample.txt")
	old := s.done(t, mdScanID(first))
	// A second scan of the content before the correction, which is the one the hash lookup finds afterwards.
	before := s.done(t, mdScanID(s.metadefender(t, mdEicar, "filename", "sample.txt")))
	if r := s.polled(t, first); r.ProcessInfo.Result != "Blocked" {
		t.Fatalf("before the correction: %+v", r)
	}
	if _, err := s.web.Correct(t.Context(), old.ID,
		records.Correction{Result: records.ResultClean, By: "alice", At: time.Now()}, nil); err != nil {
		t.Fatal(err)
	}
	allowed := func(what string, r mdResult) {
		t.Helper()
		if r.ProcessInfo.Result != "Allowed" || r.ScanResults.I != 0 || r.ScanResults.Details["ClamAV"].Threat != "" ||
			len(r.ExtractedFiles.Files) != 0 {
			t.Errorf("%s: %+v", what, r)
		}
	}
	lookup := func() (r mdResult) {
		t.Helper()
		status, b := s.call(t, "GET", "/metadefender/hash/"+*old.SHA256, "", "apikey", s.token)
		if status != 200 || json.Unmarshal(b, &r) != nil {
			t.Fatalf("GET /hash: %d %s", status, b)
		}
		return r
	}
	allowed("the corrected scan", s.polled(t, first))
	found := lookup()
	if found.DataID != strings.ReplaceAll(before.ID, "-", "") {
		t.Errorf("the lookup found %s", found.DataID)
	}
	allowed("the hash lookup of a scan made before", found)

	later := s.metadefender(t, mdEicar, "filename", "sample.txt")
	row := s.done(t, mdScanID(later))
	if row.Outcome == nil || *row.Outcome != "clean" || len(row.Findings) != 1 || !row.Findings[0].Corrected {
		t.Errorf("a later scan: %v %+v", deref(row.Outcome), row.Findings)
	}
	allowed("a later scan", s.polled(t, later))
}

// The same bytes through /metadefender/file and /v1/scans give the same record apart from via;
// a scan with callbackurl is called back in MetaDefender's shape; several passwords open an archive whose entries need
// the second.
func TestMetadefenderSamePipeline(t *testing.T) {
	s := startMetadefenderStack(t)

	for _, tc := range []struct {
		name, body, outcome string
		code                int
	}{
		{"infected", mdEicar, "infected", 1},
		{"clean", "an ordinary file\n", "clean", 0},
	} {
		viaMD := s.metadefender(t, tc.body, "filename", "sample.txt")
		viaAPI := s.native(t, tc.body, "sample.txt")
		md, api := s.done(t, mdScanID(viaMD)), s.done(t, viaAPI)
		if md.Via != "metadefender" || api.Via != "api" {
			t.Errorf("%s: via %q and %q", tc.name, md.Via, api.Via)
		}
		same := func(what string, a, b any) {
			if !jsonEqual(a, b) {
				t.Errorf("%s: %s differs: %v and %v", tc.name, what, deref(a), deref(b))
			}
		}
		same("outcome", md.Outcome, api.Outcome)
		same("reason", md.Reason, api.Reason)
		same("detail", md.Detail, api.Detail)
		same("mode", md.Mode, api.Mode)
		same("coverage", md.Coverage, api.Coverage)
		same("detected type", md.DetectedType, api.DetectedType)
		same("sha256", md.SHA256, api.SHA256)
		same("size", md.Size, api.Size)
		same("file name", md.FileName, api.FileName)
		same("signature version", md.SignatureVersion, api.SignatureVersion)
		same("caution", md.Caution, api.Caution)
		same("findings", md.Findings, api.Findings)
		if md.Outcome == nil || *md.Outcome != tc.outcome {
			t.Errorf("%s: outcome %v", tc.name, deref(md.Outcome))
		}

		r := s.polled(t, viaMD)
		if r.DataID != viaMD || r.ScanResults.I != tc.code || r.ScanResults.Progress != 100 {
			t.Errorf("%s: read as %+v", tc.name, r)
		}
		if tc.outcome == "infected" && (r.ScanResults.Details["ClamAV"].Threat == "" || r.ProcessInfo.Result != "Blocked") {
			t.Errorf("%s: read as %+v", tc.name, r)
		}

		// By hash: the newest scan of the content, and nothing of an MD5.
		status, b := s.call(t, "GET", "/metadefender/hash/"+strings.ToUpper(*md.SHA256), "", "apikey", s.token)
		var byHash mdResult
		if status != 200 || json.Unmarshal(b, &byHash) != nil || byHash.ScanResults.I != tc.code {
			t.Errorf("%s: GET /hash: %d %s", tc.name, status, b)
		}
		if status, _ := s.call(t, "GET", "/metadefender/hash/"+strings.Repeat("0", 32), "", "apikey", s.token); status != 404 {
			t.Errorf("%s: an MD5 is %d", tc.name, status)
		}
	}

	// A key that is not one, and a request with none, are refused in MetaDefender's shape.
	if status, b := s.call(t, "GET", "/metadefender/file/"+strings.Repeat("0", 32), "", "apikey", "csp_nope"); status != 401 ||
		!strings.Contains(string(b), `"err"`) {
		t.Errorf("a wrong key: %d %s", status, b)
	}
	if status, b := s.call(t, "POST", "/metadefender/login", "", "apikey", s.token); status != 404 ||
		!strings.Contains(string(b), "Endpoint not supported by this server") {
		t.Errorf("login: %d %s", status, b)
	}

	t.Run("callbackurl", func(t *testing.T) {
		dataID := s.metadefender(t, mdEicar, "filename", "e.com", "callbackurl", "https://receiver.test/hook")
		id := mdScanID(dataID)
		s.done(t, id)
		var p notify.Payload
		for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			var ok bool
			if p, ok = s.notifier.payload(id); ok {
				break
			}
		}
		var body mdResult
		if p.URL != "https://receiver.test/hook" || p.TokenID == "" || json.Unmarshal(p.Body, &body) != nil ||
			body.DataID != dataID || body.ScanResults.I != 1 || body.ProcessInfo.Result != "Blocked" {
			t.Errorf("the callback: %+v, body %s", p, p.Body)
		}
		if bytes.Contains(p.Body, []byte(`"scanId"`)) {
			t.Errorf("the callback is in the native shape: %s", p.Body)
		}
	})

	// What the file belongs to goes in as a header, JSON or URL-encoded, is kept with the scan, comes back in the result
	// and in the callback, and is not seen by anything else. Metadata that breaks a rule is dropped, and the file is
	// scanned all the same.
	t.Run("metadata", func(t *testing.T) {
		given := map[string]string{"repository": "example/app", "component": "web", "version": "1.4.2"}
		const asJSON = `{"repository":"example/app","component":"web","version":"1.4.2"}`
		for name, header := range map[string]string{"as JSON": asJSON, "URL-encoded": url.PathEscape(asJSON)} {
			dataID := s.metadefender(t, "an ordinary file\n", "filename", "m.txt", "metadata", header, "callbackurl", "https://receiver.test/m")
			id := mdScanID(dataID)
			row := s.done(t, id)
			if !maps.Equal(row.Metadata, given) {
				t.Errorf("%s: the row has %v", name, row.Metadata)
			}
			if r := s.polled(t, dataID); !maps.Equal(r.Metadata, given) {
				t.Errorf("%s: the result has %v", name, r.Metadata)
			}
			var p notify.Payload
			for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
				var ok bool
				if p, ok = s.notifier.payload(id); ok {
					break
				}
			}
			var body mdResult
			if json.Unmarshal(p.Body, &body) != nil || !maps.Equal(body.Metadata, given) {
				t.Errorf("%s: the callback body %s", name, p.Body)
			}
		}
		for name, header := range map[string]string{
			"a number":        `{"k":1}`,
			"a bidi override": "{\"k\":\"a\\u202eb\"}",
			"not JSON":        "not json",
			"too many keys":   manyKeys(257),
		} {
			dataID := s.metadefender(t, "an ordinary file\n", "filename", "d.txt", "metadata", header)
			row := s.done(t, mdScanID(dataID))
			if row.Outcome == nil || *row.Outcome != "clean" || row.Metadata != nil {
				t.Errorf("%s: scanned as %v with metadata %v", name, deref(row.Outcome), row.Metadata)
			}
			if _, has := s.raw(t, dataID)["metadata"]; has {
				t.Errorf("%s: the result has a metadata key", name)
			}
		}
	})

	t.Run("downloadfrom", func(t *testing.T) {
		dataID := s.metadefender(t, "", "downloadfrom", "https://artefacts.test/clean.txt", "filename", "clean.txt")
		row := s.done(t, mdScanID(dataID))
		r := s.polled(t, dataID)
		if row.Outcome == nil || *row.Outcome != "clean" || r.ScanResults.I != 0 {
			t.Errorf("fetched: %v, %+v", deref(row.Outcome), r)
		}
		if _, ok := s.notifier.payload(row.ID); ok {
			t.Errorf("a callback was sent for a scan with no callbackurl")
		}
	})

	t.Run("passwords", func(t *testing.T) {
		archive := mdArchive(
			mdEntry{Name: "a.txt", Opens: "one", Data: "an ordinary file\n"},
			mdEntry{Name: "dir/b.com", Opens: "two", Data: mdEicar})

		// Both passwords, the right one for the first entry not first: the second entry is opened with the second.
		dataID := s.metadefender(t, archive, "archivepwd", "wrong", "archivepwd2", "two", "archivepwd1", "one")
		r := s.polled(t, dataID)
		if r.ScanResults.I != 1 || len(r.ExtractedFiles.Files) != 1 || r.ExtractedFiles.Files[0].Name != "dir/b.com" {
			t.Errorf("both passwords: %+v", r)
		}
		row := s.done(t, mdScanID(dataID))
		if row.Outcome == nil || *row.Outcome != "infected" || len(row.Findings) != 1 ||
			!slices.Equal(row.Findings[0].Location, []string{"dir/b.com"}) {
			t.Errorf("both passwords: %v %+v", deref(row.Outcome), row.Findings)
		}

		// The first alone opens the first entry and not the second: no password opens it.
		dataID = s.metadefender(t, archive, "archivepwd", "one")
		r = s.polled(t, dataID)
		row = s.done(t, mdScanID(dataID))
		if r.ScanResults.I != 12 || row.Reason == nil || *row.Reason != queue.ReasonEncryptedWrongPassword {
			t.Errorf("one password: %+v, %v", r, deref(row.Reason))
		}

		// None: it is not waited for, as a scan of the API is not.
		dataID = s.metadefender(t, archive)
		r = s.polled(t, dataID)
		row = s.done(t, mdScanID(dataID))
		if r.ScanResults.I != 12 || row.Reason == nil || *row.Reason != queue.ReasonEncryptedNoPassword {
			t.Errorf("no password: %+v, %v", r, deref(row.Reason))
		}
	})

	// The emulation is served while metadefender.enabled is on, and is not there when it is off, with the setting read
	// for each request, so that a reload takes effect.
	t.Run("enabled", func(t *testing.T) {
		s.change(func(c *config.Settings) { c.MetadefenderEnabled = false })
		status, b := s.call(t, "POST", "/metadefender/file", mdEicar, "apikey", s.token)
		if status != 404 || strings.Contains(string(b), "data_id") {
			t.Errorf("switched off: %d %s", status, b)
		}
		if status, _ := s.call(t, "GET", "/v1/scans/"+mdScanID(strings.Repeat("0", 32)), "", "Authorization", "Bearer "+s.token); status != 404 {
			t.Errorf("the native API is served as it was: %d", status)
		}
		s.change(func(c *config.Settings) { c.MetadefenderEnabled = true })
		if status, b := s.call(t, "GET", "/metadefender/version", "", "apikey", s.token); status != 200 {
			t.Errorf("switched on again: %d %s", status, b)
		}
	})

	t.Run("cancel", func(t *testing.T) {
		// A completed scan cannot be cancelled: the native refusal, in MetaDefender's shape.
		dataID := s.metadefender(t, "an ordinary file\n")
		s.done(t, mdScanID(dataID))
		status, b := s.call(t, "POST", "/metadefender/file/"+dataID+"/cancel", "", "apikey", s.token)
		if status != 409 || !strings.Contains(string(b), `"err"`) {
			t.Errorf("cancel of a completed scan: %d %s", status, b)
		}
	})
}

func jsonEqual(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}

func deref(v any) any {
	b, _ := json.Marshal(v)
	return string(b)
}
