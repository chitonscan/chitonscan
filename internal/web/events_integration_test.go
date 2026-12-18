//go:build integration

package web

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/identity"
	"github.com/chitonscan/chitonscan/internal/queue"
)

// stream is an open GET /ui/api/events.
type stream struct {
	lines  chan string
	closed chan struct{}
	cancel context.CancelFunc
}

// open connects as the actor to a real server, with the hub running, and waits for the stream to open.
func (h *harness) open(a who) *stream {
	h.t.Helper()
	ts := httptest.NewServer(h.srv.Handler())
	h.t.Cleanup(ts.Close)
	ctx, cancel := context.WithCancel(h.t.Context())
	h.t.Cleanup(cancel)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/ui/api/events", nil)
	if err != nil {
		h.t.Fatal(err)
	}
	req.AddCookie(&http.Cookie{Name: identity.CookieName, Value: a.cookie}) //nolint:gosec // a request cookie
	resp, err := http.DefaultClient.Do(req)                                 //nolint:bodyclose // closed by the goroutine below, when the stream ends
	if err != nil {
		h.t.Fatal(err)
	}
	s := &stream{lines: make(chan string, 100), closed: make(chan struct{}), cancel: cancel}
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "text/event-stream" {
		h.t.Fatalf("%d %v", resp.StatusCode, resp.Header)
	}
	go func() {
		defer close(s.closed)
		defer func() { _ = resp.Body.Close() }()
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			if strings.HasPrefix(sc.Text(), "data: ") {
				s.lines <- strings.TrimPrefix(sc.Text(), "data: ")
			}
		}
	}()
	return s
}

// next is the next event, or fails when there is none within wait.
func (s *stream) next(t *testing.T, wait time.Duration) (queue.Event, bool) {
	t.Helper()
	select {
	case l := <-s.lines:
		var e queue.Event
		if err := json.Unmarshal([]byte(l), &e); err != nil {
			t.Fatalf("%q: %v", l, err)
		}
		return e, true
	case <-time.After(wait):
		return queue.Event{}, false
	}
}

func (h *harness) subscribe() {
	h.t.Helper()
	ctx, cancel := context.WithCancel(h.t.Context())
	done := make(chan struct{})
	go func() { defer close(done); _ = h.srv.Subscribe(ctx) }()
	h.t.Cleanup(func() { cancel(); <-done })
	// A message published now is heard once the subscription is up; wait for it with a probe on a channel nobody reads.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if n, err := h.vk.PubSubNumPat(ctx).Result(); err == nil && n > 0 {
			time.Sleep(100 * time.Millisecond)
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	h.t.Fatal("the subscription did not start")
}

// A stream carries the events of the user's own scans and of the groups where they may view, and no one else's; a user
// who is removed from a group has the stream closed so that the browser reconnects with the new set.
func TestEventStream(t *testing.T) {
	h := newHarness(t)
	h.srv.keepalive = 100 * time.Millisecond
	h.subscribe()
	me, other := h.as(), h.as()
	mine, foreign := h.group(), h.group()
	h.member(me.id, mine, "view")
	s := h.open(me)

	publish := func(user, group, scan, typ string) {
		h.queue.Publish(t.Context(), user, &queue.Job{Group: group}, queue.Event{Type: typ, ScanID: scan})
	}
	publish(me.id, "", "own", queue.EventCompleted)
	publish(other.id, mine, "ingroup", queue.EventCompleted)
	publish(other.id, foreign, "elsewhere", queue.EventCompleted)
	publish(other.id, "", "theirs", queue.EventPasswordRequired)
	publish(me.id, mine, "both", queue.EventHeld)

	var got []string
	for {
		e, ok := s.next(t, 2*time.Second)
		if !ok {
			break
		}
		got = append(got, e.Type+" "+e.ScanID)
		if len(got) == 3 {
			if _, ok := s.next(t, 300*time.Millisecond); ok {
				t.Error("an event for a scan that is not the user's, or twice")
			}
			break
		}
	}
	want := map[string]bool{"completed own": true, "completed ingroup": true, "held both": true}
	if len(got) != 3 {
		t.Fatalf("heard %v", got)
	}
	for _, g := range got {
		if !want[g] {
			t.Errorf("heard %q", g)
		}
	}
	// A scan of a group that the user then leaves ends the stream, after the next re-read.
	h.sql(fmt.Sprintf("DELETE FROM memberships WHERE user_id = '%s'", me.id))
	select {
	case <-s.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the stream stayed open after the user left the group")
	}
	// The new connection does not have the group's events.
	s2 := h.open(me)
	publish(other.id, mine, "late", queue.EventCompleted)
	publish(me.id, "", "own2", queue.EventCompleted)
	if e, ok := s2.next(t, 2*time.Second); !ok || e.ScanID != "own2" {
		t.Errorf("after leaving: %+v %v", e, ok)
	}
}

// A stream ends at its next keepalive once its session is no longer valid, however long it was opened for.
func TestEventStreamEndsWithItsSession(t *testing.T) {
	h := newHarness(t)
	h.srv.keepalive = 100 * time.Millisecond
	me := h.as()
	s := h.open(me)
	h.sql(fmt.Sprintf("UPDATE sessions SET revoked_at = now() WHERE user_id = '%s'", me.id))
	select {
	case <-s.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the stream stayed open after its session was revoked")
	}
}

// An open stream does not keep its session alive: its checks do not write last_seen, so a stream left open with no
// other requests ends once the session has been idle for auth.session_idle.
func TestEventStreamDoesNotKeepASessionAlive(t *testing.T) {
	h := newHarness(t)
	h.srv.keepalive = 100 * time.Millisecond
	h.snap.Settings.AuthSessionIdle = config.Duration(90 * time.Second)
	me := h.as()
	s := h.open(me)
	h.sql(fmt.Sprintf("UPDATE sessions SET last_seen = now() - interval '80 seconds' WHERE user_id = '%s'", me.id))
	// Many checks later the session is as idle as it was, and the stream is open.
	select {
	case <-s.closed:
		t.Fatal("the stream ended before the session was idle")
	case <-time.After(time.Second):
	}
	if n := h.count(fmt.Sprintf("SELECT count(*) FROM sessions WHERE user_id = '%s' AND last_seen < now() - interval '75 seconds'",
		me.id)); n != 1 {
		t.Fatal("the stream's checks wrote last_seen")
	}
	// Idle past the limit, with no other request, the stream ends.
	h.sql(fmt.Sprintf("UPDATE sessions SET last_seen = now() - interval '100 seconds' WHERE user_id = '%s'", me.id))
	select {
	case <-s.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the stream stayed open past session_idle")
	}
}

// A stream left open with nothing else happening ends when the session's idle time is up.
func TestEventStreamEndsWhenIdle(t *testing.T) {
	h := newHarness(t)
	h.srv.keepalive = 100 * time.Millisecond
	h.snap.Settings.AuthSessionIdle = config.Duration(time.Second)
	me := h.as()
	s := h.open(me)
	select {
	case <-s.closed:
	case <-time.After(10 * time.Second):
		t.Fatal("the stream stayed open past session_idle")
	}
}

// A stream needs a session; and a stream ends when the server stops.
func TestEventStreamNeedsASession(t *testing.T) {
	h := newHarness(t)
	if a := h.do(nil, "GET", "/ui/api/events", nil); a.status != http.StatusUnauthorized {
		t.Errorf("%d", a.status)
	}
	me := h.as()
	s := h.open(me)
	close(h.srv.stopping)
	select {
	case <-s.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the stream outlived the server")
	}
	if h.srv.Ready() == nil {
		t.Error("a stopping server is ready")
	}
}

// An event for a channel that is not one of ours, or with a payload that is not an event, is dropped.
func TestEventsIgnoreJunk(t *testing.T) {
	h := newHarness(t)
	h.subscribe()
	me := h.as()
	s := h.open(me)
	for _, c := range []struct{ channel, payload string }{
		{"chiton:ev:user:" + me.id, "not json"},
		{"chiton:ev:user:" + me.id, `{"type":"completed"}`},
		{"chiton:ev:other:" + me.id, `{"type":"completed","scanId":"x"}`},
		{"chiton:ev:user:", `{"type":"completed","scanId":"x"}`},
	} {
		if err := h.vk.Publish(t.Context(), c.channel, c.payload).Err(); err != nil {
			t.Fatal(err)
		}
	}
	if e, ok := s.next(t, 500*time.Millisecond); ok {
		t.Errorf("heard %+v", e)
	}
	if err := h.vk.Publish(t.Context(), "chiton:ev:user:"+me.id, `{"type":"completed","scanId":"ok"}`).Err(); err != nil {
		t.Fatal(err)
	}
	if e, ok := s.next(t, 2*time.Second); !ok || e.ScanID != "ok" {
		t.Errorf("%+v %v", e, ok)
	}
}

// The status page: the queue and the workers as they are, the signature versions derived from the workers, and the
// pods' /status read with the cluster issuer's CA, and not through the address guard that refuses cluster addresses.
func TestOps(t *testing.T) {
	// A pod's status on a server whose certificate comes from a CA the system does not trust, on a loopback address
	// that netguard would refuse.
	calls := 0
	pod := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		_, _ = w.Write([]byte(`{"ready":true,"slots":4}`))
	}))
	defer pod.Close()
	roots := x509.NewCertPool()
	roots.AddCert(pod.Certificate())
	trusting := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}}

	var clock time.Time
	h := newHarness(t, func(h *harness) {
		h.dep.Web.WorkerStatusURL = pod.URL + "/status"
		h.dep.Web.IngressStatusURL = "http://127.0.0.1:1/status" // nothing there
	})
	clock = time.Now()
	h.srv.Now = func() time.Time { return clock }
	h.srv.status = newStatusReader(trusting, h.dep, func() time.Time { return clock })
	boss := h.admin()

	var q OpsQueue
	h.do(&boss, "GET", "/ui/api/ops/queue", nil).into(t, &q)
	if len(q.Queues) != 7 || q.Queues[0].Queue != "callback" {
		t.Errorf("queues %+v", q.Queues)
	}
	if !q.Ingress.Configured || q.Ingress.Reachable == nil || *q.Ingress.Reachable || q.Ingress.Error == nil {
		t.Errorf("an ingress that is down: %+v", q.Ingress)
	}
	h.reserve("s1", "o")
	if err := h.queue.SetPhase(t.Context(), "s1", queue.PhaseChange{From: queue.PhaseReserved, To: queue.PhaseActive,
		Set: queue.Job{Stage: queue.StagePrepare, Task: queue.KindPrepare}}); err != nil {
		t.Fatal(err)
	}
	if err := h.queue.Enqueue(t.Context(), queue.Task{Kind: queue.KindPrepare, ScanID: "s1"}); err != nil {
		t.Fatal(err)
	}
	h.do(&boss, "GET", "/ui/api/ops/queue", nil).into(t, &q)
	for _, f := range q.Queues {
		if f.Queue == "prepare" && f.Pending != 1 {
			t.Errorf("prepare %+v", f)
		}
	}

	loaded := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	for _, b := range []queue.Heartbeat{
		{Pod: "w-2", Slots: 4, Busy: 1, SignatureVersion: "daily-2", Profile: "p", LoadedAt: loaded},
		{Pod: "w-1", Slots: 4, Busy: 0, SignatureVersion: "daily-2", Profile: "p", LoadedAt: loaded.Add(-time.Hour)},
		{Pod: "w-3", Slots: 2, Busy: 2, SignatureVersion: "daily-1", Profile: "p", LoadedAt: loaded.Add(-2 * time.Hour)},
	} {
		if err := h.queue.WriteHeartbeat(t.Context(), b); err != nil {
			t.Fatal(err)
		}
	}
	var w OpsWorkers
	h.do(&boss, "GET", "/ui/api/ops/workers", nil).into(t, &w)
	if len(w.Workers) < 3 || !w.Sample.Configured || w.Sample.Reachable == nil || !*w.Sample.Reachable ||
		w.Sample.Status == nil || (*w.Sample.Status)["slots"] != float64(4) {
		t.Errorf("workers %+v", w)
	}
	var versions []SignatureVersion
	h.do(&boss, "GET", "/ui/api/ops/signatures", nil).into(t, &versions)
	byVersion := map[string]SignatureVersion{}
	for _, v := range versions {
		byVersion[v.Version] = v
	}
	if byVersion["daily-2"].Pods < 2 || byVersion["daily-1"].Pods < 1 ||
		byVersion["daily-2"].OldestLoadedAt.After(loaded.Add(-time.Hour)) {
		t.Errorf("versions %+v", versions)
	}
	// Reads are cached for five seconds, and read again after.
	before := calls
	h.do(&boss, "GET", "/ui/api/ops/workers", nil)
	if calls != before {
		t.Errorf("the status was read again within the cache time (%d)", calls-before)
	}
	clock = clock.Add(6 * time.Second)
	h.do(&boss, "GET", "/ui/api/ops/workers", nil)
	if calls != before+1 {
		t.Errorf("the status was not read again after the cache time (%d)", calls-before)
	}
}

// A status that is not configured is shown so; a status read with a client that does not trust the pod's CA is not
// reachable, which shows that the CA is what the read relies on.
func TestOpsWithoutTheCAOrURL(t *testing.T) {
	pod := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{}`)) }))
	defer pod.Close()
	h := newHarness(t, func(h *harness) { h.dep.Web.WorkerStatusURL = pod.URL })
	h.srv.status = newStatusReader(&http.Client{}, h.dep, time.Now) // the system roots only
	boss := h.admin()
	var w OpsWorkers
	h.do(&boss, "GET", "/ui/api/ops/workers", nil).into(t, &w)
	if !w.Sample.Configured || *w.Sample.Reachable || w.Sample.Error == nil {
		t.Errorf("without the CA: %+v", w.Sample)
	}
	var q OpsQueue
	h.do(&boss, "GET", "/ui/api/ops/queue", nil).into(t, &q)
	if q.Ingress.Configured || q.Ingress.Reachable != nil {
		t.Errorf("an unset URL: %+v", q.Ingress)
	}
}
