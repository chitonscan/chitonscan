package notify

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

type recorder struct {
	mu     sync.Mutex
	status []int // status to answer with, per request; the last repeats
	got    []*http.Request
	bodies []string
	slow   time.Duration
}

func (r *recorder) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	n := len(r.got)
	r.got = append(r.got, req)
	b, _ := io.ReadAll(req.Body)
	r.bodies = append(r.bodies, string(b))
	st := r.status[min(n, len(r.status)-1)]
	slow := r.slow
	r.mu.Unlock()
	time.Sleep(slow)
	w.WriteHeader(st)
}

func setup(t *testing.T, status ...int) (*HTTP, *recorder, string, *[]time.Duration) {
	rec := &recorder{status: status}
	srv := httptest.NewServer(rec)
	t.Cleanup(srv.Close)
	h := NewHTTP(nil, 4, 30*time.Second)
	var sleeps []time.Duration
	h.Sleep = func(_ context.Context, d time.Duration) error { sleeps = append(sleeps, d); return nil }
	return h, rec, srv.URL + "/result", &sleeps
}

// Wire formats: callback delivery.
func TestDeliverySucceedsOn2xx(t *testing.T) {
	for _, code := range []int{200, 201, 204} {
		h, rec, url, sleeps := setup(t, code)
		d, err := h.Deliver(context.Background(), url, "tok", []byte(`{"format":"entrepot"}`))
		if err != nil || d.Result != Delivered || d.Attempts != 1 || d.Status != code || len(*sleeps) != 0 {
			t.Fatalf("%d: %+v %v", code, d, err)
		}
		r := rec.got[0]
		if r.Method != "POST" || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "Bearer tok" || r.Header.Get("User-Agent") != "ChitonScan" || rec.bodies[0] != `{"format":"entrepot"}` {
			t.Fatalf("request: %v %q", r.Header, rec.bodies[0])
		}
	}
}

func TestDeliveryStopsOn4xx(t *testing.T) {
	for _, code := range []int{400, 401, 404, 410} {
		h, rec, url, _ := setup(t, code)
		d, err := h.Deliver(context.Background(), url, "tok", []byte("{}"))
		if err != nil || d.Result != Rejected || d.Attempts != 1 || d.Status != code || len(rec.got) != 1 {
			t.Fatalf("%d: %+v %v", code, d, err)
		}
	}
}

func TestDeliveryRetries5xx(t *testing.T) {
	h, rec, url, sleeps := setup(t, 503)
	d, err := h.Deliver(context.Background(), url, "tok", []byte("{}"))
	if err != nil || d.Result != Failed || d.Attempts != 4 || d.Status != 503 || len(rec.got) != 4 {
		t.Fatalf("%+v %v", d, err)
	}
	if fmt.Sprint(*sleeps) != fmt.Sprint([]time.Duration{time.Second, 2 * time.Second, 4 * time.Second}) {
		t.Fatalf("waits = %v", *sleeps)
	}
	// A later attempt that succeeds ends it.
	h, rec, url, _ = setup(t, 500, 502, 200)
	if d, _ = h.Deliver(context.Background(), url, "tok", []byte("{}")); d.Result != Delivered || d.Attempts != 3 {
		t.Fatalf("%+v", d)
	}
	// A 4xx after a 5xx stops it.
	h, _, url, _ = setup(t, 500, 403)
	if d, _ = h.Deliver(context.Background(), url, "tok", []byte("{}")); d.Result != Rejected || d.Attempts != 2 {
		t.Fatalf("%+v", d)
	}
}

func TestDeliveryRetriesTimeoutsAndRefusals(t *testing.T) {
	rec := &recorder{status: []int{200}, slow: 300 * time.Millisecond}
	srv := httptest.NewServer(rec)
	defer srv.Close()
	h := NewHTTP(nil, 4, 50*time.Millisecond)
	h.Sleep = func(context.Context, time.Duration) error { return nil }
	d, err := h.Deliver(context.Background(), srv.URL, "tok", []byte("{}"))
	if err != nil || d.Result != Failed || d.Attempts != 4 || d.Status != 0 {
		t.Fatalf("timeout: %+v %v", d, err)
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	d, err = h.Deliver(context.Background(), "http://"+addr, "tok", []byte("{}"))
	if err != nil || d.Result != Failed || d.Attempts != 4 {
		t.Fatalf("refused: %+v %v", d, err)
	}
}

func TestDeliveryDeniedNetworkAndCancel(t *testing.T) {
	_, loop, _ := net.ParseCIDR("127.0.0.0/8")
	rec := &recorder{status: []int{200}}
	srv := httptest.NewServer(rec)
	defer srv.Close()
	h := NewHTTP([]*net.IPNet{loop}, 2, time.Second)
	h.Sleep = func(context.Context, time.Duration) error { return nil }
	if d, _ := h.Deliver(context.Background(), srv.URL, "tok", []byte("{}")); d.Result != Failed || len(rec.got) != 0 {
		t.Fatalf("a denied address was contacted: %+v", d)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	h2, _, url, _ := setup(t, 200)
	if _, err := h2.Deliver(ctx, url, "tok", []byte("{}")); err == nil {
		t.Fatal("a cancelled context must return an error")
	}
}
