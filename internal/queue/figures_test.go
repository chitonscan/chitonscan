package queue

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

func TestDemand(t *testing.T) {
	for _, tc := range []struct {
		waiting, running, slots, want int
	}{
		{0, 0, 2, 0},
		{1, 0, 2, 1},
		{0, 2, 2, 1},
		{1, 2, 2, 2}, // three tasks need a second worker of two slots
		{8, 4, 4, 3},
		{12, 4, 2, 8},
		{5, 0, 0, 5}, // no slots configured: counted as one
	} {
		got := Backlog{Waiting: tc.waiting, Running: tc.running}.Demand(tc.slots)
		if got != tc.want {
			t.Errorf("%d waiting + %d running over %d slots: demand %d, want %d",
				tc.waiting, tc.running, tc.slots, got, tc.want)
		}
	}
}

// fakeRates is the counters, in memory.
type fakeRates struct {
	counts   map[string]int64
	keep     map[string]time.Duration
	failAdd  error
	failSum  error
	readKeys []string
}

func newFakeRates() *fakeRates {
	return &fakeRates{counts: map[string]int64{}, keep: map[string]time.Duration{}}
}

func (f *fakeRates) add(_ context.Context, key string, n int64, keep time.Duration) error {
	if f.failAdd != nil {
		return f.failAdd
	}
	f.counts[key] += n
	f.keep[key] = keep
	return nil
}

func (f *fakeRates) sum(_ context.Context, keys []string) (int64, error) {
	f.readKeys = keys
	if f.failSum != nil {
		return 0, f.failSum
	}
	var total int64
	for _, k := range keys {
		total += f.counts[k]
	}
	return total, nil
}

func testRate(f *fakeRates, at time.Time) *Rate {
	return newRate(f, slog.New(slog.NewTextHandler(io.Discard, nil)), func() time.Time { return at })
}

func TestRateCountsEveryRequest(t *testing.T) {
	f := newFakeRates()
	at := time.Unix(1_000_000, 0)
	r := testRate(f, at)
	// The handler refuses the request; it is counted all the same, and before the handler runs.
	var seen int64
	h := r.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		seen = r.n.Load()
		http.Error(w, "no", http.StatusUnauthorized)
	}))
	for range 3 {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v1/x", nil))
	}
	if seen != 3 {
		t.Errorf("the handler saw a count of %d on the third request, want 3", seen)
	}
	r.flush(t.Context())
	key := rateKey(at.Unix() - 1)
	if f.counts[key] != 3 || f.keep[key] != 30*time.Second {
		t.Errorf("%s holds %d for %v, want 3 for 30s", key, f.counts[key], f.keep[key])
	}
	r.flush(t.Context())
	if f.counts[key] != 3 {
		t.Errorf("the second write added to %s again: %d", key, f.counts[key])
	}
}

func TestRateDropsACountItCannotWrite(t *testing.T) {
	f := newFakeRates()
	r := testRate(f, time.Unix(1_000_000, 0))
	r.Count()
	r.Count()
	f.failAdd = errors.New("valkey is down")
	r.flush(t.Context())
	f.failAdd = nil
	r.flush(t.Context())
	for k, n := range f.counts {
		if n != 0 {
			t.Errorf("%s holds %d: the dropped count came back", k, n)
		}
	}
}

func TestRatePerSecond(t *testing.T) {
	f := newFakeRates()
	at := time.Unix(1_000_000, 0)
	r := testRate(f, at)
	now := at.Unix()
	f.counts[rateKey(now)] = 1000   // the current second is not complete
	f.counts[rateKey(now-1)] = 100  // the last complete second
	f.counts[rateKey(now-10)] = 50  // the tenth
	f.counts[rateKey(now-11)] = 999 // too old
	got, err := r.PerSecond(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if got != 15 {
		t.Errorf("requestsPerSecond %v, want (100+50)/10 = 15", got)
	}
	if len(f.readKeys) != 10 || f.readKeys[0] != rateKey(now-10) || f.readKeys[9] != rateKey(now-1) {
		t.Errorf("read %v, want the ten seconds before %d", f.readKeys, now)
	}

	f.failSum = errors.New("valkey is down")
	if _, err := r.PerSecond(t.Context()); err == nil {
		t.Error("a failed read gave a figure")
	}
}

func TestRateKeyIsInTheServiceNamespace(t *testing.T) {
	if got, want := rateKey(42), "chiton:rps:"+strconv.Itoa(42); got != want {
		t.Errorf("key %q, want %q", got, want)
	}
}
