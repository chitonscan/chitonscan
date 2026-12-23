package obs

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// all is every metric in metrics.go; the test checks the registry holds no other.
var all = []prometheus.Collector{
	ScansRequested, ScansCompleted, RequestsRefused, MetadataDropped, ScanOutcomes, ScanDuration, QueueWait,
	QueueDepth, QueueOldestAge, TasksSetAside, WorkerSlots, WorkerSlotsBusy, AdmissionDeferred, PodDeletionCostWrites,
	DependencyUp, SignatureAge, CacheRequests, Callbacks, ScansLost, Placements, HeldUploads,
	BucketLifecycleOK, StorageLocationUp, CautionFlags, HashMatches, BlocklistApplyFails,
	BlocklistVersion,
}

var descPattern = regexp.MustCompile(`^Desc\{fqName: ("[^"]*"), help: ("[^"]*"), unit: "", constLabels: \{\}, variableLabels: \{([^}]*)\}\}$`)

// line is the metric's line in api/metrics.txt: name, type, labels in declared order (or -), help.
func line(t *testing.T, c prometheus.Collector) (string, string) {
	t.Helper()
	ch := make(chan *prometheus.Desc, 1)
	c.Describe(ch)
	d := <-ch
	m := descPattern.FindStringSubmatch(d.String())
	if m == nil {
		t.Fatalf("cannot read %s", d)
	}
	name, _ := strconv.Unquote(m[1])
	help, _ := strconv.Unquote(m[2])
	labels := m[3]
	if labels == "" {
		labels = "-"
	}
	var kind string
	switch c.(type) {
	case *prometheus.CounterVec:
		kind = "counter"
	case *prometheus.GaugeVec, prometheus.Gauge: // a Gauge also has the methods of a Counter, so it comes first
		kind = "gauge"
	case prometheus.Counter:
		kind = "counter"
	case *prometheus.HistogramVec:
		kind = "histogram"
	default:
		t.Fatalf("%s: unexpected type %T", name, c)
	}
	return name, strings.Join([]string{name, kind, labels, help}, " ")
}

func TestMetricsContract(t *testing.T) {
	var got, names []string
	for _, c := range all {
		name, l := line(t, c)
		names = append(names, name)
		got = append(got, l)
	}
	slices.Sort(got)

	ch := make(chan *prometheus.Desc)
	go func() { Registry.Describe(ch); close(ch) }()
	for d := range ch {
		m := descPattern.FindStringSubmatch(d.String())
		if m == nil {
			continue
		}
		name, _ := strconv.Unquote(m[1])
		if strings.HasPrefix(name, "chitond_") && !slices.Contains(names, name) {
			t.Errorf("%s is registered but not in the test's list", name)
		}
	}

	b, err := os.ReadFile("../../api/metrics.txt")
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	if !slices.Equal(got, want) {
		t.Errorf("the registry and api/metrics.txt differ; the registry has:\n%s", strings.Join(got, "\n"))
	}
}

func TestObserve(t *testing.T) {
	opError := func(op string, errno syscall.Errno) error {
		return &net.OpError{Op: op, Net: "tcp", Err: os.NewSyscallError(op, errno)}
	}
	cases := []struct {
		name  string
		start float64
		err   error
		want  float64
	}{
		{"success", 0, nil, 1},
		{"refused", 1, fmt.Errorf("get: %w", opError("dial", syscall.ECONNREFUSED)), 0},
		{"reset", 1, fmt.Errorf("get: %w", opError("read", syscall.ECONNRESET)), 0},
		{"broken pipe", 1, fmt.Errorf("put: %w", opError("write", syscall.EPIPE)), 0},
		{"no such host", 1, fmt.Errorf("get: %w", &net.DNSError{Err: "no such host", Name: "valkey", IsNotFound: true}), 0},
		{"deadline", 1, fmt.Errorf("get: %w", context.DeadlineExceeded), 0},
		{"i/o timeout", 1, fmt.Errorf("read: %w", os.ErrDeadlineExceeded), 0},
		{"not found", 1, errors.New("not found"), 1},
		{"cancelled", 1, context.Canceled, 1},
		{"cancelled dial", 1, &net.OpError{Op: "dial", Net: "tcp", Err: fmt.Errorf("dial: %w", context.Canceled)}, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			DependencyUp.WithLabelValues("s3").Set(c.start)
			Observe("s3", c.err)
			if got := testutil.ToFloat64(DependencyUp.WithLabelValues("s3")); got != c.want {
				t.Errorf("dependency_up = %v, want %v", got, c.want)
			}
		})
	}
}
