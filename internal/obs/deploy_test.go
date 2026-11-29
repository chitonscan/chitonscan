package obs

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

// declared is every metric name a process can export, as the registry declares them.
func declared(t *testing.T) map[string]bool {
	t.Helper()
	names := map[string]bool{}
	fq := regexp.MustCompile(`fqName: "([^"]+)"`)
	for _, role := range []string{"ingress", "worker"} {
		m := New(Options{Role: role, Cache: true})
		m.SetValkeyMemoryRatio(0.1)
		ch := make(chan *prometheus.Desc, 1000)
		m.Registry.Describe(ch)
		close(ch)
		for d := range ch {
			if sub := fq.FindStringSubmatch(d.String()); sub != nil {
				names[sub[1]] = true
			}
		}
	}
	return names
}

// The metric names are published in api/metrics.txt, which the deployment (kept in its own repository) checks its
// alert rules against, so renaming a metric without updating the file fails here, and a rule that names a metric
// the file lacks fails there. Run with UPDATE_METRICS=1 to rewrite the file.
func TestPublishedMetricNames(t *testing.T) {
	have := declared(t)
	if !have["chitond_jobs_finished_total"] || !have["chitond_admissions_total"] {
		t.Fatalf("the registry's names were not read: %d found", len(have))
	}
	var names []string
	for n := range have {
		names = append(names, n)
	}
	sort.Strings(names)
	want := strings.Join(names, "\n") + "\n"
	const file = "../../api/metrics.txt"
	if os.Getenv("UPDATE_METRICS") != "" {
		if err := os.WriteFile(file, []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(file)
	if err != nil || string(got) != want {
		t.Fatalf("api/metrics.txt is not the registry's names (run the test with UPDATE_METRICS=1): %v", err)
	}
}
