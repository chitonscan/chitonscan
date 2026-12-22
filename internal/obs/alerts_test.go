package obs

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The alert rules in deploy/alerts are text; these tests read them as text, so that no YAML or PromQL library is needed.
// promtool checks the rules' syntax and runs their cases in CI.

var (
	metricRef = regexp.MustCompile(`chitond_[a-z_]+`)
	selector  = regexp.MustCompile(`(chitond_[a-z_]+)\{([^}]*)\}`)
	labelName = regexp.MustCompile(`([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:=~|!~|!=|=)`)
	alertName = regexp.MustCompile(`(?m)^\s*-?\s*alert:\s*(\S+)\s*$`)
	testsName = regexp.MustCompile(`(?m)^\s*alertname:\s*(\S+)\s*$`)
)

// withoutComments is the text of a file of deploy/alerts without its comment lines.
func withoutComments(t *testing.T, name string) string {
	t.Helper()
	dir, err := os.OpenRoot("../../deploy/alerts")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dir.Close() })
	b, err := dir.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	var keep []string
	for _, l := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(strings.TrimSpace(l), "#") {
			keep = append(keep, l)
		}
	}
	return strings.Join(keep, "\n")
}

// declared is the labels of each metric in api/metrics.txt, by name.
func declared(t *testing.T) map[string][]string {
	t.Helper()
	b, err := os.ReadFile("../../api/metrics.txt")
	if err != nil {
		t.Fatal(err)
	}
	m := map[string][]string{}
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		f := strings.Fields(l)
		if len(f) < 3 {
			t.Fatalf("cannot read %q", l)
		}
		m[f[0]] = nil
		if f[2] != "-" {
			m[f[0]] = strings.Split(f[2], ",")
		}
	}
	return m
}

// base is a metric's registered name: a histogram's series end in _bucket, _sum or _count.
func base(name string, m map[string][]string) (string, bool) {
	if _, ok := m[name]; ok {
		return name, true
	}
	for _, s := range []string{"_bucket", "_sum", "_count"} {
		if b, ok := strings.CutSuffix(name, s); ok {
			if _, ok := m[b]; ok {
				return b, true
			}
		}
	}
	return name, false
}

func TestAlertsNameOnlyRegisteredMetrics(t *testing.T) {
	m := declared(t)
	for _, f := range []string{"rules.yaml", "rules_test.yaml"} {
		text := withoutComments(t, f)
		refs := metricRef.FindAllString(text, -1)
		if len(refs) == 0 {
			t.Errorf("%s names no chitond_ metric", f)
		}
		for _, r := range refs {
			if _, ok := base(r, m); !ok {
				t.Errorf("%s names %s, which api/metrics.txt does not have", f, r)
			}
		}
		for _, s := range selector.FindAllStringSubmatch(text, -1) {
			b, _ := base(s[1], m)
			for _, l := range labelName.FindAllStringSubmatch(s[2], -1) {
				// instance and job are added by the scrape, not by the metric.
				if l[1] == "le" || l[1] == "instance" || l[1] == "job" || slices.Contains(m[b], l[1]) {
					continue
				}
				t.Errorf("%s selects %s by %q, which is not one of its labels %v", f, s[1], l[1], m[b])
			}
		}
	}
}

func TestEveryAlertHasATestCase(t *testing.T) {
	rules := alertName.FindAllStringSubmatch(withoutComments(t, "rules.yaml"), -1)
	if len(rules) == 0 {
		t.Fatal("rules.yaml has no alert")
	}
	tested := map[string]bool{}
	for _, a := range testsName.FindAllStringSubmatch(withoutComments(t, "rules_test.yaml"), -1) {
		tested[a[1]] = true
	}
	for _, r := range rules {
		if !tested[r[1]] {
			t.Errorf("rules.yaml has %s and rules_test.yaml has no case for it", r[1])
		}
	}
}
