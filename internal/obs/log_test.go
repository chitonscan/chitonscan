package obs

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

func TestRedaction(t *testing.T) {
	const value = "s3cr3t-value"
	s := Secret(value)
	cases := map[string]func(*slog.Logger){
		"direct":       func(l *slog.Logger) { l.Info("m", "token", s) },
		"slog.Any":     func(l *slog.Logger) { l.Info("m", slog.Any("token", s)) },
		"group":        func(l *slog.Logger) { l.Info("m", slog.Group("g", "token", s)) },
		"with":         func(l *slog.Logger) { l.With("token", s).Info("m") },
		"struct field": func(l *slog.Logger) { l.Info("m", slog.Any("v", struct{ Token Secret }{s})) },
		"pointer":      func(l *slog.Logger) { l.Info("m", slog.Any("v", &struct{ Token Secret }{s})) },
		"map":          func(l *slog.Logger) { l.Info("m", slog.Any("v", map[string]Secret{"token": s})) },
		"fmt":          func(l *slog.Logger) { l.Info(fmt.Sprintf("token %v %s", s, s)) },
		"error":        func(l *slog.Logger) { l.Info("m", "err", fmt.Errorf("fetching %v: refused", s)) },
	}
	for name, logIt := range cases {
		t.Run(name, func(t *testing.T) {
			var buf bytes.Buffer
			logIt(newLogger(&buf, "worker", "pod-1", "info"))
			if strings.Contains(buf.String(), value) {
				t.Errorf("the secret is in the output: %s", buf.String())
			}
			if !strings.Contains(buf.String(), "[redacted]") {
				t.Errorf("no [redacted] in the output: %s", buf.String())
			}
		})
	}
}

func TestLoggerFields(t *testing.T) {
	var buf bytes.Buffer
	l := newLogger(&buf, "ingress", "pod-1", "warn")
	l.Info("dropped")
	l.Warn("kept")
	var line map[string]any
	if err := json.Unmarshal(buf.Bytes(), &line); err != nil {
		t.Fatalf("want one JSON line, got %q: %v", buf.String(), err)
	}
	for k, want := range map[string]any{"level": "WARN", "msg": "kept", "role": "ingress", "pod": "pod-1"} {
		if line[k] != want {
			t.Errorf("%s = %v, want %v", k, line[k], want)
		}
	}
	if _, ok := line["time"]; !ok {
		t.Error("no time")
	}
}
