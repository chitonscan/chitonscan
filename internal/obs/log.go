// Package obs is the service's observability: the logger, every metric, and the health server on :9090.
package obs

import (
	"io"
	"log/slog"
	"os"
)

// NewLogger returns the JSON logger on standard output, at level (debug, info, warn or error, checked by config), with
// role and pod on every line.
func NewLogger(role, pod, level string) *slog.Logger {
	return newLogger(os.Stdout, role, pod, level)
}

func newLogger(w io.Writer, role, pod, level string) *slog.Logger {
	var l slog.Level
	_ = l.UnmarshalText([]byte(level)) // config has checked the level; the zero value is info
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: l})).With("role", role, "pod", pod)
}

// Secret holds a value that must never be logged: a URL, token, credential, password, file content or cookie value.
// It is redacted by slog, encoding/json and fmt; code that needs the value converts it with string(s).
type Secret string

// LogValue redacts the value for slog.
func (Secret) LogValue() slog.Value { return slog.StringValue("[redacted]") }

// MarshalJSON redacts the value for encoding/json.
func (Secret) MarshalJSON() ([]byte, error) { return []byte(`"[redacted]"`), nil }

// String redacts the value for fmt.
func (Secret) String() string { return "[redacted]" }
