package config

import (
	"context"
	"encoding/json"
	"log/slog"
	"slices"
	"testing"
)

type fixed struct{ settings *string }

func (f fixed) Load(context.Context, Role) (Raw, error) {
	return Raw{Settings: json.RawMessage(*f.settings)}, nil
}

// Pinned restart settings are used in every snapshot, and a stored value that differs shows as pending.
func TestPin(t *testing.T) {
	started := Defaults()
	started.ArchiveDepth = 5
	values, err := RestartValues(started)
	if err != nil {
		t.Fatal(err)
	}
	stored := `{"archive.depth": 9, "audit.retention_days": 40}`
	r := NewReloader(RoleWorker, &Deployment{}, fixed{&stored}, nil, slog.New(slog.DiscardHandler))
	if err := r.Pin(values); err != nil {
		t.Fatal(err)
	}
	if err := r.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	check := func(when string, days int, pending []string) {
		t.Helper()
		s := r.Current()
		if s.Settings.ArchiveDepth != 5 || s.Settings.AuditRetentionDays != days {
			t.Errorf("%s: depth %d, retention %d", when, s.Settings.ArchiveDepth, s.Settings.AuditRetentionDays)
		}
		if !slices.Equal(s.Pending, pending) || !slices.Equal(r.Status().Pending, pending) {
			t.Errorf("%s: pending %v, in status %v, want %v", when, s.Pending, r.Status().Pending, pending)
		}
	}
	check("at start", 40, []string{"archive.depth"})
	stored = `{"archive.depth": 9, "audit.retention_days": 50}`
	r.reload(t.Context())
	check("after a reload", 50, []string{"archive.depth"})
	stored = `{"archive.depth": 5}`
	r.reload(t.Context())
	check("when the stored value matches", 30, nil)

	for name, bad := range map[string]string{"not an object": `[1]`, "a key missing": `{}`} {
		if err := r.Pin([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
