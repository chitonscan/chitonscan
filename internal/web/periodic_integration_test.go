//go:build integration

package web

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/chitonscan/chitonscan/internal/db"
)

// Start makes the default administrator, once, and takes the provider's memberships that the map no longer gives, as
// the system.
func TestStart(t *testing.T) {
	h := newHarness(t)
	g := h.group()
	u := h.user()
	h.member(u, g, "view")
	h.sql(fmt.Sprintf("UPDATE memberships SET source = 'oidc' WHERE user_id = '%s'", u))
	file := filepath.Join(t.TempDir(), "admin")
	if err := os.WriteFile(file, []byte("a-first-long-password\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.srv.Start(t.Context(), file); err != nil {
		t.Fatal(err)
	}
	if n := h.count("SELECT count(*) FROM memberships WHERE source = 'oidc'"); n != 0 {
		t.Errorf("%d provider memberships left with no map", n)
	}
	if n := h.count("SELECT count(*) FROM audit_log WHERE action = 'membership.remove' AND actor_name = 'system' AND detail->>'reason' = 'unmapped'"); n != 1 {
		t.Errorf("%d system rows", n)
	}
	// There were users already (the one above), so the default administrator was not made.
	if n := h.count("SELECT count(*) FROM users WHERE username = 'admin'"); n != 0 {
		t.Errorf("%d administrators made in a system with users", n)
	}
	// A pod that starts again does the same, and finds nothing to do.
	if err := h.srv.Start(t.Context(), file); err != nil {
		t.Fatal(err)
	}
	// A password file that is missing is refused when the system is empty.
	empty := newHarness(t)
	if err := empty.srv.Start(t.Context(), filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("no error for a missing administrator password file")
	}
	if err := empty.srv.Start(t.Context(), file); err != nil {
		t.Fatal(err)
	}
	if n := empty.count("SELECT count(*) FROM users WHERE username = 'admin' AND is_admin AND is_account_admin AND password_change_required"); n != 1 {
		t.Errorf("%d default administrators", n)
	}
}

// Periodic work runs under an advisory lock, so that one pod does it at a time; a pod that does not get the lock leaves
// it, and one whose work fails is not stopped.
func TestRunLocked(t *testing.T) {
	h := newHarness(t)
	const key = 0x7465737400000001
	runs := 0
	h.srv.runLocked(t.Context(), "test", key, func(context.Context) error { runs++; return nil })
	if runs != 1 {
		t.Fatalf("runs %d", runs)
	}
	// Another pod holds it.
	release, ok, err := db.TryLock(t.Context(), h.srv.Pool, key)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	h.srv.runLocked(t.Context(), "test", key, func(context.Context) error { runs++; return nil })
	if runs != 1 {
		t.Errorf("the work ran while another held the lock")
	}
	release()
	// A failure is logged, and the lock is let go for the next turn.
	h.srv.runLocked(t.Context(), "test", key, func(context.Context) error { runs++; return errors.New("boom") })
	h.srv.runLocked(t.Context(), "test", key, func(context.Context) error { runs++; return nil })
	if runs != 3 {
		t.Errorf("runs %d, want 3", runs)
	}
	// No lock wanted.
	h.srv.runLocked(t.Context(), "test", 0, func(context.Context) error { runs++; return nil })
	if runs != 4 {
		t.Errorf("runs %d", runs)
	}
}
