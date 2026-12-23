//go:build integration && uie2e

package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/identity"
	"github.com/chitonscan/chitonscan/internal/queue"
)

// TestUIEndToEnd runs the single-page application's Playwright tests (ui/e2e) against this package's web server, over
// PostgreSQL and Valkey, with scans and users made here. The server embeds ui/dist, so the application must be built
// first (npm run build in ui/), and Playwright's browser installed.
func TestUIEndToEnd(t *testing.T) {
	if _, err := os.Stat("ui/dist/index.html"); err != nil {
		t.Fatal("ui/dist/index.html is missing: build the application first (npm ci && npm run build in internal/web/ui)")
	}
	h := newHarness(t)
	h.snap.Settings.AuthLocalAccounts = true
	root := h.user("is_admin = true", "is_account_admin = true")
	by := identity.Actor{Principal: identity.Principal{Kind: identity.KindSession, UserID: root, IsAdmin: true, IsAccountAdmin: true}}
	const settled = "a password the user chose"

	type login struct{ Username, Password string }
	made := func(name string, change bool) (string, login) {
		id, initial, err := h.ids.CreateUser(t.Context(), by, identity.NewUser{Username: name, DisplayName: name + " Tester"})
		if err != nil {
			t.Fatal(err)
		}
		if change {
			return id, login{name, initial}
		}
		if err := h.ids.SetPassword(t.Context(), id, initial, settled, "10.0.0.1"); err != nil {
			t.Fatal(err)
		}
		return id, login{name, settled}
	}
	_, ann := made("ann", true) // owes a new password
	bobID, bob := made("bob", false)
	adminID, admin := made("admin", false) // the default administrator
	h.sql(fmt.Sprintf("UPDATE users SET is_admin = true, is_account_admin = true WHERE id = '%s'", adminID))

	// Bob's scans: two done, one in parts, one waiting for a password, one that can be cancelled.
	scan := func(name, state string) string {
		id := h.scan(bobID, "", "ui", state)
		h.sql(fmt.Sprintf("UPDATE scans SET file_name = '%s' WHERE id = '%s'", name, id))
		return id
	}
	running := func(id, stage string) {
		h.reserve(id, bobID)
		err := h.queue.SetPhase(t.Context(), id, queue.PhaseChange{From: queue.PhaseReserved, To: queue.PhaseActive,
			Set: queue.Job{Stage: stage, Task: queue.KindScan}})
		if err != nil {
			t.Fatal(err)
		}
	}
	clean := scan("clean.zip", "completed")
	h.sql(fmt.Sprintf("UPDATE scans SET outcome = 'clean', completed_at = now() WHERE id = '%s'", clean))
	evil := scan("evil.zip", "completed")
	h.sql(fmt.Sprintf(`UPDATE scans SET outcome = 'infected', completed_at = now(),
			metadata = '{"repository":"example/app","component":"web","version":"1.4.2","digest":"sha256:0123456789abcdef0123"}'
			WHERE id = '%s'`, evil),
		fmt.Sprintf(`INSERT INTO scan_findings (scan_id, n, signature, kind, severity, location)
			VALUES ('%s', 1, 'Eicar-Signature', 'malware', 'critical', '{evil.zip,inner.txt}')`, evil))
	parts := scan("parts.zip", "running")
	running(parts, queue.StageParts)
	if err := h.vk.HSet(t.Context(), "chiton:part:"+parts+":made", "0", "", "1", "", "2", "").Err(); err != nil {
		t.Fatal(err)
	}
	if err := h.vk.HSet(t.Context(), "chiton:part:"+parts, "done", 1).Err(); err != nil {
		t.Fatal(err)
	}
	locked := scan("locked.zip", "running")
	running(locked, queue.StagePrepare)
	err := h.queue.SetPhase(t.Context(), locked, queue.PhaseChange{From: queue.PhaseActive, To: queue.PhaseAwaitingPassword,
		Set: queue.Job{WaitUntil: time.Now().Add(time.Hour).Unix()}})
	if err != nil {
		t.Fatal(err)
	}
	running(scan("cancel-me.zip", "running"), queue.StageScan)

	srv := httptest.NewUnstartedServer(h.srv.Handler())
	srv.StartTLS()
	t.Cleanup(srv.Close)
	seed, err := json.Marshal(map[string]any{"url": srv.URL, "ann": ann, "bob": bob, "admin": admin})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "npx", "playwright", "test") //nolint:gosec // a fixed command
	cmd.Dir = "ui"
	cmd.Env = append(os.Environ(), "E2E_SEED="+string(seed), "CI=1")
	out, err := cmd.CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatalf("playwright: %v", err)
	}
}
