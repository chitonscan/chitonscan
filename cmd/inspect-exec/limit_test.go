package main

import (
	"os/exec"
	"strings"
	"testing"
)

// The tool starts with the limit given, which is below what this Go program itself has mapped.
func TestLimit(t *testing.T) {
	program := standIn(t, "inspect-exec")
	run := func(as, script string) ([]byte, error) {
		return exec.CommandContext(t.Context(), program, as, "/bin/sh", "-c", script).CombinedOutput() //nolint:gosec // the test binary
	}
	// Repeated: the program sets the limit on itself and must get to execve every time.
	for range 50 {
		out, err := run("-as=33554432", "ulimit -v")
		if err != nil || strings.TrimSpace(string(out)) != "32768" {
			t.Fatalf("%q, %v", out, err)
		}
	}
	// A tool that cannot be loaded within its limit does not run.
	if out, err := run("-as=65536", "echo ran"); err == nil {
		t.Fatalf("it ran: %q", out)
	}
	for _, bad := range []string{"-as=", "-as=0", "-as=lots", "-as=-1"} {
		out, err := run(bad, "echo ran")
		if err == nil || strings.Contains(string(out), "ran\n") {
			t.Errorf("%s: %q, %v", bad, out, err)
		}
	}
}
