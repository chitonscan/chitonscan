package main_test

import (
	"bytes"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// buildWith builds chitond as the images do, with the version they are given, if any.
func buildWith(t *testing.T, version string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "chitond")
	args := []string{"build", "-o", bin}
	if version != "" {
		args = append(args, "-ldflags", "-X github.com/chitonscan/chitonscan/internal/obs.version="+version)
	}
	out, err := exec.CommandContext(t.Context(), "go", append(args, ".")...).CombinedOutput() //nolint:gosec // the test's own arguments
	if err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	return bin
}

// TestVersionCommand: chitond version prints the version the build set, or (devel) when it set none, needs no role,
// file or database, and takes no argument.
func TestVersionCommand(t *testing.T) {
	run := func(bin string, args ...string) (int, string, string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), bin, append([]string{"version"}, args...)...) //nolint:gosec // the binary just built
		cmd.Env = []string{}
		var out, errOut bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errOut
		err := cmd.Run()
		code := 0
		if exit, ok := err.(*exec.ExitError); ok { //nolint:errorlint // a direct result of Run
			code = exit.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		return code, out.String(), errOut.String()
	}
	if code, out, _ := run(buildWith(t, "v1.2.3-4-gabc1234-dirty")); code != 0 || out != "v1.2.3-4-gabc1234-dirty\n" {
		t.Errorf("a build with a version: exit %d, %q", code, out)
	}
	bin := buildWith(t, "")
	if code, out, _ := run(bin); code != 0 || out != "(devel)\n" {
		t.Errorf("a build without one: exit %d, %q", code, out)
	}
	if code, out, errOut := run(bin, "extra"); code != 2 || out != "" || !strings.Contains(errOut, "usage: chitond version") {
		t.Errorf("an argument: exit %d, %q, %q", code, out, errOut)
	}
}
