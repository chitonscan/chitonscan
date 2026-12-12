package inspect

import (
	"fmt"
	"io"
	"syscall"
)

// install is replaced by the test of a filter that cannot be installed.
var install = installFilter

// Command runs what the supervisor starts its own binary for, and returns the exit status. args are those after
// `chitond inspect`:
//
//	exec PATH [ARG…]   install the seccomp filter, then become the tool at PATH
//	magic              the magic process
//	magic --version    its version
func Command(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	err := command(args, stdin, stdout)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func command(args []string, stdin io.Reader, stdout io.Writer) error {
	switch {
	case len(args) >= 2 && args[0] == "exec":
		if err := install(); err != nil {
			return err
		}
		// An empty environment: a tool is told what it needs in its arguments.
		err := syscall.Exec(args[1], args[1:], []string{}) //nolint:gosec // the paths are the supervisor's own
		return fmt.Errorf("inspect: running %s: %w", args[1], err)
	case len(args) == 1 && args[0] == "magic":
		return runMagic(stdin, stdout)
	case len(args) == 2 && args[0] == "magic" && args[1] == "--version":
		_, err := fmt.Fprintln(stdout, magicVersion)
		return err
	}
	return fmt.Errorf("inspect: unknown command %q", args)
}
