// Command inspect-exec installs the inspector's seccomp filter and then becomes the tool it is given. The supervisor
// starts every tool through it, so it holds the filter and nothing else, and imports no package of the service.
// See docs/lld/inspect.md in chitonscan-design.
//
//	inspect-exec PATH [ARG…]
package main

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

func main() {
	err := run(os.Args[1:], installFilter)
	_, _ = fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}

// run replaces the process with the tool at args[0], after install. It returns only if it could not.
func run(args []string, install func() error) error {
	if len(args) == 0 {
		return errors.New("usage: inspect-exec PATH [ARG…]")
	}
	if err := install(); err != nil {
		return err
	}
	// An empty environment: a tool is told what it needs in its arguments.
	err := syscall.Exec(args[0], args, []string{}) //nolint:gosec // the paths are the supervisor's own
	return fmt.Errorf("inspect-exec: running %s: %w", args[0], err)
}
