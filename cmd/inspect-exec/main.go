// Command inspect-exec installs the inspector's seccomp filter and then becomes the tool it is given. The supervisor
// starts every tool through it, so it holds the filter and nothing else, and imports no package of the service.
// See docs/lld/inspect.md in chitonscan-design.
//
//	inspect-exec [-as=BYTES] [-utf8] PATH [ARG…]
//
// -as limits the tool's address space. -utf8 gives it the environment LC_ALL=C.UTF-8, which a tool needs to read a
// password or a name outside ASCII; without it a tool has no environment. PATH is absolute, so that the flags are not
// confused with it.
package main

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
)

func main() {
	err := run(os.Args[1:], installFilter)
	_, _ = fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}

// run replaces the process with the tool at args[0], after install. It returns only if it could not.
func run(args []string, install func() error) error {
	var limit uint64
	env := []string{}
	for len(args) > 0 {
		if v, ok := strings.CutPrefix(args[0], "-as="); ok {
			var err error
			if limit, err = strconv.ParseUint(v, 10, 64); err != nil || limit == 0 {
				return fmt.Errorf("inspect-exec: an address space limit of %q", v)
			}
		} else if args[0] == "-utf8" {
			env = []string{"LC_ALL=C.UTF-8"}
		} else {
			break
		}
		args = args[1:]
	}
	if len(args) == 0 {
		return errors.New("usage: inspect-exec [-as=BYTES] [-utf8] PATH [ARG…]")
	}
	if err := install(); err != nil {
		return err
	}
	// An empty environment, or only the locale: a tool is told what it needs in its arguments.
	var err error
	if limit > 0 {
		err = execLimited(args, env, limit)
	} else {
		err = syscall.Exec(args[0], args, env) //nolint:gosec // the paths are the supervisor's own
	}
	return fmt.Errorf("inspect-exec: running %s: %w", args[0], err)
}
