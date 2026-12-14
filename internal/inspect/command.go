package inspect

import (
	"fmt"
	"io"
)

// Command runs what the supervisor starts its own binary for, and returns the exit status. args are those after
// `chitond inspect`:
//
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
	case len(args) == 1 && args[0] == "magic":
		return runMagic(stdin, stdout)
	case len(args) == 2 && args[0] == "magic" && args[1] == "--version":
		_, err := fmt.Fprintln(stdout, magicVersion)
		return err
	}
	return fmt.Errorf("inspect: unknown command %q", args)
}
