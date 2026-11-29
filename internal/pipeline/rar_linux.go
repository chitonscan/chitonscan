//go:build linux

package pipeline

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"syscall"
)

// startIsolated starts the operator's RAR command: without a shell, in an empty working directory, with an environment that
// carries none of the service's secrets, in a process group that is killed whole when the context ends, and, where the
// kernel allows it, in a user and network namespace of its own, so that it has no network. Where namespaces are not
// available it runs without one, and says so in the log.
func startIsolated(ctx context.Context, argv []string, cwd string, log *slog.Logger) (*exec.Cmd, io.Reader, error) {
	for _, isolated := range []bool{true, false} {
		cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
		cmd.Dir = cwd
		cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=" + cwd, "LANG=C"}
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if isolated {
			cmd.SysProcAttr.Cloneflags = syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET
			cmd.SysProcAttr.UidMappings = []syscall.SysProcIDMap{{ContainerID: os.Getuid(), HostID: os.Getuid(), Size: 1}}
			cmd.SysProcAttr.GidMappings = []syscall.SysProcIDMap{{ContainerID: os.Getgid(), HostID: os.Getgid(), Size: 1}}
		}
		cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
		cmd.WaitDelay = rarWait
		out, err := cmd.StdoutPipe()
		if err != nil {
			return nil, nil, err
		}
		err = cmd.Start()
		if err == nil {
			return cmd, out, nil
		}
		if !isolated || !(errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EACCES)) {
			return nil, nil, err
		}
		if log != nil {
			log.Warn("the RAR command runs without a network namespace of its own: user namespaces are not available here")
		}
	}
	return nil, nil, errors.New("unreachable")
}
