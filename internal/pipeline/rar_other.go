//go:build !linux

package pipeline

import (
	"context"
	"io"
	"log/slog"
	"os/exec"
)

// startIsolated starts the operator's RAR command without a shell, in an empty working directory, with an environment that carries
// none of the service's secrets. Only Linux can also give it a network namespace of its own.
func startIsolated(ctx context.Context, argv []string, cwd string, log *slog.Logger) (*exec.Cmd, io.Reader, error) {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Dir = cwd
	cmd.Env = []string{"HOME=" + cwd}
	cmd.WaitDelay = rarWait
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, nil, err
	}
	if log != nil {
		log.Warn("the RAR command runs without a network namespace of its own: this platform cannot give one")
	}
	return cmd, out, nil
}
