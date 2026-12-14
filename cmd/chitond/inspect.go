package main

import (
	"context"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/inspect"
	"github.com/chitonscan/chitonscan/internal/obs"
)

// The tools in the inspector's image, and how often a supervisor that is not ready asks them again.
const (
	execPath     = "/usr/local/bin/inspect-exec"
	magikaPath   = "/usr/local/bin/magika-pipe"
	binwalkPath  = "/usr/local/bin/binwalk-pipe"
	sevenZipPath = "/usr/lib/7zip/7z" // /usr/bin/7z is a shell script that runs this
	inspectRetry = 10 * time.Second
)

// inspectCommand is chitond inspect: the supervisor, or with arguments what the supervisor starts its own binary for.
// It needs no settings and no deployment file.
func inspectCommand(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		return inspect.Command(args, stdin, stdout, stderr)
	}
	pod, _ := os.Hostname()
	log := obs.NewLogger("inspect", pod, "info")
	err := func() error {
		self, err := os.Executable()
		if err != nil {
			return err
		}
		s, err := inspect.NewSupervisor(inspect.Config{Exec: execPath, Self: []string{self, "inspect"}, Magika: magikaPath,
			Binwalk: binwalkPath, SevenZip: sevenZipPath, WorkDir: config.WorkDir, Log: log})
		if err != nil {
			return err
		}
		defer s.Close()
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
		defer stop()
		return s.Serve(ctx, config.InspectorSocket, inspectRetry)
	}()
	if err != nil {
		log.Error("chitond inspect stopped", "err", err)
		return 1
	}
	return 0
}
