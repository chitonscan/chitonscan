// Command chitond is the ChitonScan service. With no command it starts the role named by CHITOND_ROLE (ingress, worker
// or web); its commands run with CHITOND_ROLE=migrate. Its configuration is the deployment file CHITOND_CONFIG.
//
// Each role so far starts only what every role has in common; the roles' own parts are added in work packages 1.11
// (ingress and worker) and 4.3 (web).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/sync/errgroup"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/db"
	"github.com/chitonscan/chitonscan/internal/obs"
)

// defaultConfig is CHITOND_CONFIG's default.
const defaultConfig = "/etc/chitond/config.yaml"

func main() {
	os.Exit(run(os.Args[1:], os.Stderr))
}

// run starts the role or runs the command in args, and returns the exit code.
func run(args []string, stderr io.Writer) int {
	role := config.Role(os.Getenv("CHITOND_ROLE"))
	path := os.Getenv("CHITOND_CONFIG")
	if path == "" {
		path = defaultConfig
	}
	pod, _ := os.Hostname() // Kubernetes sets it to the pod's name
	// Until the deployment file gives log.level.
	boot := obs.NewLogger(string(role), pod, "info")

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()

	var err error
	switch {
	case len(args) == 0:
		err = serve(ctx, role, path, pod, boot)
	case args[0] == "migrate":
		err = migrate(ctx, role, path, pod, boot, args[1:], stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "usage: chitond [migrate]\nunknown command %q\n", args[0])
		return 2
	}
	if errors.Is(err, flag.ErrHelp) {
		return 2
	}
	if err != nil {
		boot.Error("chitond stopped", "err", err)
		return 1
	}
	return 0
}

// serve starts a server role and runs it until ctx ends or one of its parts fails.
func serve(ctx context.Context, role config.Role, path, pod string, boot *slog.Logger) error {
	if role != config.RoleIngress && role != config.RoleWorker && role != config.RoleWeb {
		return fmt.Errorf("CHITOND_ROLE is %q: chitond with no command starts ingress, worker or web", role)
	}
	dep, err := config.LoadDeployment(path, role, boot)
	if err != nil {
		return err
	}
	log := obs.NewLogger(string(role), pod, dep.Log.Level)

	pool, err := db.Open(ctx, dep.Database.URLFile)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := db.CheckVersion(ctx, pool); err != nil {
		return err
	}

	notifier := db.NewConfigNotifier(dep.Database.URLFile, log)
	defer notifier.Close()
	reloader := config.NewReloader(role, dep, db.NewConfigSource(pool), notifier, log)

	server := obs.NewServer(string(role), dep.TLS.CertFile, dep.TLS.KeyFile, log)
	server.AddStatus("config", func() any { return reloader.Status() })
	server.SetReady(func() error {
		if reloader.Current() == nil {
			return errors.New("no configuration yet")
		}
		return nil
	})

	g, gctx := errgroup.WithContext(ctx)
	g.Go(func() error { return server.Run(gctx) })
	g.Go(func() error {
		if err := reloader.Start(gctx); err != nil {
			if ctx.Err() != nil {
				return nil // stopped before the first snapshot
			}
			return err
		}
		log.Info("configuration loaded")
		reloader.Run(gctx)
		return nil
	})
	log.Info("started")
	err = g.Wait()
	log.Info("stopped")
	return err
}

// migrate is chitond migrate: every migration not yet applied.
func migrate(ctx context.Context, role config.Role, path, pod string, boot *slog.Logger, args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("migrate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { _, _ = fmt.Fprintln(stderr, "usage: chitond migrate") }
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return flag.ErrHelp
	}
	if role != config.RoleMigrate {
		return fmt.Errorf("CHITOND_ROLE is %q: chitond migrate runs with CHITOND_ROLE=migrate", role)
	}
	dep, err := config.LoadDeployment(path, role, boot)
	if err != nil {
		return err
	}
	log := obs.NewLogger(string(role), pod, dep.Log.Level)
	pool, err := db.Open(ctx, dep.Database.URLFile)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := db.Migrate(ctx, pool); err != nil {
		return err
	}
	log.Info("migrated")
	return nil
}
