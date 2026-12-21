// Command chitond is the ChitonScan service. With no command it starts the role named by CHITOND_ROLE (ingress, worker
// or web); its commands each run as the role their page of the design names. Its configuration is the deployment file
// CHITOND_CONFIG.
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

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/db"
	"github.com/chitonscan/chitonscan/internal/obs"
)

// defaultConfig is CHITOND_CONFIG's default.
const defaultConfig = "/etc/chitond/config.yaml"

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// env is what a command is run with.
type env struct {
	role           config.Role
	path, pod      string
	boot           *slog.Logger // until the deployment file gives log.level
	stdout, stderr io.Writer
}

// commands are chitond's, by their words. Each parses its own arguments.
var commands = map[string]func(ctx context.Context, e env, args []string) error{
	"migrate":        migrate,
	"config apply":   configApply,
	"config get":     configGet,
	"rekey":          rekey,
	"admin reset":    adminReset,
	"clamd-config":   clamdConfig,
	"setup database": setupDatabase,
	"setup bucket":   setupBucket,
}

const usage = `usage: chitond [command]
  migrate
  config apply FILE [--overwrite]
  config get
  rekey
  admin reset
  setup database --admin-url-file F --migrate-url-file F --ingress-url-file F --worker-url-file F --web-url-file F
  setup bucket --url URL --credentials-file F [--working-days N] [--held-days N]
  clamd-config
  inspect
  version
`

// run starts the role or runs the command in args, and returns the exit code.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "inspect" {
		return inspectCommand(args[1:], stdin, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "version" {
		if len(args) > 1 {
			_, _ = fmt.Fprint(stderr, "usage: chitond version\n")
			return 2
		}
		_, _ = fmt.Fprintln(stdout, obs.Version())
		return 0
	}
	e := env{
		role:   config.Role(os.Getenv("CHITOND_ROLE")),
		path:   os.Getenv("CHITOND_CONFIG"),
		stdout: stdout,
		stderr: stderr,
	}
	if e.path == "" {
		e.path = defaultConfig
	}
	e.pod, _ = os.Hostname() // Kubernetes sets it to the pod's name
	e.boot = obs.NewLogger(string(e.role), e.pod, "info")

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()

	var err error
	if len(args) == 0 {
		err = serve(ctx, e)
	} else {
		name := args[0]
		if len(args) > 1 && (name == "config" || name == "admin" || name == "setup") {
			name, args = name+" "+args[1], args[1:]
		}
		c, ok := commands[name]
		if !ok {
			_, _ = fmt.Fprintf(stderr, "unknown command %q\n%s", name, usage)
			return 2
		}
		err = c(ctx, e, args[1:])
	}
	if errors.Is(err, flag.ErrHelp) {
		return 2
	}
	if err != nil {
		e.boot.Error("chitond stopped", "err", err)
		return 1
	}
	return 0
}

// parse reads a command's flags, which may come before or after its arguments, and checks that it was given want
// arguments, which it returns. synopsis is the command as its usage line shows it. A mistake is flag.ErrHelp, with the
// usage printed.
func (e env) parse(fs *flag.FlagSet, args []string, synopsis string, want int) ([]string, error) {
	fs.SetOutput(e.stderr)
	fs.Usage = func() {
		_, _ = fmt.Fprintln(e.stderr, "usage: chitond "+synopsis)
		fs.PrintDefaults()
	}
	var rest []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, flag.ErrHelp
		}
		if fs.NArg() == 0 {
			break
		}
		rest, args = append(rest, fs.Arg(0)), fs.Args()[1:]
	}
	if len(rest) != want {
		fs.Usage()
		return nil, flag.ErrHelp
	}
	return rest, nil
}

// open loads the deployment file for the role and opens the database. versioned also checks the schema's version,
// which every command but migrate needs.
func (e env) open(ctx context.Context, versioned bool) (*config.Deployment, *slog.Logger, *pgxpool.Pool, error) {
	dep, err := config.LoadDeployment(e.path, e.role, e.boot)
	if err != nil {
		return nil, nil, nil, err
	}
	log := obs.NewLogger(string(e.role), e.pod, dep.Log.Level)
	pool, err := db.Open(ctx, dep.Database.URLFile)
	if err != nil {
		return nil, nil, nil, err
	}
	if versioned {
		if err := db.CheckVersion(ctx, pool); err != nil {
			pool.Close()
			return nil, nil, nil, err
		}
	}
	return dep, log, pool, nil
}

// as refuses a command run with any role but want.
func (e env) as(want config.Role, name string) error {
	if e.role != want {
		return fmt.Errorf("CHITOND_ROLE is %q: chitond %s runs with CHITOND_ROLE=%s", e.role, name, want)
	}
	return nil
}
