// Command chitonscan is the ChitonScan client. It speaks only the public /v1 API.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"runtime/debug"
	"strings"
	"time"
)

//go:generate go run github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen@v2.9.0 -config oapi-codegen.yaml ../../api/openapi.yaml

// The exit codes.
const (
	exitClean    = 0
	exitInfected = 1
	exitError    = 2
	exitRejected = 3
	exitPUA      = 4
)

const usage = `usage: chitonscan [--server URL] [--token-file FILE] [--group NAME] [--async] [--pua-ok]
                  [--password-file FILE] FILE...
       chitonscan --version
`

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Getenv, os.Stdout, os.Stderr, time.Sleep))
}

// run is the command: it returns the exit code. sleep waits between requests.
func run(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer,
	sleep func(time.Duration)) int {
	flags := flag.NewFlagSet("chitonscan", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() {
		_, _ = fmt.Fprint(stderr, usage)
		flags.PrintDefaults()
	}
	var (
		server       = flags.String("server", "", "the service's `URL`; else CHITONSCAN_URL")
		tokenFile    = flags.String("token-file", "", "a `file` holding the API token; else CHITONSCAN_TOKEN")
		group        = flags.String("group", "", "the group the scans are assigned to")
		async        = flags.Bool("async", false, "do not hold the upload open for the result; poll for it")
		puaOK        = flags.Bool("pua-ok", false, "count a PUA file as clean in the exit code")
		passwordFile = flags.String("password-file", "", "a `file` holding the archive password")
		showVersion  = flags.Bool("version", false, "print the version")
	)
	switch err := flags.Parse(args); {
	case errors.Is(err, flag.ErrHelp):
		return exitClean
	case err != nil:
		return exitError
	}
	if *showVersion {
		_, _ = fmt.Fprintf(stdout, "chitonscan %s\n", version())
		return exitClean
	}

	c, err := newClient(*server, *tokenFile, *passwordFile, getenv)
	if err == nil && flags.NArg() == 0 {
		err = errors.New("no file to scan")
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "chitonscan: %s\n", clean(err.Error()))
		return exitError
	}
	c.group, c.async, c.sleep = *group, *async, sleep

	var sum summary
	for _, path := range flags.Args() {
		result, err := c.scan(ctx, path)
		sum.report(stdout, path, result, err)
	}
	sum.print(stdout)
	return sum.exitCode(*puaOK)
}

// newClient reads the server's address and the secrets.
func newClient(server, tokenFile, passwordFile string, getenv func(string) string) (*client, error) {
	if server == "" {
		server = getenv("CHITONSCAN_URL")
	}
	if server == "" {
		return nil, errors.New("no server: give --server or set CHITONSCAN_URL")
	}
	base, err := serverURL(server)
	if err != nil {
		return nil, err
	}

	token := getenv("CHITONSCAN_TOKEN")
	if tokenFile != "" {
		if token, err = secretFile(tokenFile); err != nil {
			return nil, err
		}
	}
	if token == "" {
		return nil, errors.New("no token: give --token-file or set CHITONSCAN_TOKEN")
	}
	c := &client{base: base, token: token, http: newHTTPClient()}
	if passwordFile != "" {
		if c.password, err = secretFile(passwordFile); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// serverURL accepts https, and http only to this host, so the token never crosses a network in clear text.
func serverURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("the server is a URL such as https://scan.example.org")
	}
	switch u.Scheme {
	case "https":
		return u, nil
	case "http":
		host := u.Hostname()
		if ip := net.ParseIP(host); strings.EqualFold(host, "localhost") || ip != nil && ip.IsLoopback() {
			return u, nil
		}
		return nil, errors.New("http is accepted only for a loopback host; use https")
	}
	return nil, errors.New("the server is an https URL")
}

// secretFile is a file's content without its trailing newline.
func secretFile(path string) (string, error) {
	b, err := os.ReadFile(path) //nolint:gosec // the file the user names
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(b), "\r\n"), nil
}

// version is the module version Go stamps into the binary from git; "(devel)" when it was built without one.
func version() string {
	if bi, ok := debug.ReadBuildInfo(); ok {
		return bi.Main.Version
	}
	return "(devel)"
}
