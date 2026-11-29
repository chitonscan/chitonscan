// Package scanclient is chitonscan (FR-13): a command-line scanner that sends files to a worker over the direct scan API and
// prints the verdicts in the style of clamscan. It is specified in the low-level page "Direct scan API and command-line tools".
package scanclient

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Exit codes, as for clamscan.
const (
	ExitClean    = 0
	ExitFound    = 1
	ExitError    = 2
	maxBusyTries = 10
)

// Result is what the direct scan API returns.
type Result struct {
	Outcome        string            `json:"outcome"`
	Findings       []json.RawMessage `json:"findings"`
	Error          string            `json:"error,omitempty"`
	SHA256         string            `json:"sha256"`
	Size           int64             `json:"size"`
	Mode           string            `json:"mode"`
	Chunks         int               `json:"chunks"`
	ScannerVersion string            `json:"scannerVersion"`
}

type finding struct {
	VulnID   string `json:"vulnId"`
	Severity string `json:"severity"`
	Package  string `json:"package"`
	Title    string `json:"title"`
}

type options struct {
	recursive, infectedOnly, quiet, asJSON, async bool
	archives, onLimit                             string
	jobs                                          int
	timeout                                       time.Duration
	server, token                                 string
}

// outcome of one file, for the summary and the exit code.
type verdict struct {
	line   string // what is printed
	kind   string // ok, found, rejected, limit, notopened, error
	engine string
}

// Run is chitonscan. It returns the exit code.
func Run(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("chitonscan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var o options
	fs.BoolVar(&o.recursive, "r", false, "descend into directories")
	fs.BoolVar(&o.recursive, "recursive", false, "descend into directories")
	fs.BoolVar(&o.infectedOnly, "i", false, "print only infected files")
	fs.BoolVar(&o.infectedOnly, "infected", false, "print only infected files")
	fs.BoolVar(&o.quiet, "q", false, "print only errors")
	fs.BoolVar(&o.quiet, "quiet", false, "print only errors")
	fs.BoolVar(&o.asJSON, "json", false, "one JSON object per file, then the summary")
	fs.StringVar(&o.archives, "archives", "", "open or skip")
	fs.StringVar(&o.onLimit, "on-limit", "", "warn, fail or ignore")
	fs.BoolVar(&o.async, "async", false, "scan asynchronously and poll for the result")
	fs.IntVar(&o.jobs, "jobs", 2, "files scanned at once")
	fs.DurationVar(&o.timeout, "timeout", 30*time.Minute, "per-file limit")
	fs.StringVar(&o.server, "server", getenv("CHITONSCAN_SERVER"), "the worker's address")
	tokenFile := fs.String("token-file", getenv("CHITONSCAN_TOKEN_FILE"), "file with the token")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: chitonscan [options] <path>... | -")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return ExitError
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return ExitError
	}
	switch o.archives {
	case "", "open", "skip":
	default:
		fmt.Fprintln(stderr, "chitonscan: --archives is open or skip")
		return ExitError
	}
	switch o.onLimit {
	case "", "warn", "fail", "ignore":
	default:
		fmt.Fprintln(stderr, "chitonscan: --on-limit is warn, fail or ignore")
		return ExitError
	}
	if o.jobs < 1 {
		o.jobs = 1
	}
	if o.server == "" {
		fmt.Fprintln(stderr, "chitonscan: no server: use --server or CHITONSCAN_SERVER")
		return ExitError
	}
	// The token is never accepted on the command line, because the process list shows it.
	switch {
	case *tokenFile != "":
		b, err := os.ReadFile(*tokenFile)
		if err != nil {
			fmt.Fprintln(stderr, "chitonscan: cannot read the token file:", err)
			return ExitError
		}
		o.token = strings.TrimSpace(string(b))
	default:
		o.token = strings.TrimSpace(getenv("CHITONSCAN_TOKEN"))
	}
	if o.token == "" {
		fmt.Fprintln(stderr, "chitonscan: no token: use --token-file, CHITONSCAN_TOKEN_FILE or CHITONSCAN_TOKEN")
		return ExitError
	}
	base, err := url.Parse(o.server)
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" {
		fmt.Fprintln(stderr, "chitonscan: the server must be an http or https address")
		return ExitError
	}

	c := &client{o: o, base: base, http: &http.Client{}, out: stdout, errOut: stderr, started: time.Now()}
	paths, errs := collect(fs.Args(), o.recursive, stdin, c)
	for _, e := range errs {
		c.report(e.path, verdict{line: fmt.Sprintf("%s: %s ERROR", e.path, e.err), kind: "error"}, nil)
	}
	queue := make(chan target)
	var wg sync.WaitGroup
	for i := 0; i < o.jobs; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range queue {
				c.scan(t)
			}
		}()
	}
	for _, p := range paths {
		queue <- p
	}
	close(queue)
	wg.Wait()
	for _, t := range paths {
		if t.temp != "" {
			_ = os.Remove(t.temp)
		}
	}
	return c.summary()
}

type target struct {
	path string // as given, for the output
	file string // where to read it from
	size int64
	temp string // a copy of standard input, to delete
}

type pathErr struct {
	path string
	err  error
}

// collect lists what is to be scanned: files, the files inside a directory (all the way down with -r), and standard input,
// which is copied aside so its length is known. Symbolic links are never followed, and special files are skipped.
func collect(args []string, recursive bool, stdin io.Reader, c *client) ([]target, []pathErr) {
	var out []target
	var errs []pathErr
	add := func(p string, info fs.FileInfo) {
		if info.Mode().IsRegular() {
			out = append(out, target{path: p, file: p, size: info.Size()})
		}
	}
	for _, a := range args {
		if a == "-" {
			f, err := os.CreateTemp("", "chitonscan-stdin-")
			if err != nil {
				errs = append(errs, pathErr{"stdin", err})
				continue
			}
			n, err := io.Copy(f, stdin)
			_ = f.Close()
			if err != nil {
				_ = os.Remove(f.Name())
				errs = append(errs, pathErr{"stdin", err})
				continue
			}
			out = append(out, target{path: "stdin", file: f.Name(), size: n, temp: f.Name()})
			continue
		}
		info, err := os.Lstat(a)
		if err != nil {
			errs = append(errs, pathErr{a, errors.Unwrap(err)})
			continue
		}
		if !info.IsDir() {
			add(a, info)
			continue
		}
		walk := func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				errs = append(errs, pathErr{p, errors.Unwrap(err)})
				return nil
			}
			if d.IsDir() {
				if p != a && !recursive {
					return filepath.SkipDir
				}
				return nil
			}
			if fi, ierr := d.Info(); ierr == nil {
				add(p, fi)
			}
			return nil
		}
		_ = filepath.WalkDir(a, walk)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].path < out[j].path })
	return out, errs
}

type client struct {
	o       options
	base    *url.URL
	http    *http.Client
	out     io.Writer
	errOut  io.Writer
	started time.Time

	mu        sync.Mutex
	scanned   int
	infected  int
	rejected  int
	limits    int
	notopened int
	errors    int
	failOn    bool // something that makes the exit code 1
	engines   map[string]bool
}

func (c *client) endpoint(p string) string {
	u := *c.base
	u.Path = strings.TrimRight(u.Path, "/") + p
	return u.String()
}

// scan sends one file, waiting out a busy worker, and prints what comes back.
func (c *client) scan(t target) {
	ctx, cancel := context.WithTimeout(context.Background(), c.o.timeout)
	defer cancel()
	res, err := c.send(ctx, t)
	if err != nil {
		c.report(t.path, verdict{line: fmt.Sprintf("%s: %s ERROR", t.path, err), kind: "error"}, nil)
		return
	}
	c.report(t.path, c.judge(t.path, res), &res)
}

func (c *client) query() string {
	q := url.Values{}
	if c.o.archives != "" {
		q.Set("archives", c.o.archives)
	}
	if c.o.onLimit != "" {
		q.Set("onlimit", c.o.onLimit)
	}
	if c.o.async {
		q.Set("async", "1")
	}
	return q.Encode()
}

var errNoServer = errors.New("the server could not be reached")

// send uploads the file: it streams it rather than reading it whole, and on 429 or 503 waits the time in Retry-After, with
// random jitter of up to a quarter, and tries again, up to ten times.
func (c *client) send(ctx context.Context, t target) (Result, error) {
	q := c.query()
	name := filepath.Base(t.path)
	if t.path == "stdin" {
		name = "stdin"
	}
	u := c.endpoint("/v1/scan") + "?name=" + url.QueryEscape(name)
	if q != "" {
		u += "&" + q
	}
	for try := 0; ; try++ {
		f, err := os.Open(t.file)
		if err != nil {
			return Result{}, errors.Unwrap(err)
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, u, f)
		req.ContentLength = t.size
		req.Header.Set("Authorization", "Bearer "+c.o.token)
		req.Header.Set("Content-Type", "application/octet-stream")
		resp, err := c.http.Do(req)
		_ = f.Close()
		if err != nil {
			return Result{}, fmt.Errorf("%w: %v", errNoServer, redact(err))
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		_ = resp.Body.Close()
		switch resp.StatusCode {
		case http.StatusOK:
			return parse(body)
		case http.StatusAccepted:
			return c.poll(ctx, resp.Header.Get("Location"))
		case http.StatusServiceUnavailable, http.StatusTooManyRequests:
			if try+1 >= maxBusyTries {
				return Result{}, fmt.Errorf("the server stayed busy after %d tries", maxBusyTries)
			}
			if err := sleepCtx(ctx, retryAfter(resp.Header.Get("Retry-After"))); err != nil {
				return Result{}, err
			}
		default:
			return Result{}, fmt.Errorf("the server answered %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		}
	}
}

// redact keeps a URL's query out of an error text.
func redact(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err.Error()
	}
	return err.Error()
}

func retryAfter(h string) time.Duration {
	d := 5 * time.Second
	if n, err := strconv.Atoi(strings.TrimSpace(h)); err == nil && n >= 0 {
		d = time.Duration(n) * time.Second
	}
	if j, err := rand.Int(rand.Reader, big.NewInt(int64(d)/4+1)); err == nil {
		d += time.Duration(j.Int64())
	}
	return d
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return errors.New("timed out")
	}
}

// pollEvery is how often an asynchronous result is asked for.
var pollEvery = 2 * time.Second

func (c *client) poll(ctx context.Context, location string) (Result, error) {
	if location == "" {
		return Result{}, errors.New("the server gave no place for the result")
	}
	u, err := c.base.Parse(location)
	if err != nil || u.Host != c.base.Host {
		return Result{}, errors.New("the server gave an address for the result that is not its own")
	}
	for {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		req.Header.Set("Authorization", "Bearer "+c.o.token)
		resp, err := c.http.Do(req)
		if err != nil {
			return Result{}, fmt.Errorf("%w: %v", errNoServer, redact(err))
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		_ = resp.Body.Close()
		switch resp.StatusCode {
		case http.StatusOK:
			return parse(body)
		case http.StatusAccepted, http.StatusServiceUnavailable:
		default:
			return Result{}, fmt.Errorf("the server answered %d for the result: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		}
		if err := sleepCtx(ctx, pollEvery); err != nil {
			return Result{}, err
		}
	}
}

func parse(b []byte) (Result, error) {
	var r Result
	if err := json.Unmarshal(b, &r); err != nil || r.Outcome == "" {
		return Result{}, errors.New("the server's reply is not a scan result")
	}
	return r, nil
}

// judge turns a result into what is printed and how it counts.
func (c *client) judge(path string, r Result) verdict {
	var fs []finding
	for _, raw := range r.Findings {
		var f finding
		if json.Unmarshal(raw, &f) == nil {
			fs = append(fs, f)
		}
	}
	first := func(id string) *finding {
		for i := range fs {
			if fs[i].VulnID == id {
				return &fs[i]
			}
		}
		return nil
	}
	mode := ""
	if r.Mode == "chunked" || r.Chunks > 1 {
		mode = fmt.Sprintf("chunked, %d chunks", r.Chunks)
	}
	switch r.Outcome {
	case "infected":
		sig, where := "infected", path
		if len(fs) > 0 {
			sig = fs[0].VulnID
			if i := strings.Index(fs[0].Package, "!"); i >= 0 {
				where = path + fs[0].Package[i:]
			}
		}
		return verdict{line: fmt.Sprintf("%s: %s FOUND", where, sig), kind: "found", engine: r.ScannerVersion}
	case "rejected":
		where := path
		if f := first("ChitonScan.EncryptedArchive"); f != nil {
			if i := strings.Index(f.Package, "!"); i >= 0 {
				where = path + f.Package[i:]
			}
		}
		return verdict{line: fmt.Sprintf("%s: password-protected archive REJECTED", where), kind: "rejected", engine: r.ScannerVersion}
	case "limit":
		name := "Heuristics.Limits.Exceeded"
		kind, tail := "limit", ""
		if f := first("ChitonScan.ScanLimitExceeded"); f != nil {
			if t := strings.TrimSuffix(strings.TrimPrefix(f.Title, "Scan incomplete: "), " exceeded"); t != "" {
				name += "." + t
			}
			if f.Severity == "critical" {
				kind = "limit-fail" // the sender asked for a limit hit to fail
			}
		}
		return verdict{line: fmt.Sprintf("%s: %s LIMIT%s", path, name, tail), kind: kind, engine: r.ScannerVersion}
	case "failed":
		msg := r.Error
		if msg == "" {
			msg = "scan failed"
		}
		return verdict{line: fmt.Sprintf("%s: %s ERROR", path, msg), kind: "error", engine: r.ScannerVersion}
	case "unsupported":
		return verdict{line: fmt.Sprintf("%s: unsupported by the server ERROR", path), kind: "error", engine: r.ScannerVersion}
	}
	// Clean, possibly with a note.
	if f := first("ChitonScan.EncryptedArchiveAccepted"); f != nil {
		return verdict{line: fmt.Sprintf("%s: OK (%s)", path, strings.TrimPrefix(f.Title, "Accepted without inspection: ")), kind: "ok", engine: r.ScannerVersion}
	}
	if f := first("ChitonScan.ContentNotOpened"); f != nil {
		what := notOpenedWhat(f.Title)
		if f.Severity == "critical" { // the server's not-opened policy is fail
			return verdict{line: fmt.Sprintf("%s: NOT OPENED (%s)", path, what), kind: "notopened", engine: r.ScannerVersion}
		}
		note := "content not opened: " + what
		if mode != "" {
			note = mode + "; " + note
		}
		return verdict{line: fmt.Sprintf("%s: OK (%s)", path, note), kind: "ok", engine: r.ScannerVersion}
	}
	if mode != "" {
		return verdict{line: fmt.Sprintf("%s: OK (%s)", path, mode), kind: "ok", engine: r.ScannerVersion}
	}
	return verdict{line: fmt.Sprintf("%s: OK", path), kind: "ok", engine: r.ScannerVersion}
}

// notOpenedWhat names what a not-opened finding says was not opened: a format, or archives for a zip inside an archive.
func notOpenedWhat(title string) string {
	if rest, ok := strings.CutPrefix(title, "The "); ok {
		if name, _, ok := strings.Cut(rest, " contents were not opened"); ok && name != "" {
			return name
		}
	}
	return "archives"
}

// report prints a file's verdict, as a line or as JSON, and counts it.
func (c *client) report(path string, v verdict, r *Result) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.scanned++
	switch v.kind {
	case "found":
		c.infected++
		c.failOn = true
	case "rejected":
		c.rejected++
		c.failOn = true
	case "limit":
		c.limits++
	case "limit-fail":
		c.limits++
		c.failOn = true
	case "notopened":
		c.notopened++
		c.failOn = true
	case "error":
		c.errors++
	}
	if v.engine != "" {
		if c.engines == nil {
			c.engines = map[string]bool{}
		}
		c.engines[v.engine] = true
	}
	switch {
	case c.o.asJSON:
		obj := map[string]any{"path": path, "verdict": v.kind}
		if r != nil {
			obj["result"] = r
		} else {
			obj["error"] = strings.TrimSuffix(strings.TrimPrefix(v.line, path+": "), " ERROR")
		}
		b, _ := json.Marshal(obj)
		fmt.Fprintln(c.out, string(b))
	case c.o.quiet:
		if v.kind == "error" {
			fmt.Fprintln(c.out, v.line)
		}
	case c.o.infectedOnly:
		if v.kind == "found" || v.kind == "rejected" || v.kind == "limit-fail" || v.kind == "notopened" {
			fmt.Fprintln(c.out, v.line)
		}
	default:
		fmt.Fprintln(c.out, v.line)
	}
}

// summary prints the totals and returns the exit code: 2 for an error, which takes priority, 1 for anything found.
func (c *client) summary() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	var engines []string
	for e := range c.engines {
		engines = append(engines, e)
	}
	sort.Strings(engines)
	elapsed := time.Since(c.started).Round(time.Millisecond)
	if c.o.asJSON {
		b, _ := json.Marshal(map[string]any{"summary": map[string]any{
			"scanned": c.scanned, "infected": c.infected, "rejected": c.rejected, "limits": c.limits, "notopened": c.notopened,
			"errors": c.errors, "scanner": engines, "seconds": elapsed.Seconds(),
		}})
		fmt.Fprintln(c.out, string(b))
	} else if !c.o.quiet {
		fmt.Fprintf(c.out, "\n----------- SCAN SUMMARY -----------\nScanned files: %d\nInfected files: %d\nRejected files: %d\nLimit hits: %d\nErrors: %d\nScanner: %s\nTime: %s\n",
			c.scanned, c.infected, c.rejected, c.limits, c.errors, strings.Join(engines, ", "), elapsed)
	}
	switch {
	case c.errors > 0:
		return ExitError
	case c.failOn:
		return ExitFound
	}
	return ExitClean
}
