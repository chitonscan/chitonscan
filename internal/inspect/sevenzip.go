package inspect

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The supervisor's side of /container: 7-Zip lists what a container holds, and then writes all of it to its standard
// output in one run, which is divided by the listed sizes.

const (
	// sevenZipHeadroom is the address space 7-Zip is given for itself, beside what a container's decoders may take.
	sevenZipHeadroom = 64 << 20
	// pieceSize is the most of an entry's content sent as one member of the answer.
	pieceSize = 256 << 10
	// maxLine bounds a line of a listing: a name, which no format makes longer than 64 KiB.
	maxLine = 128 << 10
)

// sevenZipVersion is the version in what 7-Zip says when run with no arguments.
func sevenZipVersion(banner string) (string, error) {
	for _, line := range strings.Split(banner, "\n") {
		if f := strings.Fields(line); len(f) > 1 && f[0] == "7-Zip" {
			return f[1], nil
		}
	}
	return "", errors.New("inspect: 7-zip: it reports no version")
}

// idle ends a job that has waited on 7-Zip, or on the request's body, for the request's timeout with nothing moving.
// The time it spends writing its answer, to a worker that is busy elsewhere, is not counted.
type idle struct {
	timer *time.Timer
	d     time.Duration
}

func (i idle) wait() { i.timer.Reset(i.d) }
func (i idle) busy() { i.timer.Stop() }

// job is one request for a container's contents.
type job struct {
	s      *Supervisor
	ctx    context.Context
	dir    string
	format string
	// passwords are those the request gives, in the order they are tried; password is the one in use.
	passwords []string
	password  string
	limits    Limits
	idle      idle
	file      string // the file to read, when it is not the body of the request
}

// containerRequest reads what a request asks.
func containerRequest(r *http.Request) (format string, passwords []string, limits Limits, err error) {
	q := r.URL.Query()
	format = q.Get("format")
	if !slices.Contains(formats, format) {
		return "", nil, Limits{}, fmt.Errorf("inspect: a format of %q", format)
	}
	passwords, limits, err = limitsRequest(r)
	return format, passwords, limits, err
}

// limitsRequest reads the limits and the passwords of a request, which carries one header for each, in order.
func limitsRequest(r *http.Request) (passwords []string, limits Limits, err error) {
	q := r.URL.Query()
	entries, err1 := strconv.Atoi(q.Get("entries"))
	size, err2 := strconv.ParseInt(q.Get("size"), 10, 64)
	memory, err3 := strconv.ParseInt(q.Get("memory"), 10, 64)
	if errors.Join(err1, err2, err3) != nil || entries < 0 || size < 0 || memory < 0 ||
		memory > math.MaxInt64-sevenZipHeadroom {
		return nil, Limits{}, errors.New("inspect: a container needs its limits")
	}
	values := r.Header.Values(passwordHeader)
	if len(values) > MaxPasswords {
		return nil, Limits{}, fmt.Errorf("inspect: more than %d passwords", MaxPasswords)
	}
	for _, v := range values {
		b, err := base64.StdEncoding.DecodeString(v)
		if err != nil || len(b) == 0 {
			return nil, Limits{}, errors.New("inspect: a password that is empty or not base64")
		}
		passwords = append(passwords, string(b))
	}
	return passwords, Limits{Entries: entries, Size: size, Memory: memory}, nil
}

// container answers /container.
func (s *Supervisor) container(w http.ResponseWriter, r *http.Request) {
	timeout, err := requestTimeout(r)
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, err)
		return
	}
	format, passwords, limits, err := containerRequest(r)
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, err)
		return
	}
	dir, err := os.MkdirTemp(s.cfg.WorkDir, "job-*")
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	defer func() {
		if err := os.RemoveAll(dir); err != nil {
			s.cfg.Log.Warn("removing scratch", "error", err)
		}
	}()

	ctx, cancel := context.WithCancelCause(r.Context())
	defer cancel(nil)
	timer := time.AfterFunc(timeout, func() { cancel(errStalled) })
	defer timer.Stop()
	j := &job{s: s, ctx: ctx, dir: dir, format: format, passwords: passwords, limits: limits,
		idle: idle{timer, timeout}}

	err = j.store(progress{r.Body, http.NewResponseController(w).SetReadDeadline, timer, timeout})
	var listing Listing
	if err == nil {
		err = j.eachPassword(func() (err error) { listing, err = j.list(); return err })
	}
	if cause := context.Cause(ctx); cause != nil {
		err = cause
	}
	var fault *ContainerError
	switch {
	case errors.As(err, &fault):
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnprocessableEntity)
		j.idle.busy()
		if err := json.NewEncoder(w).Encode(fault); err != nil {
			s.cfg.Log.Debug("answering", "error", err)
		}
	case err != nil:
		s.fail(w, r, http.StatusInternalServerError, err)
	case r.URL.Query().Get("list") != "":
		j.idle.busy()
		s.answer(w, listing)
	default:
		w.Header().Set("Content-Type", "application/x-tar")
		w.Header().Set(dictionaryHeader, strconv.FormatInt(listing.Dictionary, 10))
		if err := j.extract(w, listing); err != nil {
			// The answer has begun: it is left without its trailer, which the client takes for a failure.
			s.cfg.Log.Warn("inspector request failed", "path", r.URL.Path, "error", err)
		}
	}
}

// artefact is the file 7-Zip reads, in the job's scratch: the body of the request or, once chosen, a RAR's tail.
func (j *job) artefact() string {
	if j.file != "" {
		return j.file
	}
	return filepath.Join(j.dir, "container")
}

// store copies the request's body to scratch: 7-Zip reads files, not streams.
func (j *job) store(body io.Reader) error {
	f, err := os.OpenFile(j.artefact(), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // the job's own scratch
	if err != nil {
		return err
	}
	_, err = io.Copy(f, body)
	return errors.Join(err, f.Close())
}

// running is a 7-Zip at work, its standard output read through idle.
type running struct {
	*process
	out  *os.File
	stop func() bool
	j    *job
}

func (r *running) Read(p []byte) (int, error) {
	r.j.idle.wait()
	n, err := r.out.Read(p)
	return n, err
}

func (r *running) close() {
	r.stop()
	r.kill()
	_ = r.out.Close()
}

// start runs 7-Zip on the container: single-threaded, so that what it maps does not grow with the machine's cores, with
// its address space limited, and with the password, or an empty line, on its standard input.
func (j *job) start(command ...string) (*running, error) { return j.startOn(command, nil) }

// startOn is start for the named entries only, which are matched as written, with no wildcards.
func (j *job) startOn(command, names []string) (*running, error) {
	inR, inW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	// The line is short enough to be taken by the pipe's buffer whether or not it is ever read.
	_, err = io.WriteString(inW, j.password+"\n")
	err = errors.Join(err, inW.Close())
	if err != nil {
		_ = inR.Close()
		return nil, err
	}
	defer func() { _ = inR.Close() }()
	outR, outW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer func() { _ = outW.Close() }()
	args := []string{"-as=" + strconv.FormatInt(j.limits.Memory+sevenZipHeadroom, 10), j.s.cfg.SevenZip}
	args = append(args, command...)
	// -sns: without it an NTFS listing omits the alternate data streams that extracting writes.
	args = append(args, "-mmt1", "-bd", "-sns", "-t"+j.format)
	if len(names) > 0 {
		args = append(args, "-spd")
	}
	args = append(append(args, "--", j.artefact()), names...)
	p, err := start(j.s.cfg.Exec, j.dir, inR, outW, args[0], args[1:]...)
	if err != nil {
		_ = outR.Close()
		return nil, err
	}
	// Ending the job kills the tool, which ends its output.
	return &running{process: p, out: outR, stop: context.AfterFunc(j.ctx, p.kill), j: j}, nil
}

// list reads the container's listing and judges it against the limits.
func (j *job) list() (Listing, error) {
	p, err := j.start("l", "-slt")
	if err != nil {
		return Listing{}, err
	}
	defer p.close()
	l, said, err := parseListing(p, j.limits)
	if err != nil {
		return Listing{}, err
	}
	if err := p.wait(j.ctx, said); err != nil {
		return Listing{}, err
	}
	if l.Dictionary > j.limits.Memory {
		return Listing{}, &ContainerError{ErrorMemory, "a dictionary larger than the limit"}
	}
	return l, nil
}

// wait waits for 7-Zip to end and gives what its ending means; said is what it wrote of errors on standard output.
func (p *running) wait(ctx context.Context, said []string) error {
	code, err := p.status(ctx)
	if err != nil {
		return err
	}
	return judge(code, append(said, strings.Split(p.stderr.String(), "\n")...), p.failure)
}

// status waits for 7-Zip to end and gives its exit status.
func (p *running) status(ctx context.Context) (int, error) {
	p.j.idle.wait()
	select {
	case <-p.exited:
	case <-ctx.Done():
		return 0, context.Cause(ctx)
	}
	if ctx.Err() != nil {
		return 0, context.Cause(ctx)
	}
	code := 0
	var exit *exec.ExitError
	switch {
	case errors.As(p.err, &exit):
		code = exit.ExitCode() // -1 for a signal
	case p.err != nil:
		return 0, fmt.Errorf("inspect: 7-zip: %w", p.failure())
	}
	return code, nil
}

// The statuses 7-Zip ends with.
const (
	exitWarning = 1
	exitFatal   = 2
	exitMemory  = 8
)

// judge reads how 7-Zip ended. The words come first: its statuses do not tell a wrong password from a broken file.
func judge(code int, said []string, failure func() error) error {
	if code == 0 || code == exitWarning {
		return nil
	}
	var fault *ContainerError
	for _, line := range said {
		var kind string
		switch {
		case strings.Contains(line, "Can't allocate required memory"):
			kind = ErrorMemory
		case strings.HasPrefix(line, "ERROR:") && strings.Contains(line, "Wrong password"):
			kind = ErrorPassword
		case strings.HasPrefix(line, "ERROR: Unsupported Method"):
			kind = ErrorUnsupported
		default:
			continue
		}
		// Of several, memory says most, then the password.
		if fault == nil || kind == ErrorMemory || kind == ErrorPassword && fault.Kind == ErrorUnsupported {
			fault = &ContainerError{kind, "7-Zip: " + kind}
		}
	}
	switch {
	case fault != nil:
		return fault
	case code == exitMemory:
		return &ContainerError{ErrorMemory, "7-Zip ran out of memory"}
	case code == exitFatal:
		return &ContainerError{ErrorCorrupt, "7-Zip cannot read it"}
	}
	// A signal, or a status that says nothing of the container.
	return fmt.Errorf("inspect: 7-zip: %w", failure())
}

// parseListing reads the output of `7z l -slt`: a block on the archive, a line of dashes, and a block for each entry,
// of "name = value" lines. said are the lines that report errors.
//
// An archive's comment is printed as it is, over many lines, in the first block, and can hold anything, a line of
// dashes and entries of its own among it. So entries are those after the last line of dashes, and of the archive's own
// values, which come before its comment, the first of each name counts. A value of an entry never spans lines.
func parseListing(r io.Reader, limits Limits) (l Listing, said []string, err error) {
	lines := bufio.NewScanner(r)
	lines.Buffer(make([]byte, 64<<10), maxLine)
	lines.Split(lineFeeds)
	var entry map[string]string
	var total int64
	var declared int64 // by the archive's own block
	inEntries, atArchive := false, false
	seen := map[string]bool{}
	end := func() error {
		if entry == nil {
			return nil
		}
		e := Entry{Name: entry["Path"], Size: -1, Encrypted: entry["Encrypted"] == "+",
			Dir:  entry["Folder"] == "+" || strings.HasPrefix(entry["Attributes"], "D") || entry["Type"] == "directory",
			Link: entry["Symbolic Link"] != "" || strings.Contains(entry["Characteristics"], "Link:")}
		if n, err := strconv.ParseInt(entry["Size"], 10, 64); err == nil && n >= 0 {
			e.Size = n
		}
		if n, err := strconv.ParseUint(entry["CRC"], 16, 32); err == nil {
			e.CRC = uint32(n)
		}
		// XAR names each entry's type, and gives no size to one with no content of its own: a directory, a link, a pipe,
		// an empty file.
		if e.Dir || entry["Type"] != "" && entry["Size"] == "" {
			e.Size = 0
		}
		l.Dictionary = max(l.Dictionary, dictionary(entry["Method"]))
		entry = nil
		if len(l.Entries) >= limits.Entries {
			return &ContainerError{ErrorEntries, "more entries than the limit"}
		}
		if e.Size > limits.Size-total {
			return &ContainerError{ErrorSize, "expands to more than the limit"}
		}
		total += max(e.Size, 0)
		l.Entries = append(l.Entries, e)
		return nil
	}
	for lines.Scan() {
		line := lines.Text()
		key, value, is := strings.Cut(line, " = ")
		if !is {
			key, is = strings.CutSuffix(line, " =") // an empty value
		}
		switch {
		case !inEntries && line == "--":
			atArchive = true
		case line == "----------":
			inEntries, entry, total = true, nil, 0
			l.Entries, l.Dictionary = nil, declared
		case !inEntries && is && atArchive && !seen[key]:
			seen[key] = true
			n, err := strconv.ParseInt(value, 10, 64)
			switch {
			case key == "Offset" && err == nil:
				l.Offset = n
			case key == "Physical Size" && err == nil:
				l.Size = n
			case key == "Method":
				declared = dictionary(value)
				l.Dictionary = declared
			}
		case inEntries && is:
			// An entry starts at its name; a format with one unnamed entry starts at whatever it says first.
			if entry == nil {
				entry = map[string]string{}
			}
			entry[key] = value
		case inEntries && line == "":
			if err := end(); err != nil {
				return Listing{}, said, err
			}
		case strings.Contains(line, "ERROR") || strings.Contains(line, "Can't allocate"):
			said = append(said, line)
		}
	}
	if err := lines.Err(); err != nil {
		return Listing{}, said, fmt.Errorf("inspect: 7-zip's listing: %w", err)
	}
	return l, said, end()
}

// lineFeeds splits at line feeds and nothing else: a name may end in a carriage return.
func lineFeeds(data []byte, atEOF bool) (advance int, token []byte, err error) {
	if i := bytes.IndexByte(data, '\n'); i >= 0 {
		return i + 1, data[:i], nil
	}
	if atEOF && len(data) > 0 {
		return len(data), data, nil
	}
	return 0, nil, nil
}

// dictionary is the largest a method names, such as "LZMA2:24" (2^24 bytes), "LZMA:1536k" or "PPMD:o6:mem192m".
func dictionary(method string) int64 {
	var largest int64
	for _, one := range strings.Fields(method) {
		name, params, _ := strings.Cut(one, ":")
		if isRARVersion(name) {
			for _, p := range strings.Split(params, ":") {
				largest = max(largest, rarDictionary(p))
			}
			continue
		}
		if name != "LZMA" && name != "LZMA2" && name != "PPMD" {
			continue
		}
		for i, p := range strings.Split(params, ":") {
			if name == "PPMD" {
				var found bool
				if p, found = strings.CutPrefix(p, "mem"); !found {
					continue
				}
			} else if i > 0 {
				break
			}
			largest = max(largest, sizeOf(p))
		}
	}
	return largest
}

// sizeOf reads a size as 7-Zip writes it: a power of two by its exponent, or a number with a unit.
func sizeOf(s string) int64 {
	if s == "" {
		return 0
	}
	shift := -1
	switch s[len(s)-1] {
	case 'b':
		shift = 0
	case 'k':
		shift = 10
	case 'm':
		shift = 20
	case 'g':
		shift = 30
	}
	if shift >= 0 {
		s = s[:len(s)-1]
	}
	n, err := strconv.ParseInt(s, 10, 64)
	switch {
	case err != nil || n < 0:
		return 0
	case shift < 0:
		return 1 << min(n, 62)
	}
	return min(n, math.MaxInt64>>shift) << shift
}

// extract has 7-Zip write every entry's content, divides it by the listed sizes, and sends it on. An error is a failure
// to do that; a fault of the container goes to the client in the trailer.
func (j *job) extract(w http.ResponseWriter, l Listing) error {
	out := tar.NewWriter(w)
	t := trailer{Layout: l.Layout}
	err := j.entries(l, func(h *tar.Header, piece []byte) error {
		j.idle.busy()
		if h.PAXRecords[entryRecord] != "" {
			t.Entries++
		}
		if err := out.WriteHeader(h); err != nil {
			return err
		}
		n, err := out.Write(piece)
		t.Bytes += int64(n)
		return err
	})
	if !errors.As(err, &t.Error) && err != nil {
		return err
	}
	j.idle.busy()
	if err := out.Close(); err != nil {
		return err
	}
	return json.NewEncoder(w).Encode(t)
}

// entries runs the extraction and calls send for each piece of each entry. It reads the archive in the runs that plan
// divides it into: one, unless the entries need several passwords.
func (j *job) entries(l Listing, send func(*tar.Header, []byte) error) error {
	// A size that is not known can be divided from no other: the entry must be the only one with content.
	unsized, files := false, 0
	for _, e := range l.Entries {
		if !e.Dir && e.Size != 0 {
			files++
			unsized = unsized || e.Size < 0
		}
	}
	if unsized && files > 1 {
		return &ContainerError{ErrorCorrupt, "entries whose sizes are not given"}
	}
	groups, err := j.plan(l)
	if err != nil {
		return err
	}
	for _, g := range groups {
		if g.unopened {
			// Nothing is sent of the entry, nor of those after it: the walk is over there.
			return &ContainerError{ErrorPassword, "no password opens an entry"}
		}
		if err := j.run(l.Entries[g.from:g.to], g, send); err != nil {
			return err
		}
	}
	return nil
}

// run has 7-Zip write the content of the entries of one group, divides it by their listed sizes, and sends it on.
func (j *job) run(entries []Entry, g group, send func(*tar.Header, []byte) error) error {
	files := 0
	for _, e := range entries {
		if !e.Dir && e.Size != 0 {
			files++
		}
	}
	var p *running
	if files > 0 {
		var err error
		j.password = g.password
		if p, err = j.startOn([]string{"x", "-so"}, g.names); err != nil {
			return err
		}
		defer p.close()
	}
	buf := make([]byte, pieceSize)
	short := false
	for _, e := range entries {
		record, err := json.Marshal(e)
		if err != nil {
			return err
		}
		left := e.Size
		if left < 0 {
			left = math.MaxInt64
		}
		for first := true; ; first = false {
			n := 0
			if left > 0 {
				n, err = io.ReadFull(p, buf[:min(left, pieceSize)])
				switch {
				case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF):
					short = e.Size >= 0
					left = int64(n)
				case err != nil:
					return err
				}
				left -= int64(n)
			}
			records := map[string]string{}
			if first {
				records[entryRecord] = string(record)
			}
			if left > 0 {
				records[moreRecord] = "1"
			}
			h := &tar.Header{Name: "entry", Mode: 0o600, Size: int64(n), PAXRecords: records, Format: tar.FormatPAX}
			if err := send(h, buf[:n]); err != nil {
				return err
			}
			if left <= 0 {
				break
			}
		}
		if short {
			break
		}
	}
	if p == nil {
		return nil
	}
	// Nothing may be left over: what was divided by the listed sizes would then not be what was listed.
	over, err := io.Copy(io.Discard, p)
	if err != nil {
		return err
	}
	if err := p.wait(j.ctx, nil); err != nil {
		return err
	}
	if short || over > 0 {
		return &ContainerError{ErrorCorrupt, "its content is not of the sizes listed"}
	}
	return nil
}

// isRARVersion reports the first field of a RAR's method, such as "v6" in "v6:m0:128K".
func isRARVersion(s string) bool {
	if len(s) < 2 || s[0] != 'v' {
		return false
	}
	_, err := strconv.Atoi(s[1:])
	return err == nil
}

// rarDictionary is a RAR's dictionary as its method names it: a number and a capital unit, such as "128K" or "4G".
func rarDictionary(s string) int64 {
	if len(s) < 2 {
		return 0
	}
	shift := 0
	switch s[len(s)-1] {
	case 'K':
		shift = 10
	case 'M':
		shift = 20
	case 'G':
		shift = 30
	default:
		return 0
	}
	n, err := strconv.ParseInt(s[:len(s)-1], 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return min(n, math.MaxInt64>>shift) << shift
}
