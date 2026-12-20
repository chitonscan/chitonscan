package inspect

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The supervisor's side of /rar: 7-Zip lists a RAR, which it can without the RAR decoders, and the operator's command
// extracts it into a directory of the job's scratch. What it wrote is sent on, once it is checked against the listing.

const (
	// maxOffsets is the most Rar! marks a request may offer. A program with more, none of them a RAR, is not read.
	maxOffsets = 16
	// versionWait is how long the command may take to print its version.
	versionWait = 30 * time.Second
	// scratchCheck is how often what the command has written is added up.
	scratchCheck = 20 * time.Millisecond
	// versionKept is how much of what the command prints with no arguments is read.
	versionKept = 16 << 10
)

// The two formats of a RAR, by the name 7-Zip gives them, and the mark each starts with.
const (
	sevenZipRAR4 = "Rar"
	sevenZipRAR5 = "Rar5"
)

var (
	rar4Mark = []byte("Rar!\x1a\x07\x00")
	rar5Mark = []byte("Rar!\x1a\x07\x01\x00")
)

// The statuses `unrar` ends with, which a command standing in for it is to keep.
const (
	rarWarning  = 1
	rarFatal    = 2
	rarChecksum = 3
	rarMemory   = 8
	rarNoFiles  = 10
	rarPassword = 11
)

// errRARTimeout ends a run of the command that has taken longer than rar_timeout.
var errRARTimeout = errors.New("inspect: the RAR command ran past rar_timeout")

// rarAsk is what a request to /rar asks.
type rarAsk struct {
	command    string
	passwords  []string
	limits     Limits
	runTimeout time.Duration
	scratch    int64
	offsets    []int64 // of the Rar! marks of a program; none for an artefact that is a RAR itself
	list       bool
}

// rarRequest reads what a request asks.
func rarRequest(r *http.Request) (rarAsk, error) {
	var ask rarAsk
	var err error
	if ask.passwords, ask.limits, err = limitsRequest(r); err != nil {
		return ask, err
	}
	q := r.URL.Query()
	ask.list = q.Get("list") != ""
	ask.command = q.Get("command")
	if !ask.list && (!filepath.IsAbs(ask.command) || strings.ContainsRune(ask.command, 0)) {
		return ask, errors.New("inspect: the RAR command is not an absolute path")
	}
	if !ask.list {
		var err1, err2 error
		ask.runTimeout, err1 = time.ParseDuration(q.Get("rar_timeout"))
		ask.scratch, err2 = strconv.ParseInt(q.Get("rar_scratch"), 10, 64)
		if err1 != nil || err2 != nil || ask.runTimeout <= 0 || ask.scratch <= 0 {
			return ask, errors.New("inspect: a RAR run needs rar_timeout and rar_scratch")
		}
	}
	if v := q.Get("offsets"); v != "" {
		for _, s := range strings.Split(v, ",") {
			n, err := strconv.ParseInt(s, 10, 64)
			if err != nil || n < 0 || len(ask.offsets) >= maxOffsets {
				return ask, errors.New("inspect: offsets that are not a short list of numbers")
			}
			ask.offsets = append(ask.offsets, n)
		}
	}
	return ask, nil
}

// rar answers /rar.
func (s *Supervisor) rar(w http.ResponseWriter, r *http.Request) {
	timeout, err := requestTimeout(r)
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, err)
		return
	}
	ask, err := rarRequest(r)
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
	j := &job{s: s, ctx: ctx, dir: dir, passwords: ask.passwords, limits: ask.limits, idle: idle{timer, timeout}}

	err = j.store(progress{r.Body, http.NewResponseController(w).SetReadDeadline, timer, timeout})
	var found rarFound
	if err == nil {
		found, err = j.confirm(ask)
	}
	if cause := context.Cause(ctx); cause != nil {
		err = cause
	}
	var fault *ContainerError
	switch {
	case errors.As(err, &fault):
		s.refuse(w, j, fault)
	case err != nil:
		s.fail(w, r, http.StatusInternalServerError, err)
	case ask.list && found.late != nil:
		s.refuse(w, j, found.late)
	case ask.list:
		j.idle.busy()
		s.answer(w, found.listing)
	default:
		s.extractRAR(w, r, j, ask, found)
	}
}

// refuse answers that the container is at fault, or past a limit.
func (s *Supervisor) refuse(w http.ResponseWriter, j *job, fault *ContainerError) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnprocessableEntity)
	j.idle.busy()
	if err := json.NewEncoder(w).Encode(fault); err != nil {
		s.cfg.Log.Debug("answering", "error", err)
	}
}

// rarFound is the RAR a request is about, once it is chosen.
type rarFound struct {
	file    string  // the file the listing and the command read: the tail from the RAR's offset
	listing Listing // with the offset and size within the artefact
	late    *ContainerError
}

// confirm finds the RAR: the artefact itself, or the first of the offered offsets from which 7-Zip lists one. A
// listing that stops with an error is kept, with what it listed, as a RAR cut short or damaged.
func (j *job) confirm(ask rarAsk) (rarFound, error) {
	offsets, program := ask.offsets, len(ask.offsets) > 0
	if !program {
		offsets = []int64{0}
	}
	for n, off := range offsets {
		file, err := j.tail(off, n)
		if err != nil {
			return rarFound{}, err
		}
		format := rarFormat(file)
		if format == "" {
			if !program {
				return rarFound{}, &ContainerError{ErrorCorrupt, "it does not start as a RAR"}
			}
			continue
		}
		j.format, j.file = format, file
		var l Listing
		err = j.eachPassword(func() (err error) { l, err = j.listRAR(); return err })
		var fault *ContainerError
		switch {
		case err == nil:
		case errors.As(err, &fault) && fault.Kind == ErrorCorrupt && (!program || l.Size > 0 || len(l.Entries) > 0):
			// Cut short or damaged, but 7-Zip finds it: what the command can read of it is still scanned.
		case errors.As(err, &fault) && program && fault.Kind == ErrorUnsupported:
			continue
		case errors.As(err, &fault) && program && fault.Kind == ErrorCorrupt:
			continue // a mark that no listing confirms
		default:
			return rarFound{}, err
		}
		if program && l.Offset != 0 {
			continue // 7-Zip looked past the mark for one: the archive is not at the mark
		}
		l.Offset += off
		return rarFound{file: file, listing: l, late: fault}, nil
	}
	return rarFound{}, &ContainerError{ErrorNoRAR, "no mark offered is a RAR"}
}

// tail is the file from off to the end of the artefact, in scratch: the artefact itself for the offset 0.
func (j *job) tail(off int64, n int) (string, error) {
	whole := filepath.Join(j.dir, "container")
	if off == 0 {
		return whole, nil
	}
	src, err := os.Open(whole) //nolint:gosec // the job's own scratch
	if err != nil {
		return "", err
	}
	defer func() { _ = src.Close() }()
	info, err := src.Stat()
	if err != nil {
		return "", err
	}
	name := filepath.Join(j.dir, "tail-"+strconv.Itoa(n))
	dst, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // as above
	if err != nil {
		return "", err
	}
	if off < info.Size() {
		_, err = io.Copy(dst, io.NewSectionReader(src, off, info.Size()-off))
	}
	return name, errors.Join(err, dst.Close())
}

// rarFormat is the format a file starts as, by its mark; "" for neither.
func rarFormat(file string) string {
	f, err := os.Open(file) //nolint:gosec // the job's own scratch
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	head := make([]byte, len(rar5Mark))
	n, _ := io.ReadFull(f, head)
	switch head = head[:n]; {
	case bytes.HasPrefix(head, rar5Mark):
		return sevenZipRAR5
	case bytes.HasPrefix(head, rar4Mark):
		return sevenZipRAR4
	}
	return ""
}

// listRAR is list for a RAR: one that 7-Zip lists up to an error gives what it listed with that error.
func (j *job) listRAR() (Listing, error) {
	p, err := j.start("l", "-slt")
	if err != nil {
		return Listing{}, err
	}
	defer p.close()
	l, said, err := parseListing(p, j.limits)
	if err != nil {
		return Listing{}, err
	}
	err = p.wait(j.ctx, said)
	if l.Dictionary > j.limits.Memory {
		return Listing{}, &ContainerError{ErrorMemory, "a dictionary larger than the limit"}
	}
	return l, err
}

// A file the command wrote.
type rarFile struct {
	path string // within the directory, with slashes
	size int64
}

// extractRAR runs the command, checks what it wrote against the listing, and sends the files on.
func (s *Supervisor) extractRAR(w http.ResponseWriter, r *http.Request, j *job, ask rarAsk, found rarFound) {
	version, err := s.rarVersion(j.ctx, ask.command, j.limits.Memory)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	var files []rarFile
	var fault *ContainerError
	err = j.eachPassword(func() (err error) { files, fault, err = j.runRAR(ask, found); return err })
	var early *ContainerError
	switch {
	case errors.As(err, &early):
		s.refuse(w, j, early)
		return
	case err != nil:
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	if found.late != nil && fault == nil {
		fault = found.late
	}
	w.Header().Set("Content-Type", "application/x-tar")
	w.Header().Set(dictionaryHeader, strconv.FormatInt(found.listing.Dictionary, 10))
	w.Header().Set(versionHeader, version)
	if err := j.sendRAR(w, files, found.listing.Layout, fault); err != nil {
		// The answer has begun: it is left without its trailer, which the client takes for a failure.
		s.cfg.Log.Warn("inspector request failed", "path", r.URL.Path, "error", err)
	}
}

// runRAR has the command extract the RAR into a directory of its own. It gives the files written; a fault of the RAR
// that is known only once the command has run, such as a file that was listed and is missing; or an error, which is
// a *ContainerError when the RAR is past a limit or is encrypted, since no files are sent then.
func (j *job) runRAR(ask rarAsk, found rarFound) ([]rarFile, *ContainerError, error) {
	out := filepath.Join(j.dir, "out")
	if err := os.RemoveAll(out); err != nil { // what an earlier password's run wrote
		return nil, nil, err
	}
	if err := os.Mkdir(out, 0o700); err != nil {
		return nil, nil, err
	}
	inR, inW, err := os.Pipe()
	if err != nil {
		return nil, nil, err
	}
	// The password, or an empty line, is short enough to be taken by the pipe's buffer whether or not it is ever read.
	_, err = io.WriteString(inW, j.password+"\n")
	err = errors.Join(err, inW.Close())
	defer func() { _ = inR.Close() }()
	if err != nil {
		return nil, nil, err
	}
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = null.Close() }()

	password := "-p-"
	if j.password != "" {
		password = "-p"
	}
	args := []string{"-as=" + strconv.FormatInt(j.limits.Memory+sevenZipHeadroom, 10), "-utf8", ask.command,
		"x", "-y", "-ai", "-ol-", "-or", "-mt1", password, found.file, out + "/"}
	p, err := start(j.s.cfg.Exec, j.dir, inR, null, args[0], args[1:]...)
	if err != nil {
		return nil, nil, err
	}
	// The command is limited by rar_timeout, not by the request's: it makes no bytes of the answer while it runs.
	j.idle.busy()
	ctx, cancel := context.WithTimeoutCause(j.ctx, ask.runTimeout, errRARTimeout)
	defer cancel()
	defer context.AfterFunc(ctx, p.kill)()
	over := make(chan struct{})
	go func() {
		tick := time.NewTicker(scratchCheck)
		defer tick.Stop()
		for {
			select {
			case <-p.exited:
				return
			case <-ctx.Done():
				return
			case <-tick.C:
				if written(out) > ask.scratch {
					close(over)
					p.kill()
					return
				}
			}
		}
	}()
	select {
	case <-p.exited:
	case <-ctx.Done():
	}
	p.kill() // it is over, or must be
	select {
	case <-over:
		return nil, nil, &ContainerError{ErrorSize, "the command wrote more than rar_scratch"}
	default:
	}
	if err := context.Cause(ctx); err != nil && ctx.Err() != nil {
		return nil, nil, err
	}
	if written(out) > ask.scratch { // one that was written between two looks
		return nil, nil, &ContainerError{ErrorSize, "the command wrote more than rar_scratch"}
	}
	code := 0
	var exit *exec.ExitError
	switch {
	case errors.As(p.err, &exit):
		code = exit.ExitCode() // -1 for a signal
	case p.err != nil:
		return nil, nil, fmt.Errorf("inspect: the RAR command: %w", p.failure())
	}
	var fault *ContainerError
	switch code {
	case 0:
	case rarPassword:
		return nil, nil, &ContainerError{ErrorPassword, "the RAR command wants a password"}
	case rarMemory:
		return nil, nil, &ContainerError{ErrorMemory, "the RAR command ran out of memory"}
	case rarChecksum:
		// A RAR4 whose files are encrypted cannot tell a wrong password from a damaged file: both are a checksum.
		if slices.ContainsFunc(found.listing.Entries, func(e Entry) bool { return e.Encrypted }) {
			return nil, nil, &ContainerError{ErrorPassword, "the RAR command wants a password, or another"}
		}
		fault = &ContainerError{ErrorCorrupt, "the RAR command cannot read all of it"}
	case rarWarning, rarFatal, rarNoFiles:
		fault = &ContainerError{ErrorCorrupt, "the RAR command cannot read all of it"}
	default:
		return nil, nil, fmt.Errorf("inspect: the RAR command: %w", p.failure())
	}
	files, err := regularFiles(out)
	if err != nil {
		return nil, nil, err
	}
	if fault == nil {
		fault = matches(found.listing.Entries, files)
	}
	return files, fault, nil
}

// written is the size of the regular files under dir, as far as they can be read.
func written(dir string) int64 {
	var n int64
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if info, err := d.Info(); err == nil {
				n += info.Size()
			}
		}
		return nil
	})
	return n
}

// regularFiles are the regular files under dir, in name order. Anything else the command made is not read.
func regularFiles(dir string) ([]rarFile, error) {
	var files []rarFile
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		info, err := d.Info() // from Lstat: a link is not followed
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		files = append(files, rarFile{filepath.ToSlash(rel), info.Size()})
		return nil
	})
	sort.Slice(files, func(i, j int) bool { return files[i].path < files[j].path })
	return files, err
}

// matches checks that every entry the listing names, but for directories and links, is a file the command wrote, of its
// name and size. A name listed twice is the name and then the name the command gives the second: `a(1).txt` for
// `a.txt`.
func matches(listed []Entry, files []rarFile) *ContainerError {
	have := map[string]int64{}
	for _, f := range files {
		have[f.path] = f.size
	}
	for _, e := range listed {
		if e.Dir || e.Link {
			continue
		}
		name := strings.ReplaceAll(e.Name, "\\", "/")
		found := false
		for k := 0; k < len(listed)+1; k++ {
			candidate := name
			if k > 0 {
				ext := filepath.Ext(name)
				candidate = strings.TrimSuffix(name, ext) + "(" + strconv.Itoa(k) + ")" + ext
			}
			if size, ok := have[candidate]; ok {
				if size == e.Size {
					delete(have, candidate)
					found = true
				}
				break
			}
		}
		if !found {
			return &ContainerError{ErrorCorrupt, "a file the listing names is missing or short"}
		}
	}
	return nil
}

// sendRAR sends the files as the entries of the answer, then the trailer: with the fault, if there is one.
func (j *job) sendRAR(w http.ResponseWriter, files []rarFile, layout Layout, fault *ContainerError) error {
	out := tar.NewWriter(w)
	t := trailer{Layout: layout, Error: fault}
	buf := make([]byte, pieceSize)
	j.idle.busy()
	for _, f := range files {
		in, err := os.Open(filepath.Join(j.dir, "out", filepath.FromSlash(f.path))) //nolint:gosec // the job's own scratch
		if err != nil {
			return err
		}
		err = sendFile(out, &t, in, Entry{Name: f.path, Size: f.size}, buf)
		if err = errors.Join(err, in.Close()); err != nil {
			return err
		}
	}
	if err := out.Close(); err != nil {
		return err
	}
	return json.NewEncoder(w).Encode(t)
}

// sendFile sends one file as an entry of the answer, in pieces.
func sendFile(out *tar.Writer, t *trailer, in io.Reader, e Entry, buf []byte) error {
	record, err := json.Marshal(e)
	if err != nil {
		return err
	}
	left := e.Size
	for first := true; ; first = false {
		n, err := io.ReadFull(in, buf[:min(left, int64(len(buf)))])
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			return err
		}
		if int64(n) < min(left, int64(len(buf))) {
			return fmt.Errorf("inspect: %q is shorter than it was", e.Name)
		}
		left -= int64(n)
		records := map[string]string{}
		if first {
			records[entryRecord] = string(record)
			t.Entries++
		}
		if left > 0 {
			records[moreRecord] = "1"
		}
		h := &tar.Header{Name: "entry", Mode: 0o600, Size: int64(n), PAXRecords: records, Format: tar.FormatPAX}
		if err := out.WriteHeader(h); err != nil {
			return err
		}
		m, err := out.Write(buf[:n])
		t.Bytes += int64(m)
		if err != nil || left <= 0 {
			return err
		}
	}
}

// rarVersionOf answers GET /versions?rar=COMMAND&memory=BYTES: {"rar": the command's version}.
func (s *Supervisor) rarVersionOf(w http.ResponseWriter, r *http.Request, command string) {
	memory, err := strconv.ParseInt(r.URL.Query().Get("memory"), 10, 64)
	if err != nil || memory < 0 || memory > math.MaxInt64-sevenZipHeadroom || !filepath.IsAbs(command) {
		s.fail(w, r, http.StatusBadRequest, errors.New("inspect: the RAR command is not an absolute path, or has no limit"))
		return
	}
	version, err := s.rarVersion(r.Context(), command, memory)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	s.answer(w, map[string]string{"rar": version})
}

// rarVersion is the version of the command: the first line that is not empty of what it prints with no arguments. It
// is asked of each path once.
func (s *Supervisor) rarVersion(ctx context.Context, command string, memory int64) (string, error) {
	s.rarMu.Lock()
	defer s.rarMu.Unlock()
	if v, ok := s.rarVersions[command]; ok {
		return v, nil
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		return "", err
	}
	defer func() { _ = outR.Close() }()
	args := []string{"-as=" + strconv.FormatInt(memory+sevenZipHeadroom, 10), "-utf8", command}
	p, err := start(s.cfg.Exec, s.cfg.WorkDir, nil, outW, args[0], args[1:]...)
	_ = outW.Close()
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, versionWait)
	defer cancel()
	defer context.AfterFunc(ctx, p.kill)()
	said, _ := io.ReadAll(io.LimitReader(outR, versionKept))
	p.kill()
	for _, line := range strings.Split(string(said), "\n") {
		// A header holds printable ASCII only.
		line = strings.TrimSpace(strings.Map(func(r rune) rune {
			if r < 0x20 || r > 0x7e {
				return -1
			}
			return r
		}, line))
		if line != "" {
			s.rarVersions[command] = line
			return line, nil
		}
	}
	return "", fmt.Errorf("inspect: the RAR command prints no version: %w", p.failure())
}
