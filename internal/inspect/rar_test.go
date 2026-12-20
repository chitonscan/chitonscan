package inspect

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/obs"
)

// fakeRAR is the operator's command: given the archive and a directory, it writes what the script says.
func fakeRAR() {
	if len(os.Args) == 1 {
		fmt.Println("\nUNRAR 99.00 freeware (test)      Copyright\n\nUsage: unrar <command>")
		return
	}
	password, _ := io.ReadAll(os.Stdin)
	mark("../rarpassword", string(password))
	mark("../rarargs", strings.Join(os.Args[1:], " "))
	s, ok := scriptOf(os.Args[len(os.Args)-2])
	if !ok {
		os.Exit(7)
	}
	out := os.Args[len(os.Args)-1]
	for name, content := range s.Files {
		path := filepath.Join(out, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil { //nolint:gosec // the test's own directory
			os.Exit(7)
		}
		_ = os.WriteFile(path, []byte(content), 0o600) //nolint:gosec // the test's own directory
	}
	if s.RARHang {
		hang()
	}
	os.Exit(s.RARExit)
}

// rarOf is a RAR as the fakes read it: its mark, and then the script.
func rarOf(t *testing.T, mark []byte, s script) []byte {
	t.Helper()
	b, err := io.ReadAll(scripted(t, s))
	if err != nil {
		t.Fatal(err)
	}
	return append(append([]byte{}, mark...), b...)
}

func rarJob(t *testing.T) Container {
	t.Helper()
	return Container{Format: FormatRAR, Limits: wide, Command: standIn(t, shortDir(t), "fake-rar"),
		RARTimeout: 10 * time.Second, RARScratch: 1 << 20}
}

func TestRAR(t *testing.T) {
	i := fakes(t, 10*time.Second)
	job := rarJob(t)
	s := script{Listing: listing("d/", "a 3", "d/b 4", "empty 0"),
		Files: map[string]string{"a": "aaa", "d/b": "bbbb", "empty": ""}}

	c, err := i.client.OpenContainer(t.Context(), bytes.NewReader(rarOf(t, rar5Mark, s)), job)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := c.(Versioned); !ok || v.Version() != "UNRAR 99.00 freeware (test)      Copyright" {
		t.Errorf("version %v", c)
	}
	_ = c.Close()
	got, layout, err := read(t, i, bytes.NewReader(rarOf(t, rar5Mark, s)), job)
	if want := "a=aaa d/b=bbbb empty="; err != nil || strings.Join(got, " ") != want {
		t.Errorf("%q, %v", got, err)
	}
	if layout != (Layout{Offset: 5, Size: 100}) {
		t.Errorf("layout %+v", layout)
	}
	args, _ := os.ReadFile(i.work + "/rarargs")
	sevenArgs, _ := os.ReadFile(i.work + "/args")
	password, _ := os.ReadFile(i.work + "/rarpassword")
	if !strings.HasPrefix(string(args), "x -y -ai -ol- -or -mt1 -p- ") || !strings.HasSuffix(string(args), "/out/") ||
		!strings.Contains(string(sevenArgs), "-tRar5 ") || string(password) != "\n" {
		t.Errorf("args %q, 7-Zip %q, password %q", args, sevenArgs, password)
	}

	// RAR4 is told to 7-Zip as such, and a password goes by standard input.
	job.Passwords = []obs.Secret{"sec ret"}
	if _, _, err := read(t, i, bytes.NewReader(rarOf(t, rar4Mark, s)), job); err != nil {
		t.Error(err)
	}
	args, _ = os.ReadFile(i.work + "/rarargs")
	sevenArgs, _ = os.ReadFile(i.work + "/args")
	password, _ = os.ReadFile(i.work + "/rarpassword")
	if !strings.HasPrefix(string(args), "x -y -ai -ol- -or -mt1 -p ") || strings.Contains(string(args), "sec ret") ||
		!strings.Contains(string(sevenArgs), "-tRar -- ") || string(password) != "sec ret\n" {
		t.Errorf("args %q, 7-Zip %q, password %q", args, sevenArgs, password)
	}

	l, err := i.client.ListContainer(t.Context(), bytes.NewReader(rarOf(t, rar5Mark, s)), rarJob(t))
	if err != nil || len(l.Entries) != 4 || l.Offset != 5 {
		t.Errorf("listing %+v, %v", l, err)
	}
	scratchEmpty(t, i.work)
}

func TestRARNeedsItsMark(t *testing.T) {
	i := fakes(t, 10*time.Second)
	s := script{Listing: listing("a 3"), Files: map[string]string{"a": "aaa"}}
	for name, body := range map[string][]byte{
		"no mark":     append([]byte("Rar!\x1a\x07"), scripted2(t, s)...),
		"a short one": []byte("Rar!"),
		"a ZIP":       append([]byte("PK\x03\x04"), scripted2(t, s)...),
	} {
		if _, _, err := read(t, i, bytes.NewReader(body), rarJob(t)); kind(err) != ErrorCorrupt {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func scripted2(t *testing.T, s script) []byte {
	t.Helper()
	b, _ := io.ReadAll(scripted(t, s))
	return b
}

func TestRARAppendedToAProgram(t *testing.T) {
	i := fakes(t, 10*time.Second)
	// The archive starts at the mark: 7-Zip reports no offset into the tail.
	good := script{Listing: strings.Replace(listing("a 3"), "Offset = 5", "Offset = 0", 1), Files: map[string]string{"a": "aaa"}}
	// A mark that no listing confirms, and then the RAR.
	notRAR := rarOf(t, rar4Mark, script{ListExit: 2, Errors: "Open ERROR: not an archive\n"})
	stub := bytes.Repeat([]byte("MZ stub "), 200)
	body := append(append(append([]byte{}, stub...), notRAR...), rarOf(t, rar5Mark, good)...)
	first, second := int64(len(stub)), int64(len(stub)+len(notRAR))

	job := rarJob(t)
	job.Offsets = []int64{first, second}
	got, layout, err := read(t, i, bytes.NewReader(body), job)
	if err != nil || strings.Join(got, " ") != "a=aaa" || layout.Offset != second {
		t.Errorf("%q, %+v, %v", got, layout, err)
	}

	// Offsets are tried in order: the first that is confirmed is used.
	job.Offsets = []int64{second, first}
	if _, layout, err := read(t, i, bytes.NewReader(body), job); err != nil || layout.Offset != second {
		t.Errorf("%+v, %v", layout, err)
	}

	// None confirmed, or none offered that is at a mark.
	job.Offsets = []int64{first}
	if _, _, err := read(t, i, bytes.NewReader(body), job); kind(err) != ErrorNoRAR {
		t.Errorf("one mark that is no RAR: %v", err)
	}
	// 7-Zip may look past a mark for an archive of its own: that one is not at the mark.
	past := rarOf(t, rar5Mark, script{Listing: listing("a 3"), Files: map[string]string{"a": "aaa"}})
	job.Offsets = []int64{0}
	if _, _, err := read(t, i, bytes.NewReader(past), job); kind(err) != ErrorNoRAR {
		t.Errorf("an archive past the mark: %v", err)
	}
	job.Offsets = []int64{0, 3}
	if _, _, err := read(t, i, bytes.NewReader(body), job); kind(err) != ErrorNoRAR {
		t.Errorf("offsets not at a mark: %v", err)
	}
	job.Offsets = []int64{int64(len(body)) + 10}
	if _, _, err := read(t, i, bytes.NewReader(body), job); kind(err) != ErrorNoRAR {
		t.Errorf("an offset past the end: %v", err)
	}
	scratchEmpty(t, i.work)
}

func TestRARFaults(t *testing.T) {
	i := fakes(t, 10*time.Second)
	two := listing("a 3", "b 4")
	both := map[string]string{"a": "aaa", "b": "bbbb"}
	for name, c := range map[string]struct {
		script script
		want   string
		got    string // what was read before the fault
	}{
		"a password":          {script: script{Listing: two, RARExit: rarPassword}, want: ErrorPassword},
		"memory":              {script: script{Listing: two, RARExit: rarMemory}, want: ErrorMemory},
		"a checksum":          {script: script{Listing: two, Files: map[string]string{"a": "aaa"}, RARExit: rarChecksum}, want: ErrorCorrupt, got: "a=aaa"},
		"a fatal error":       {script: script{Listing: two, Files: both, RARExit: rarFatal}, want: ErrorCorrupt, got: "a=aaa b=bbbb"},
		"a warning":           {script: script{Listing: two, Files: both, RARExit: rarWarning}, want: ErrorCorrupt, got: "a=aaa b=bbbb"},
		"no files":            {script: script{Listing: two, RARExit: rarNoFiles}, want: ErrorCorrupt},
		"another status":      {script: script{Listing: two, Files: both, RARExit: 7}, want: "failure"},
		"a file is missing":   {script: script{Listing: two, Files: map[string]string{"a": "aaa"}}, want: ErrorCorrupt, got: "a=aaa"},
		"a file is short":     {script: script{Listing: two, Files: map[string]string{"a": "aaa", "b": "bbb"}}, want: ErrorCorrupt, got: "a=aaa b=bbb"},
		"a listing error":     {script: script{Listing: two, Files: both, ListExit: 2, Errors: "ERROR: Unexpected end of archive\n"}, want: ErrorCorrupt, got: "a=aaa b=bbbb"},
		"dictionary too big":  {script: script{Listing: strings.ReplaceAll(two, "LZMA2:20", "LZMA2:31"), Files: both}, want: ErrorMemory},
		"nothing is a RAR":    {script: script{ListExit: 2, Errors: "Open ERROR: Cannot open the file\n"}, want: ErrorCorrupt},
		"a name used twice":   {script: script{Listing: listing("a 3", "a 3"), Files: map[string]string{"a": "aaa", "a(1)": "aaa"}}, got: "a=aaa a(1)=aaa"},
		"a name used by link": {script: script{Listing: listing("a 3"), Files: map[string]string{"a": "aaa", "extra": "x"}}, got: "a=aaa extra=x"},
	} {
		got, _, err := read(t, i, bytes.NewReader(rarOf(t, rar5Mark, c.script)), rarJob(t))
		if k := kind(err); k != c.want || strings.Join(got, " ") != c.got {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
}

func TestRARScratchIsBounded(t *testing.T) {
	i := fakes(t, 10*time.Second)
	job := rarJob(t)
	job.RARScratch = 1000
	s := script{Listing: listing("a 5000"), Files: map[string]string{"a": strings.Repeat("x", 5000)}, RARHang: true}
	start := time.Now()
	if _, _, err := read(t, i, bytes.NewReader(rarOf(t, rar5Mark, s)), job); kind(err) != ErrorSize {
		t.Errorf("%v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Errorf("took %v", time.Since(start))
	}
	scratchEmpty(t, i.work)
}

func TestRARTimeout(t *testing.T) {
	i := fakes(t, 10*time.Second)
	job := rarJob(t)
	job.RARTimeout = 300 * time.Millisecond
	s := script{Listing: listing("a 3"), Files: map[string]string{"a": "aaa"}, RARHang: true}
	start := time.Now()
	if _, _, err := read(t, i, bytes.NewReader(rarOf(t, rar5Mark, s)), job); kind(err) != "failure" {
		t.Errorf("%v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Errorf("took %v", time.Since(start))
	}
	scratchEmpty(t, i.work)
}

func TestRARNeedsItsLimits(t *testing.T) {
	i := fakes(t, 10*time.Second)
	for name, edit := range map[string]func(*Container){
		"no command":       func(c *Container) { c.Command = "unrar" },
		"no timeout":       func(c *Container) { c.RARTimeout = 0 },
		"no scratch":       func(c *Container) { c.RARScratch = 0 },
		"too many offsets": func(c *Container) { c.Offsets = make([]int64, maxOffsets+1) },
	} {
		job := rarJob(t)
		edit(&job)
		if _, _, err := read(t, i, bytes.NewReader(rarOf(t, rar5Mark, script{Listing: listing("a 0")})), job); err == nil || kind(err) != "failure" {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The command's version is asked on its own, for the scan profile, and the question is checked.
func TestRARVersionAsked(t *testing.T) {
	i := fakes(t, 10*time.Second)
	command := standIn(t, shortDir(t), "fake-rar")
	got, err := i.client.RARVersion(t.Context(), command, 1<<20)
	if err != nil || got != "UNRAR 99.00 freeware (test)      Copyright" {
		t.Errorf("%q, %v", got, err)
	}
	if _, err := i.client.RARVersion(t.Context(), "relative/unrar", 1<<20); err == nil {
		t.Error("a relative command was run")
	}
	if _, err := i.client.RARVersion(t.Context(), command, -1); err == nil {
		t.Error("a negative memory limit was accepted")
	}
	if _, err := i.client.RARVersion(t.Context(), "/nonexistent/unrar", 1<<20); err == nil {
		t.Error("a missing command gave a version")
	}
}
