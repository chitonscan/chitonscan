package inspect

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"
	"time"

	"github.com/chitonscan/chitonscan/internal/obs"
)

// script is what the fake 7-Zip does, given to it as the container itself.
type script struct {
	Listing  string `json:",omitempty"` // what `l` prints
	Content  string `json:",omitempty"` // what `x` writes
	Repeat   int    `json:",omitempty"` // Content, this many times
	Errors   string `json:",omitempty"` // what either writes to standard error
	Exit     int    `json:",omitempty"` // and ends with
	ListExit int    `json:",omitempty"` // or `l` ends with
	Hang     string `json:",omitempty"` // the command that does nothing
	Killed   bool   `json:",omitempty"` // `x` ends by a signal

	// Entries, when given, are what the fake holds, and the fields above are not used: `l` lists them, `t` and `x` do
	// what they would with the password on standard input, and a name after the file selects them. An entry with a Key is
	// encrypted, and is opened only by that password; a HeaderKey is the password that opens the archive's headers.
	Entries   []fakeEntry `json:",omitempty"`
	HeaderKey string      `json:",omitempty"`

	// What the fake RAR command does, for a RAR: the file it is given starts with the mark, and then is this.
	Files   map[string]string `json:",omitempty"` // it writes these, by path
	RARExit int               `json:",omitempty"` // and ends with this
	RARHang bool              `json:",omitempty"` // or writes them and does nothing more
}

// scriptOf reads a script from the file a fake is given, which may have bytes before it, and is the first value in it.
func scriptOf(path string) (script, bool) {
	b, err := os.ReadFile(path) //nolint:gosec // the test's own file
	if err != nil {
		return script{}, false
	}
	if i := bytes.IndexByte(b, '{'); i >= 0 {
		b = b[i:]
	}
	var s script
	return s, json.NewDecoder(bytes.NewReader(b)).Decode(&s) == nil
}

// fakeEntry is an entry of a fake archive.
type fakeEntry struct{ Name, Data, Key string }

func fakeSevenZip() {
	if len(os.Args) == 1 {
		fmt.Println("\n7-Zip 99.01 (test) : Copyright\n\nUsage: 7z")
		return
	}
	file, names := os.Args[len(os.Args)-1], []string(nil)
	if at := slices.Index(os.Args, "--"); at >= 0 && at+1 < len(os.Args) {
		file, names = os.Args[at+1], os.Args[at+2:]
	}
	s, ok := scriptOf(file)
	if !ok {
		os.Exit(2)
	}
	password, _ := io.ReadAll(os.Stdin)
	mark("../password", string(password))
	mark("../args", strings.Join(os.Args[1:], " "))
	if f, err := os.OpenFile("../runs", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil { //nolint:gosec // the test's
		_, _ = fmt.Fprintf(f, "%s %q %q\n", os.Args[1], strings.TrimSpace(string(password)), names)
		_ = f.Close()
	}
	command := os.Args[1]
	if len(s.Entries) > 0 || s.HeaderKey != "" {
		fakeEntries(s, command, strings.TrimSpace(string(password)), names)
	}
	if s.Hang == command {
		hang()
	}
	fmt.Fprint(os.Stderr, s.Errors)
	exit := s.Exit
	if command == "l" {
		fmt.Print("7-Zip 99.01\n\n--\n" + s.Listing)
		if s.ListExit != 0 {
			exit = s.ListExit
		} else if exit != 0 {
			exit = 0 // a fault met only in extracting
		}
	} else {
		for range max(s.Repeat, 1) {
			fmt.Print(s.Content)
		}
		if s.Killed {
			_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
		}
	}
	os.Exit(exit)
}

// listing is a listing of entries, each "name size", or "name/" for a folder, or "name ?" for a size not given.
func listing(entries ...string) string {
	var b strings.Builder
	b.WriteString("Path = /work/container\nType = x\nOffset = 5\nPhysical Size = 100\n\n----------\n")
	for _, e := range entries {
		name, size, _ := strings.Cut(e, " ")
		folder := "-"
		if strings.HasSuffix(name, "/") {
			name, folder = strings.TrimSuffix(name, "/"), "+"
		}
		fmt.Fprintf(&b, "Path = %s\nFolder = %s\nSize = %s\nMethod = LZMA2:20\n\n", name, folder, strings.Trim(size, "?"))
	}
	return b.String()
}

var wide = Limits{Entries: 100, Size: 1 << 30, Memory: 1 << 30}

func scripted(t *testing.T, s script) io.Reader {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.NewReader(b)
}

// read opens a container and reads it through: each entry as "name=content", and how it ended.
func read(t *testing.T, i inspector, src io.Reader, job Container) (got []string, layout Layout, err error) {
	t.Helper()
	c, err := i.client.OpenContainer(t.Context(), src, job)
	if err != nil {
		return nil, Layout{}, err
	}
	defer func() { _ = c.Close() }()
	for {
		e, r, err := c.Next()
		if errors.Is(err, io.EOF) {
			return got, c.Layout(), nil
		}
		if err != nil {
			return got, Layout{}, err
		}
		b, err := io.ReadAll(r)
		if err != nil {
			return got, Layout{}, err
		}
		got = append(got, e.Name+"="+string(b))
	}
}

func kind(err error) string {
	var fault *ContainerError
	switch {
	case err == nil:
		return ""
	case errors.As(err, &fault):
		return fault.Kind
	}
	return "failure"
}

func TestContainer(t *testing.T) {
	i := fakes(t, 10*time.Second)
	job := Container{Format: Format7z, Limits: wide, Passwords: []obs.Secret{"sec ret"}}
	s := script{Listing: listing("d/", "a 3", "empty 0", "b 4"), Content: "aaabbbb"}

	got, layout, err := read(t, i, scripted(t, s), job)
	if want := []string{"d=", "a=aaa", "empty=", "b=bbbb"}; err != nil || !slices.Equal(got, want) {
		t.Errorf("%q, %v", got, err)
	}
	if layout != (Layout{Offset: 5, Size: 100}) {
		t.Errorf("layout %+v", layout)
	}
	password, _ := os.ReadFile(i.work + "/password")
	args, _ := os.ReadFile(i.work + "/args")
	if string(password) != "sec ret\n" || !strings.HasPrefix(string(args), "x -so -mmt1 -bd -sns -t7z -- ") ||
		strings.Contains(string(args), "sec ret") {
		t.Errorf("password %q, args %q", password, args)
	}

	l, err := i.client.ListContainer(t.Context(), scripted(t, s), job)
	if err != nil || len(l.Entries) != 4 || !l.Entries[0].Dir || l.Entries[1].Size != 3 || l.Dictionary != 1<<20 {
		t.Errorf("listing %+v, %v", l, err)
	}

	// An entry that is not read is passed over, and one past a piece's size comes whole.
	long := strings.Repeat("x", 3*pieceSize+5)
	big := script{Listing: listing(fmt.Sprintf("big %d", len(long)), "after 1"), Content: long + "y"}
	c, err := i.client.OpenContainer(t.Context(), scripted(t, big), job)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, _, err := c.Next(); err != nil {
		t.Fatal(err)
	}
	e, r, err := c.Next()
	b, _ := io.ReadAll(r)
	if err != nil || e.Name != "after" || string(b) != "y" {
		t.Errorf("%q %q %v", e.Name, b, err)
	}
	if got, _, err := read(t, i, scripted(t, big), job); err != nil || got[0] != "big="+long {
		t.Errorf("a long entry: %v", err)
	}
	// The one entry whose size is not given takes all there is.
	got, _, err = read(t, i, scripted(t, script{Listing: listing("u ?"), Content: long}), job)
	if err != nil || len(got) != 1 || got[0] != "u="+long {
		t.Errorf("an unsized entry: %v", err)
	}
	entries, err := os.ReadDir(i.work)
	if err != nil || slices.ContainsFunc(entries, func(e os.DirEntry) bool { return e.IsDir() }) {
		t.Errorf("scratch is left: %v %v", entries, err)
	}
}

func TestContainerFaults(t *testing.T) {
	i := fakes(t, 10*time.Second)
	two := listing("a 3", "b 4")
	for name, c := range map[string]struct {
		script script
		limits Limits
		want   string
	}{
		"short output":     {script: script{Listing: two, Content: "aaabb"}, want: ErrorCorrupt},
		"long output":      {script: script{Listing: two, Content: "aaabbbbc"}, want: ErrorCorrupt},
		"two unsized":      {script: script{Listing: listing("a ?", "b ?"), Content: "ab"}, want: ErrorCorrupt},
		"a bad checksum":   {script: script{Listing: two, Content: "aaabbbb", Exit: 2, Errors: "ERROR: CRC Failed : a\n"}, want: ErrorCorrupt},
		"a warning":        {script: script{Listing: two, Content: "aaabbbb", Exit: 1}},
		"wrong password":   {script: script{Listing: two, Exit: 2, Errors: "ERROR: Wrong password : a\n"}, want: ErrorPassword},
		"closed headers":   {script: script{ListExit: 2, Errors: "ERROR: x : Cannot open encrypted archive. Wrong password?\n"}, want: ErrorPassword},
		"not a container":  {script: script{ListExit: 2, Errors: "Open ERROR: Cannot open the file\n"}, want: ErrorCorrupt},
		"a method":         {script: script{Listing: two, Exit: 2, Errors: "ERROR: Unsupported Method : a\n"}, want: ErrorUnsupported},
		"no memory":        {script: script{ListExit: 2, Errors: "ERROR: Can't allocate required memory!\n"}, want: ErrorMemory},
		"status 8":         {script: script{ListExit: 8}, want: ErrorMemory},
		"a signal":         {script: script{Listing: two, Content: "aaabbbb", Killed: true}, want: "failure"},
		"another status":   {script: script{ListExit: 7}, want: "failure"},
		"a name that says": {script: script{Listing: two, Exit: 2, Errors: "ERROR: CRC Failed : Wrong passwor\n"}, want: ErrorCorrupt},
		"entries":          {script: script{Listing: two}, limits: Limits{Entries: 1, Size: 100, Memory: 1 << 30}, want: ErrorEntries},
		"size":             {script: script{Listing: two}, limits: Limits{Entries: 9, Size: 6, Memory: 1 << 30}, want: ErrorSize},
		"the dictionary":   {script: script{Listing: two}, limits: Limits{Entries: 9, Size: 100, Memory: 1<<20 - 1}, want: ErrorMemory},
	} {
		limits := c.limits
		if limits == (Limits{}) {
			limits = wide
		}
		_, _, err := read(t, i, scripted(t, c.script), Container{Format: Format7z, Limits: limits})
		if kind(err) != c.want {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	if _, _, err := read(t, i, scripted(t, script{}), Container{Format: "rar", Limits: wide}); kind(err) != "failure" {
		t.Errorf("a format that is not offered: %v", err)
	}
	broken := io.MultiReader(strings.NewReader("half"), iotest.ErrReader(errStore))
	if _, _, err := read(t, i, broken, Container{Format: Format7z, Limits: wide}); !errors.Is(err, errStore) {
		t.Errorf("a source that fails: %v", err)
	}
}

var errStore = errors.New("the store failed")

// An entry that ends before its size says why as it is read, not only after it, and the answer can be asked again.
func TestContainerShortEntry(t *testing.T) {
	i := fakes(t, 10*time.Second)
	s := script{Listing: listing("a 3", "b 4"), Content: "a", Exit: 2, Errors: "ERROR: Wrong password : a\n"}
	c, err := i.client.OpenContainer(t.Context(), scripted(t, s), Container{Format: Format7z, Limits: wide})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_, r, err := c.Next()
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(r)
	if string(b) != "a" || kind(err) != ErrorPassword {
		t.Errorf("read %q, %v", b, err)
	}
	for range 2 {
		if _, _, err := c.Next(); kind(err) != ErrorPassword {
			t.Errorf("asked again: %v", err)
		}
	}
}

// A tool that stops is ended; a worker that is slow to read is not taken for one.
func TestContainerIdle(t *testing.T) {
	i := fakes(t, time.Second)
	for _, command := range []string{"l", "x"} {
		start := time.Now()
		_, _, err := read(t, i, scripted(t, script{Listing: listing("a 1"), Content: "a", Hang: command}),
			Container{Format: Format7z, Limits: wide})
		if kind(err) != "failure" || time.Since(start) > 8*time.Second {
			t.Errorf("%s hangs: %v after %v", command, err, time.Since(start))
		}
	}
	// Far more than the sockets hold, so that the inspector is kept waiting to write.
	const times = 1024
	s := script{Listing: listing(fmt.Sprintf("a %d", times*64<<10)), Content: strings.Repeat("z", 64<<10), Repeat: times}
	c, err := i.client.OpenContainer(t.Context(), scripted(t, s), Container{Format: Format7z, Limits: wide})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_, r, err := c.Next()
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(2500 * time.Millisecond)
	n, err := io.Copy(io.Discard, r)
	if _, _, end := c.Next(); err != nil || n != times*64<<10 || !errors.Is(end, io.EOF) {
		t.Errorf("after a pause: %d bytes, %v, %v", n, err, end)
	}
}

func TestParseListing(t *testing.T) {
	// A comment of the archive's can hold what looks like the listing: only what follows the last dashes is entries,
	// and the first of each of the archive's values counts.
	forged := "Path = c.zip\nPhysical Size = 180\nComment = \n{\n}\nPhysical Size = 9\nOffset = 3\n\n" +
		"----------\nPath = forged\nSize = 999\nMethod = LZMA2:30\n\n{\n}\n\n----------\nPath = a\nSize = 4\n" +
		"Comment = one_}__Path = x\nCRC = ADF3F363\nEncrypted = +\n\n"
	l, _, err := parseListing(strings.NewReader("7-Zip\n\n--\n"+forged), wide)
	want := []Entry{{Name: "a", Size: 4, Encrypted: true, CRC: 0xadf3f363}}
	if err != nil || !slices.Equal(l.Entries, want) || l.Size != 180 || l.Dictionary != 0 {
		t.Errorf("%+v, %v", l, err)
	}
	// As 7-Zip writes a folder of a 7z, a stream's one entry, and a dictionary in the archive's block.
	l, _, err = parseListing(strings.NewReader("--\nPath = x\nMethod = LZMA2:24\n\n----------\nPath = d\nSize = 0\n"+
		"Attributes = D drwxr-xr-x\nMethod = \n\nSize = \nMethod = LZMA:23\n"), wide)
	want = []Entry{{Name: "d", Dir: true}, {Size: -1}}
	if err != nil || !slices.Equal(l.Entries, want) || l.Dictionary != 1<<24 {
		t.Errorf("%+v, %v", l, err)
	}
}

// XAR names each entry's type, and gives no size to one with no content of its own, which would otherwise make the
// whole archive one that cannot be read.
func TestParseListingXAR(t *testing.T) {
	l, _, err := parseListing(strings.NewReader("--\nType = Xar\n\n----------\nPath = d\nSize = \nType = directory\n\n"+
		"Path = s\nSize = \nType = symlink\n\nPath = empty\nSize = \nType = file\n\nPath = h\nSize = 3\n"+
		"Type = hardlink\n\nPath = [TOC].xml\nSize = 9\nType = \n\n"), wide)
	want := []Entry{{Name: "d", Dir: true}, {Name: "s"}, {Name: "empty"}, {Name: "h", Size: 3}, {Name: "[TOC].xml", Size: 9}}
	if err != nil || !slices.Equal(l.Entries, want) {
		t.Errorf("%+v, %v", l.Entries, err)
	}
}

func TestDictionary(t *testing.T) {
	for method, want := range map[string]int64{
		"LZMA2:24": 1 << 24, "LZMA:20": 1 << 20, "LZMA2:1536k": 1536 << 10, "LZMA2:3m": 3 << 20, "LZMA:512b": 512,
		"PPMD:o6:mem192m": 192 << 20, "PPMD:o6:mem24": 1 << 24, "LZMA2:27 7zAES:19": 1 << 27, "BCJ LZMA2:16 LZMA:25": 1 << 25,
		"LZMA:eos Store": 0, "Deflate": 0, "": 0, "LZMA2:99": 1 << 62,
	} {
		if got := dictionary(method); got != want {
			t.Errorf("%q: %d, want %d", method, got, want)
		}
	}
}

func TestContainerPasswordIsNotPrinted(t *testing.T) {
	if s := fmt.Sprint(Container{Passwords: []obs.Secret{"hunter2"}}); strings.Contains(s, "hunter2") {
		t.Error(s)
	}
}

// A name is sent as the bytes the container holds, UTF-8 or not.
func TestEntryName(t *testing.T) {
	want := Entry{Name: "caf\x82 \u00e9\r", Size: 3, Encrypted: true}
	b, err := json.Marshal(want)
	var got Entry
	if err == nil {
		err = json.Unmarshal(b, &got)
	}
	if err != nil || got != want {
		t.Errorf("%q, %v", got.Name, err)
	}
	l, _, err := parseListing(strings.NewReader("----------\nPath = "+want.Name+"\nSize = 1\n\n"), wide)
	if err != nil || len(l.Entries) != 1 || l.Entries[0].Name != want.Name {
		t.Errorf("%+v, %v", l.Entries, err)
	}
}

// secrets is the passwords a test gives, in order; an empty one is none.
func secrets(passwords ...string) []obs.Secret {
	var out []obs.Secret
	for _, p := range passwords {
		if p != "" {
			out = append(out, obs.Secret(p))
		}
	}
	return out
}

// fakeEntries is the fake 7-Zip on a script with entries.
func fakeEntries(s script, command, password string, names []string) {
	if s.HeaderKey != "" && password != s.HeaderKey {
		fmt.Fprint(os.Stderr, "ERROR: x : Cannot open encrypted archive. Wrong password?\n")
		os.Exit(2)
	}
	if command == "l" {
		fmt.Print("7-Zip 99.01\n\n--\nPath = /work/container\nType = zip\nOffset = 0\nPhysical Size = 100\n\n----------\n")
		for _, e := range s.Entries {
			encrypted := "-"
			if e.Key != "" {
				encrypted = "+"
			}
			fmt.Printf("Path = %s\nFolder = -\nSize = %d\nEncrypted = %s\nMethod = Deflate\n\n", e.Name, len(e.Data), encrypted)
		}
		os.Exit(0)
	}
	bad := false
	for _, e := range s.Entries {
		if len(names) > 0 && !slices.Contains(names, e.Name) {
			continue
		}
		switch {
		case e.Key != "" && e.Key != password && command == "t":
			fmt.Printf("ERROR: CRC Failed : %s\n", e.Name)
			bad = true
		case e.Key != "" && e.Key != password:
			fmt.Fprintf(os.Stderr, "ERROR: Wrong password : %s\n", e.Name)
			bad = true
		case command == "x":
			fmt.Print(e.Data)
		}
	}
	if bad {
		os.Exit(2)
	}
	os.Exit(0)
}

// Several passwords, with the fake 7-Zip: each encrypted entry is tried with them in order, the entries are read in as
// few runs as they can be, and nothing is run that is not needed.
func TestContainerSeveralPasswords(t *testing.T) {
	i := fakes(t, 10*time.Second)
	runs := func() []string {
		b, _ := os.ReadFile(i.work + "/runs")
		_ = os.Remove(i.work + "/runs")
		return strings.Split(strings.TrimSpace(string(b)), "\n")
	}
	entry := func(name, key string) fakeEntry { return fakeEntry{name, "data of " + name, key} }
	read := func(s script, passwords ...string) ([]string, error) {
		got, _, err := read(t, i, scripted(t, s), Container{Format: FormatZIP, Passwords: secrets(passwords...), Limits: wide})
		return got, err
	}
	data := func(names ...string) []string {
		var out []string
		for _, n := range names {
			out = append(out, n+"=data of "+n)
		}
		return out
	}

	// The first password opens every entry: one test, and one run of the whole archive.
	got, err := read(script{Entries: []fakeEntry{entry("a", "p1"), entry("b", "p1"), entry("c", "")}}, "p1", "p2")
	if err != nil || !slices.Equal(got, data("a", "b", "c")) {
		t.Errorf("one password for all: %q, %v", got, err)
	}
	if r := runs(); len(r) != 3 || !strings.HasPrefix(r[1], `t "p1" ["a" "b"]`) || r[2] != `x "p1" []` {
		t.Errorf("runs, one password for all: %q", r)
	}
	// One password given: no test. The entry it does not open is refused, after those before it.
	got, err = read(script{Entries: []fakeEntry{entry("a", "p1"), entry("b", "p2")}}, "p1")
	if kind(err) != ErrorPassword || len(got) > 1 {
		t.Errorf("one password, one entry it does not open: %q, %v", got, err)
	}
	if r := runs(); slices.ContainsFunc(r, func(l string) bool { return strings.HasPrefix(l, "t ") }) {
		t.Errorf("a test with one password: %q", r)
	}

	// Entries that need each their own, in turn: a run for each stretch that shares one, in the archive's order, and
	// an entry that needs none goes with the stretch it is in.
	mixed := script{Entries: []fakeEntry{entry("a", "p1"), entry("n", ""), entry("b", "p2"), entry("c", "p2"), entry("d", "p1")}}
	got, err = read(mixed, "p1", "p2")
	if err != nil || !slices.Equal(got, data("a", "n", "b", "c", "d")) {
		t.Errorf("mixed: %q, %v", got, err)
	}
	var extractions []string
	for _, l := range runs() {
		if strings.HasPrefix(l, "x ") {
			extractions = append(extractions, l)
		}
	}
	if want := []string{`x "p1" ["a" "n"]`, `x "p2" ["b" "c"]`, `x "p1" ["d"]`}; !slices.Equal(extractions, want) {
		t.Errorf("extractions: %q, want %q", extractions, want)
	}

	// An entry that no password opens ends the stream there: what comes before it is read, and what comes after is not.
	got, err = read(script{Entries: []fakeEntry{entry("a", "p1"), entry("b", "other"), entry("c", "p1")}}, "p1", "p2")
	if kind(err) != ErrorPassword || !slices.Equal(got, data("a")) {
		t.Errorf("one that none opens: %q, %v", got, err)
	}

	// The headers are opened by the first password that opens them, and by none of them the archive is refused.
	headers := script{HeaderKey: "p2", Entries: []fakeEntry{entry("a", "p2")}}
	got, err = read(headers, "p1", "p2")
	if err != nil || !slices.Equal(got, data("a")) {
		t.Errorf("headers, the second password: %q, %v", got, err)
	}
	if _, err = read(headers, "p1", "p3"); kind(err) != ErrorPassword {
		t.Errorf("headers, no password: %v", err)
	}
	// Each is tried in the order given: the listing is asked of the first before it is asked of the second.
	_ = runs()
	if _, err = read(headers, "p1", "p3", "p2"); err != nil {
		t.Errorf("headers, the third password: %v", err)
	}
	var tried []string
	for _, l := range runs() {
		if f := strings.Fields(l); len(f) > 1 && f[0] == "l" {
			tried = append(tried, f[1])
		}
	}
	if !slices.Equal(tried[:min(3, len(tried))], []string{`"p1"`, `"p3"`, `"p2"`}) {
		t.Errorf("the order the passwords were tried in: %q", tried)
	}

	// What cannot be told apart by name is not read with several passwords: two entries of a name, or a name that
	// has a control byte or begins a list file.
	for name, entries := range map[string][]fakeEntry{
		"a repeated name": {entry("a", "p1"), entry("a", "p2")},
		"a list file":     {entry("@a", "p1")},
		"a control byte":  {entry("a\x01b", "p1")},
	} {
		if _, err := read(script{Entries: entries}, "p1", "p2"); kind(err) != ErrorUnsupported {
			t.Errorf("%s: %v", name, err)
		}
	}

	// A stream is put together from at most MaxPasswords runs.
	var many []fakeEntry
	for n := range MaxPasswords + 1 {
		many = append(many, entry(fmt.Sprintf("e%d", n), fmt.Sprintf("p%d", n%2)))
	}
	if _, err := read(script{Entries: many}, "p0", "p1"); kind(err) != ErrorUnsupported {
		t.Errorf("more stretches than runs: %v", err)
	}
}
