package inspect

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The test binary stands in for inspect-exec, chitond and the tools: by the name it is run as, through a symbolic link,
// it is the launcher, the supervisor's own command, a fake tool or a test program. A tool has no environment, so a fake
// is told what to do by what it is sent, and leaves marks in the directory above its job's.
func TestMain(m *testing.M) {
	switch filepath.Base(os.Args[0]) {
	case "inspect-exec": // without its filter, which is tested in cmd/inspect-exec
		args := os.Args[1:]
		for strings.HasPrefix(args[0], "-as=") || args[0] == "-utf8" { // tested in cmd/inspect-exec
			args = args[1:]
		}
		// A tool here is this binary, which built with the race detector would otherwise sleep a second as it exits.
		err := syscall.Exec(args[0], args, []string{"GORACE=atexit_sleep_ms=0"}) //nolint:gosec // the test binary
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	case "chitond":
		os.Exit(Command(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
	case "nofilter": // the launcher when the filter cannot be installed
		fmt.Fprintln(os.Stderr, "no filter here")
		os.Exit(1)
	case "fake-magika":
		fakeMagika()
	case "fake-binwalk":
		fakeBinwalk()
	case "fake-7z":
		fakeSevenZip()
	case "fake-rar":
		fakeRAR()
	case "probe":
		probe()
	default:
		os.Exit(m.Run())
	}
	os.Exit(0)
}

// standIn links the test binary under name in dir.
func standIn(t *testing.T, dir, name string) string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, name)
	if err := os.Symlink(self, link); err != nil && !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
	return link
}

func mark(name, content string) {
	_ = os.WriteFile(name, []byte(content), 0o600) //nolint:gosec // the test's own directory
}

func hang() {
	time.Sleep(time.Hour)
}

// fakeMagika answers "txt", with its process id as the score, unless the head asks for something else. A head that says
// "say mp3" or "say eml", in single bytes or UTF-16, is answered so.
func fakeMagika() {
	if len(os.Args) > 1 {
		fmt.Println("magika fake")
		return
	}
	for {
		s, err := readSample(os.Stdin, sampleSize)
		if err != nil {
			return
		}
		plain := strings.NewReplacer("\x00", "", "\xff", "", "\xfe", "").Replace(string(s.head))
		switch what := string(s.head); {
		case strings.HasPrefix(plain, "say mp3"), strings.HasPrefix(plain, "%PDF-1.7\nsay mp3"):
			fmt.Println(`{"type":"mp3","score":0.9}`)
		case strings.HasPrefix(plain, "say eml"):
			fmt.Println(`{"type":"eml","score":0.9}`)
		case strings.HasPrefix(what, "crash"):
			os.Exit(3)
		case strings.HasPrefix(what, "hang"):
			hang()
		case strings.HasPrefix(what, "twice"):
			fmt.Print(`{"type":"txt","score":1}` + "\n" + `{"type":"txt","score":1}` + "\n")
		case strings.HasPrefix(what, "error"):
			fmt.Println(`{"error":"no"}`)
		case strings.HasPrefix(what, "junk"):
			fmt.Println(`junk`)
		default:
			fmt.Printf(`{"type":"txt","score":%d}`+"\n", os.Getpid())
		}
	}
}

// fakeBinwalk is run as binwalk-pipe is: with no arguments, its answer on standard output.
func fakeBinwalk() {
	if len(os.Args) == 2 {
		if os.Args[1] == "sleep" {
			hang()
		}
		fmt.Println("binwalk fake")
		return
	}
	start := make([]byte, 16)
	n, _ := io.ReadFull(os.Stdin, start)
	what := string(start[:n])
	if strings.HasPrefix(what, "hang") {
		child := exec.Command(os.Args[0], "sleep") //nolint:gosec,noctx // the test binary, killed by the test
		if err := child.Start(); err != nil {
			os.Exit(4)
		}
		mark("../child", strconv.Itoa(child.Process.Pid))
		mark("../pid", strconv.Itoa(os.Getpid()))
		hang()
	}
	rest, err := io.Copy(io.Discard, os.Stdin)
	if err != nil {
		os.Exit(5)
	}
	mark("../searched", what) // the whole input came
	size := int64(n) + rest
	answer := func(read int64) {
		fmt.Printf(`{"size":%d,"file_map":[{"offset":1,"size":%d,"name":"zip"}]}`+"\n", read, size-1)
	}
	switch {
	case strings.HasPrefix(what, "crash"):
		os.Exit(3)
	case strings.HasPrefix(what, "silent"): // exits 0 and writes nothing
	case strings.HasPrefix(what, "bracket"): // exits 0 and closes a list it never opened, as binwalk's program can
		fmt.Println("\n]")
	case strings.HasPrefix(what, "cut"): // the right size, in an answer that stops part way
		fmt.Printf(`{"size":%d,"file_map":[`, size)
	case strings.HasPrefix(what, "unread"): // nothing found, in nothing read
		fmt.Println(`{"size":0,"file_map":[]}`)
	case strings.HasPrefix(what, "nosize"):
		fmt.Println(`{"file_map":[]}`)
	case strings.HasPrefix(what, "short"):
		answer(size - 1)
	case strings.HasPrefix(what, "link"):
		answer(size)
		_ = os.Remove("result.json")
		_ = os.Symlink("/etc/hostname", "result.json")
	default:
		answer(size)
	}
}

// probe is a tool that tries to read the supervisor's memory, and prints how the attempt ended.
func probe() {
	f, err := os.Open(fmt.Sprintf("/proc/%d/mem", os.Getppid()))
	var errno unix.Errno
	switch {
	case err == nil:
		_ = f.Close()
		fmt.Println("supervisor_memory=ok")
	case errors.As(err, &errno):
		fmt.Printf("supervisor_memory=%s\n", unix.ErrnoName(errno))
	default:
		fmt.Printf("supervisor_memory=%v\n", err)
	}
}
