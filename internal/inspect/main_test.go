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
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The test binary stands in for chitond and for the tools: by the name it is run as, through a symbolic link, it is
// the supervisor's own command, a fake tool or a confined test program. A tool has no environment, so a fake is told
// what to do by what it is sent, and leaves marks in the directory above its job's.
func TestMain(m *testing.M) {
	switch filepath.Base(os.Args[0]) {
	case "chitond":
		os.Exit(Command(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
	case "nofilter":
		install = func() error { return errors.New("no filter here") }
		os.Exit(Command(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
	case "fake-magika":
		fakeMagika()
	case "fake-binwalk":
		fakeBinwalk()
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

// fakeMagika answers "txt", with its process id as the score, unless the head asks for something else.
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
		switch what := string(s.head); {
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

// probe is a confined test program: it tries what a tool may not do and prints how each attempt ended.
func probe() {
	// The control without the filter tries a socket only: unfiltered, the rest would act on the test process.
	if len(os.Args) > 1 && os.Args[1] == "socket" {
		_, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
		fmt.Printf("socket=%v\n", err)
		return
	}
	if len(os.Args) > 1 {
		foreignCall(os.Args[1])
		fmt.Println("survived")
		return
	}
	parent := os.Getppid()
	report := func(name string, err error) {
		var errno unix.Errno
		switch {
		case err == nil:
			fmt.Printf("%s=ok\n", name)
		case errors.As(err, &errno):
			fmt.Printf("%s=%s\n", name, unix.ErrnoName(errno))
		default:
			fmt.Printf("%s=%v\n", name, err)
		}
	}
	raw := func(name string, trap, a1 uintptr) {
		_, _, errno := unix.Syscall(trap, a1, 0, 0)
		if errno == 0 {
			report(name, nil)
			return
		}
		report(name, errno)
	}
	_, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
	report("socket", err)
	_, err = unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	report("socketpair", err)
	raw("connect", unix.SYS_CONNECT, 0)
	raw("io_uring_setup", unix.SYS_IO_URING_SETUP, 1)
	report("ptrace", unix.PtraceAttach(parent))
	buf := make([]byte, 1)
	local := []unix.Iovec{{Base: &buf[0], Len: 1}}
	remote := []unix.RemoteIovec{{Base: 0x1000, Len: 1}}
	_, err = unix.ProcessVMReadv(parent, local, remote, 0)
	report("process_vm_readv", err)
	_, err = unix.ProcessVMWritev(parent, local, remote, 0)
	report("process_vm_writev", err)
	raw("pidfd_getfd", unix.SYS_PIDFD_GETFD, 0)
	f, err := os.Open(fmt.Sprintf("/proc/%d/mem", parent))
	if err == nil {
		_ = f.Close()
	}
	report("supervisor_memory", err)
}
