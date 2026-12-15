package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"golang.org/x/sys/unix"
)

// The test binary stands in for inspect-exec and for the tool it becomes: by the name it is run as, through a symbolic
// link, it is the program itself, the program with a filter that cannot be installed, or a confined test program.
func TestMain(m *testing.M) {
	switch filepath.Base(os.Args[0]) {
	case "inspect-exec":
		main()
	case "inspect-exec-busy":
		// The program with another goroutine allocating, as a test binary has: that goroutine must not run once the
		// limit is set.
		go func() {
			var keep [][]byte
			for {
				keep = append(keep[:0], make([]byte, 1<<20))
				runtime.Gosched()
			}
		}()
		runtime.Gosched()
		main()
	case "nofilter":
		err := run(os.Args[1:], func() error { return errors.New("no filter here") })
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	case "probe":
		probe()
	default:
		os.Exit(m.Run())
	}
	os.Exit(0)
}

// standIn links the test binary under name in a directory of its own.
func standIn(t *testing.T, name string) string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), name)
	if err := os.Symlink(self, link); err != nil {
		t.Fatal(err)
	}
	return link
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
	fmt.Printf("environment=%d\n", len(os.Environ()))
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
	// Seizing, not attaching: attaching would stop the parent were the filter ever to let it through.
	report("ptrace", unix.PtraceSeize(parent))
	buf := make([]byte, 1)
	local := []unix.Iovec{{Base: &buf[0], Len: 1}}
	remote := []unix.RemoteIovec{{Base: 0x1000, Len: 1}}
	_, err = unix.ProcessVMReadv(parent, local, remote, 0)
	report("process_vm_readv", err)
	_, err = unix.ProcessVMWritev(parent, local, remote, 0)
	report("process_vm_writev", err)
	raw("pidfd_getfd", unix.SYS_PIDFD_GETFD, 0)
}
