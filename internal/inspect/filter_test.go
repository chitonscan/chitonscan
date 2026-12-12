package inspect

import (
	"encoding/binary"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"

	seccomp "github.com/elastic/go-seccomp-bpf"
	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// The program, run in a BPF virtual machine. The virtual machine loads big endian, so the data is written that way.
func TestFilterProgram(t *testing.T) {
	program, err := filterProgram()
	if err != nil {
		t.Fatal(err)
	}
	vm, err := bpf.NewVM(program)
	if err != nil {
		t.Fatal(err)
	}
	run := func(nr, arch uint32) seccomp.Action {
		data := make([]byte, 64)
		binary.BigEndian.PutUint32(data[offsetNr:], nr)
		binary.BigEndian.PutUint32(data[offsetArch:], arch)
		r, err := vm.Run(data)
		if err != nil {
			t.Fatal(err)
		}
		return seccomp.Action(uint32(r)) //nolint:gosec // a BPF return is 32 bits
	}
	native, others := uint32(unix.AUDIT_ARCH_AARCH64), []uint32{unix.AUDIT_ARCH_ARM, unix.AUDIT_ARCH_X86_64, unix.AUDIT_ARCH_I386}
	if runtime.GOARCH == "amd64" {
		native, others = unix.AUDIT_ARCH_X86_64, []uint32{unix.AUDIT_ARCH_ARM, unix.AUDIT_ARCH_AARCH64, unix.AUDIT_ARCH_I386}
	}
	numbers := []uint32{
		unix.SYS_SOCKET, unix.SYS_SOCKETPAIR, unix.SYS_CONNECT, unix.SYS_IO_URING_SETUP, unix.SYS_PTRACE,
		unix.SYS_PROCESS_VM_READV, unix.SYS_PROCESS_VM_WRITEV, unix.SYS_PIDFD_GETFD,
	}
	if len(numbers) != len(refused) {
		t.Fatalf("%d numbers for %d refused calls", len(numbers), len(refused))
	}
	refusal := seccomp.Action(uint32(seccomp.ActionErrno) | uint32(unix.EPERM))
	for i, nr := range numbers {
		if got := run(nr, native); got != refusal {
			t.Errorf("%s gives %#x, want errno EPERM", refused[i], uint32(got))
		}
	}
	for _, nr := range []uint32{unix.SYS_READ, unix.SYS_WRITE, unix.SYS_EXECVE, unix.SYS_MMAP} {
		if got := run(nr, native); got != seccomp.ActionAllow {
			t.Errorf("call %d gives %#x, want allow", nr, uint32(got))
		}
	}
	for _, arch := range others {
		for _, nr := range []uint32{unix.SYS_READ, unix.SYS_SOCKET, 359} {
			if got := run(nr, arch); got != seccomp.ActionKillProcess {
				t.Errorf("call %d of architecture %#x gives %#x, want kill", nr, arch, uint32(got))
			}
		}
	}
	if runtime.GOARCH == "amd64" {
		for _, nr := range []uint32{x32Bit | unix.SYS_READ, x32Bit | unix.SYS_SOCKET} {
			if got := run(nr, native); got != seccomp.ActionKillProcess {
				t.Errorf("x32 call %#x gives %#x, want kill", nr, uint32(got))
			}
		}
	}
}

// runProbe runs the test program under the filter, as the supervisor starts a tool, and returns its output and how it
// ended.
func runProbe(t *testing.T, args ...string) (string, *process) {
	t.Helper()
	dir := shortDir(t)
	out, err := os.CreateTemp(dir, "out")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = out.Close() }()
	p, err := start([]string{standIn(t, dir, "chitond")}, dir, nil, out, standIn(t, dir, "probe"), args...)
	if err != nil {
		t.Fatal(err)
	}
	<-p.exited
	b, err := os.ReadFile(out.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(b), p
}

func TestConfinement(t *testing.T) {
	// Without this a tool could read the memory of the supervisor, which is not confined.
	if _, err := NewSupervisor(Config{Self: []string{"chitond"}}); err != nil {
		t.Fatal(err)
	}
	out, p := runProbe(t)
	if p.err != nil {
		t.Fatalf("the probe: %v", p.failure())
	}
	got := strings.Fields(out)
	for _, name := range refused {
		if !slices.Contains(got, name+"=EPERM") {
			t.Errorf("%s was not refused: %v", name, got)
		}
	}
	// The kernel allows root to read any process.
	if os.Getuid() != 0 && !slices.Contains(got, "supervisor_memory=EACCES") {
		t.Errorf("the supervisor's memory could be opened: %v", got)
	}

	// Without the filter the probe makes a socket, so it is the filter that refuses it.
	control, err := exec.CommandContext(t.Context(), standIn(t, shortDir(t), "probe"), "socket").Output() //nolint:gosec // the test binary
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(control), "socket=<nil>") {
		t.Errorf("without the filter the probe cannot make a socket either: %s", control)
	}
}

func TestForeignCallsAreKilled(t *testing.T) {
	for _, call := range foreignCalls {
		t.Run(call, func(t *testing.T) {
			// Without the filter the call comes back.
			control, err := exec.CommandContext(t.Context(), standIn(t, shortDir(t), "probe"), call).CombinedOutput() //nolint:gosec // the test binary
			if err != nil || !strings.Contains(string(control), "survived") {
				t.Fatalf("without the filter: %v: %s", err, control)
			}
			out, p := runProbe(t, call)
			status, ok := p.cmd.ProcessState.Sys().(syscall.WaitStatus)
			if !ok || !status.Signaled() || status.Signal() != syscall.SIGSYS || strings.Contains(out, "survived") {
				t.Errorf("the probe ended with %v, %q, want killed by SIGSYS", p.err, out)
			}
		})
	}
}
