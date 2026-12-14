package main

import (
	"encoding/binary"
	"errors"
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

// runProbe runs the test program under the filter, through inspect-exec.
func runProbe(t *testing.T, args ...string) (string, *exec.Cmd, error) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), standIn(t, "inspect-exec"), append([]string{standIn(t, "probe")}, args...)...) //nolint:gosec // the test binary
	cmd.Env = []string{"SOMETHING=here"}
	out, err := cmd.Output()
	return string(out), cmd, err
}

func TestConfinement(t *testing.T) {
	out, _, err := runProbe(t)
	if err != nil {
		t.Fatalf("the probe: %v", err)
	}
	got := strings.Fields(out)
	if !slices.Contains(got, "environment=0") {
		t.Errorf("the tool was given an environment: %v", got)
	}
	for _, name := range refused {
		if !slices.Contains(got, name+"=EPERM") {
			t.Errorf("%s was not refused: %v", name, got)
		}
	}

	// Without the filter the probe makes a socket, so it is the filter that refuses it.
	control, err := exec.CommandContext(t.Context(), standIn(t, "probe"), "socket").Output() //nolint:gosec // the test binary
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
			control, err := exec.CommandContext(t.Context(), standIn(t, "probe"), call).CombinedOutput() //nolint:gosec // the test binary
			if err != nil || !strings.Contains(string(control), "survived") {
				t.Fatalf("without the filter: %v: %s", err, control)
			}
			out, cmd, err := runProbe(t, call)
			status, ok := cmd.ProcessState.Sys().(syscall.WaitStatus)
			if !ok || !status.Signaled() || status.Signal() != syscall.SIGSYS || strings.Contains(out, "survived") {
				t.Errorf("the probe ended with %v, %q, want killed by SIGSYS", err, out)
			}
		})
	}
}

func TestNoToolWithoutTheFilter(t *testing.T) {
	out, err := exec.CommandContext(t.Context(), standIn(t, "nofilter"), standIn(t, "probe"), "socket").CombinedOutput() //nolint:gosec // the test binary
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 || string(out) != "no filter here\n" {
		t.Errorf("without the filter: %v, %q, want the filter's error and no tool", err, out)
	}
}
