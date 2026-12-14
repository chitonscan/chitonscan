package main

import (
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	seccomp "github.com/elastic/go-seccomp-bpf"
	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// refused are the system calls a tool may not make: no network, and no way into another process.
var refused = []string{
	"socket", "socketpair", "connect", "io_uring_setup", "ptrace", "process_vm_readv", "process_vm_writev",
	"pidfd_getfd",
}

// x32Bit marks a system call of amd64's x32 interface.
const x32Bit = 0x40000000

// The offsets of the fields of struct seccomp_data.
const (
	offsetNr   = 0
	offsetArch = 4
)

// filterProgram is the seccomp filter of a tool: our own check of the architecture and, on amd64, of x32, which kills,
// followed by the library's program, which refuses the calls above and allows the rest. The library's program allows a
// call made through another architecture's interface, so it cannot be used alone.
func filterProgram() ([]bpf.Instruction, error) {
	var arch uint32
	switch runtime.GOARCH {
	case "amd64":
		arch = unix.AUDIT_ARCH_X86_64
	case "arm64":
		arch = unix.AUDIT_ARCH_AARCH64
	default:
		return nil, fmt.Errorf("inspect-exec: no seccomp filter for %s", runtime.GOARCH)
	}
	kill := bpf.RetConstant{Val: uint32(seccomp.ActionKillProcess)}
	program := []bpf.Instruction{
		bpf.LoadAbsolute{Off: offsetArch, Size: 4},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: arch, SkipTrue: 1},
		kill,
	}
	if runtime.GOARCH == "amd64" {
		program = append(program,
			bpf.LoadAbsolute{Off: offsetNr, Size: 4},
			bpf.JumpIf{Cond: bpf.JumpBitsNotSet, Val: x32Bit, SkipTrue: 1},
			kill)
	}
	policy := seccomp.Policy{
		DefaultAction: seccomp.ActionAllow,
		Syscalls:      []seccomp.SyscallGroup{{Action: seccomp.ActionErrno, Names: refused}},
	}
	rest, err := policy.Assemble()
	if err != nil {
		return nil, fmt.Errorf("inspect-exec: assembling the seccomp filter: %w", err)
	}
	return append(program, rest...), nil
}

// installFilter sets no_new_privs and installs the filter on every thread of the process. Neither can be undone, and
// both survive exec.
func installFilter() error {
	program, err := filterProgram()
	if err != nil {
		return err
	}
	raw, err := bpf.Assemble(program)
	if err != nil {
		return fmt.Errorf("inspect-exec: assembling the seccomp filter: %w", err)
	}
	filter := make([]unix.SockFilter, len(raw))
	for i, r := range raw {
		filter[i] = unix.SockFilter{Code: r.Op, Jt: r.Jt, Jf: r.Jf, K: r.K}
	}
	// no_new_privs is a thread's own until the filter's TSYNC carries it to the others.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("inspect-exec: setting no_new_privs: %w", err)
	}
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]} //nolint:gosec // a few dozen instructions
	tid, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC,
		uintptr(unsafe.Pointer(&prog))) //nolint:gosec // the pointer the system call takes
	if errno != 0 {
		return fmt.Errorf("inspect-exec: installing the seccomp filter: %w", errno)
	}
	if tid != 0 {
		return errors.New("inspect-exec: installing the seccomp filter: a thread could not take it")
	}
	return nil
}
