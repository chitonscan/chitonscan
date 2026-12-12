package inspect

import (
	"syscall"
	"unsafe"
)

// foreignCall makes a system call through another interface than the process's own.
func foreignCall(which string) {
	switch which {
	case "x32":
		_, _, _ = syscall.RawSyscall(x32Bit|syscall.SYS_GETPID, 0, 0, 0)
	case "32-bit":
		// mov eax, 20 (getpid of the 32-bit table); int 0x80; ret
		code := []byte{0xb8, 0x14, 0, 0, 0, 0xcd, 0x80, 0xc3}
		page, err := syscall.Mmap(-1, 0, len(code), syscall.PROT_READ|syscall.PROT_WRITE|syscall.PROT_EXEC,
			syscall.MAP_PRIVATE|syscall.MAP_ANONYMOUS)
		if err != nil {
			panic(err)
		}
		copy(page, code)
		// A Go function value is a pointer to a pointer to the code.
		start := uintptr(unsafe.Pointer(&page[0])) //nolint:gosec // to call the code just written
		fn := &start
		(*(*func())(unsafe.Pointer(&fn)))() //nolint:gosec // the same
	}
}

// foreignCalls are the calls of other interfaces that this architecture can make.
var foreignCalls = []string{"32-bit", "x32"}
