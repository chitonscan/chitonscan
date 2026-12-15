#!/usr/bin/env python3
"""Writes stub.elf and stub.exe: the two smallest programs that are still programs, for self-extracting samples.

stub.elf is a 64-bit Linux program that exits at once; stub.exe is a 32-bit Windows program with one section, which
returns. They are made from the bytes below, not built, so that they need no toolchain. A sample is a stub with an
archive appended, as the last lines do from eicar4.rar and eicar5.rar. RARLAB's own stub is not used.
"""
import struct

# ELF64, x86-64, one loadable segment, entry at the code: mov edi,0 ; mov eax,60 ; syscall.
code = bytes.fromhex("bf00000000b83c0000000f05")
elf_header = (b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8) + struct.pack("<HHIQQQIHHHHHH", 2, 0x3E, 1, 0x400078, 64, 0, 0, 64, 56, 1, 0, 0, 0))
elf_phdr = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, 64 + 56 + len(code), 64 + 56 + len(code), 0x1000)
open("stub.elf", "wb").write(elf_header + elf_phdr + code)

# PE32: a DOS header whose e_lfanew is 0x40, the PE signature, the file header, an optional header and one section.
def pe():
    text = b"\x31\xc0\xc3" + bytes(0x200 - 3)  # xor eax,eax ; ret
    dos = b"MZ" + bytes(0x3A) + struct.pack("<I", 0x40)
    coff = struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, 0xE0, 0x102)  # i386, one section, 32-bit executable
    opt = struct.pack("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII", 0x10B, 0, 0, 0x200, 0, 0, 0x1000, 0x1000, 0x1000, 0x400000,
                      0x1000, 0x200, 4, 0, 0, 0, 4, 0, 0, 0x2000, 0x200, 0, 3, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    opt += bytes(16 * 8)
    section = b".text\0\0\0" + struct.pack("<IIIIIIHHI", 0x200, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    header = dos + b"PE\0\0" + coff + opt + section
    return header + bytes(0x200 - len(header)) + text

open("stub.exe", "wb").write(pe())

# Self-extracting samples: a stub with an archive appended. clamd finds the test signature in the RAR4 ones and not in
# the RAR5 ones, which is the gap that walking the archive closes.
for stub in ("elf", "exe"):
    for kind in ("4", "5"):
        stub_bytes = open("stub." + stub, "rb").read()
        rar_bytes = open("eicar%s.rar" % kind, "rb").read()
        open("sfx%s.%s" % (kind, stub), "wb").write(stub_bytes + rar_bytes)
