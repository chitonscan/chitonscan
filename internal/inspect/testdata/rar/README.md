# RAR samples

Samples for the tests of `archive.rar_command` and of walking a RAR, including one appended to a program.

## What is here

| File | What it is |
|---|---|
| `basic5.rar`, `basic4.rar` | `a.txt`, and `dir/b.txt` and `dir/eicar.txt` (the test file), as RAR5 and RAR4 |
| `eicar5.rar`, `eicar4.rar` | the test file alone |
| `password5.rar`, `password4.rar` | the contents of `basic5.rar`, encrypted with the password `pässwörd` (not ASCII, to test the locale) |
| `pwheader5.rar` | the same with the headers encrypted too, so that the listing needs the password |
| `names5.rar` | a name outside ASCII (`ünï/файл.txt`) and one with a space |
| `links5.rar` | a file, and three symbolic links stored as links: one to it, one outside the archive, one to nothing |
| `dups5.rar` | two files of one name, which the command writes as `x.txt` and `x(1).txt` |
| `attrs5.rar` | a file with no permission bits |
| `stub.elf`, `stub.exe` | the smallest Linux and Windows programs that still are programs, made by `make-stubs.py` |
| `sfx4.elf`, `sfx5.elf`, `sfx4.exe`, `sfx5.exe` | a stub with `eicar4.rar` or `eicar5.rar` appended |

The test file is the EICAR string. The project's test signatures in `deploy/compose/clamd/signatures` match it.

## How they were made

- `make.sh` makes the archives. It downloads RARLAB's trial `rar` 7.30 for RAR5 and 6.24 for RAR4 (7.x cannot make
  RAR4), checks their SHA-256, and runs them in a throwaway container. The `rar` programs are not kept and are not in
  this repository; only what they made is.
- `make-stubs.py` writes the two stubs from bytes in the script, so that no toolchain is needed, and appends the
  archives to them. A self-extracting sample is a program with an archive appended, which is all that clamd and the
  inspector see of one.
- RARLAB's own self-extracting stubs (`Default.SFX`, `WinCon.SFX`) are not used and not committed.

## What clamd does with them

ClamAV 1.5.5 with the project's test signatures, scanning each whole file below `scan.max_file_bytes`:

| Sample | clamd |
|---|---|
| a plain RAR4 or RAR5 | finds the test file |
| a RAR4 appended to a Windows program | finds it |
| a RAR5 appended to a Windows program | **Clean** |
| a RAR4 appended to a Linux program | finds it |
| a RAR5 appended to a Linux program | **Clean** |

So clamd opens a plain RAR, but does not open what a RAR5 appended to a program holds. That is why such a program is
walked, with `archive.rar_command`, and Rejected `unsupported_format` when no command is set.

## The one-off test against WinRAR's own stub

The stubs in these samples reproduce the gap with a Linux and a Windows program of our own. To check that they stand
for what an installer is, the same was done once with the stubs of WinRAR 7.30 (from its installer, which was unpacked
with RARLAB's own `unrar`): `Default.SFX` (a Windows GUI installer, about 456 KiB) and `WinCon.SFX` (a console one),
each with `eicar5.rar` appended, and `Default.SFX` with `eicar4.rar` appended.

| Sample | clamd | 7-Zip lists it | `unrar` extracts it |
|---|---|---|---|
| `Default.SFX` + RAR4 | found | yes, at the archive's offset | yes |
| `Default.SFX` + RAR5 | **Clean** | yes, at the archive's offset | yes |
| `WinCon.SFX` + RAR5 | **Clean** | yes, at the archive's offset | yes |

Nothing of those samples is kept.
