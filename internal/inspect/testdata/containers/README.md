# Containers

Small containers for the tests of the inspector's image, made with Debian trixie's tools (`7zip`, `gcab`, `cpio`,
`binutils`, `squashfs-tools`, `xz-utils`, `wixl`) from files written for the purpose. Of the files below, each but the last four holds
`one.txt`, two hundred lines of text, and `two.txt`, the word `second`. The password, where there is one, is `sec ret`.

| File | Made with |
|---|---|
| `plain.7z`, `closed.7z` | `7z a`; the second with `-p -mhe=on` |
| `locked.7z` | `7z a -p`, its names readable |
| `zipcrypto.zip` | `7z a -tzip -p -mem=ZipCrypto` |
| `aes.zip`, `bzip2.zip` | `7z a -tzip`, with `-mem=AES256 -p` and `-mm=BZip2` |
| `mixed.zip`, `mixed-aes.zip` | `7z a -tzip`, run three times on the one archive: `one.txt` with `-p` (`sec ret`), `two.txt` with `-pother`, and `plain.txt`, the word `plain`, with none; the second archive with `-mem=AES256`, the first with `-mem=ZipCrypto` |
| `lookalike.zip` | `7z a -tzip -p -mem=ZipCrypto` of `one.txt`; the password `lk734` is not its password, but passes the check of the entry's header, so that 7-Zip finds the checksum fails: the one in 256 |
| `plain.cab`, `plain.cpio`, `plain.ar`, `plain.squashfs` | `gcab -c`, `cpio -o -H newc`, `ar rcD`, `mksquashfs` |
| `one.lzma` | `xz --format=lzma`, of `one.txt` |
| `big-dictionary.7z` | `7z a -m0=lzma2:d=64m`, of 64 MiB of zeros |
| `ppmd.7z` | `7z a -m0=ppmd:mem=64m`, of 64 MiB of zeros |
| `streams.msi` | `wixl`, installing `one.txt` |

## Disk images and XAR

Stored compressed (`gzip -9n`), an image being mostly zeros. `ext.img`, `fat.img`, `plain.iso`, `udf.iso` and
`plain.xar` hold `one.txt` and `two.txt`; in `ntfs.img` the second is the first's alternate data stream `secret`.

| File | Made with |
|---|---|
| `ext.img` | `mke2fs -t ext2 -d` |
| `fat.img` | `mkfs.vfat`, `mcopy` |
| `ntfs.img` | `mkntfs`, `ntfscp` (`-N secret` for the stream) |
| `hfsplus.img` | `mkfs.hfsplus` and `guestfish`, in Debian bookworm: trixie has no `hfsprogs` |
| `gpt.img`, `mbr.img` | `sfdisk`, with `ext.img` as the one partition |
| `disk.vmdk`, `compressed.vmdk`, `disk.vhdx` | `qemu-img convert` of `gpt.img`; the second stream-optimised |
| `dynamic.vhd`, `fixed.vhd` | `qemu-img convert -O vpc` of `gpt.img`; the second with `-o subformat=fixed` |
| `plain.iso`, `udf.iso` | `genisoimage -J -R`, `genisoimage -udf` |
| `plain.xar` | `bsdtar --format=xar` |
| `hidden.xar`, `hidden.vmdk` | As above, but holding only `hidden.zst`, the antivirus test file in Zstandard; the VMDK has it in an ext2 partition of a GPT |
| `hidden-mbr.iso`, `hidden-gpt.iso`, `hidden-offset.iso` | `xorriso -as mkisofs -append_partition 2 0xef`, the partition a FAT holding `hidden.zst`; the second with `-appended_part_as_gpt`, the third with `-partition_offset 16` |
