# Containers

Small containers for the tests of the inspector's image, made with Debian trixie's tools (`7zip`, `gcab`, `cpio`,
`binutils`, `squashfs-tools`, `xz-utils`, `wixl`) from files written for the purpose. Each but the last four holds
`one.txt`, two hundred lines of text, and `two.txt`, the word `second`. The password, where there is one, is `sec ret`.

| File | Made with |
|---|---|
| `plain.7z`, `closed.7z` | `7z a`; the second with `-p -mhe=on` |
| `locked.7z` | `7z a -p`, its names readable |
| `zipcrypto.zip` | `7z a -tzip -p -mem=ZipCrypto` |
| `aes.zip`, `bzip2.zip` | `7z a -tzip`, with `-mem=AES256 -p` and `-mm=BZip2` |
| `plain.cab`, `plain.cpio`, `plain.ar`, `plain.squashfs` | `gcab -c`, `cpio -o -H newc`, `ar rcD`, `mksquashfs` |
| `one.lzma` | `xz --format=lzma`, of `one.txt` |
| `big-dictionary.7z` | `7z a -m0=lzma2:d=64m`, of 64 MiB of zeros |
| `ppmd.7z` | `7z a -m0=ppmd:mem=64m`, of 64 MiB of zeros |
| `streams.msi` | `wixl`, installing `one.txt` |
