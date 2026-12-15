#!/bin/sh
# Makes the RAR samples in this directory. Run once, in a Debian container on amd64 (RARLAB's rar is x64 only), with the
# output directory mounted at /out:
#
#     docker run --rm -v "$PWD:/out" -e LC_ALL=C.UTF-8 golang:1.26 sh /out/make.sh
#
# It downloads RARLAB's trial rar 7.30 (RAR5 archives) and 6.24 (RAR4 archives, which 7.x cannot make), checks their
# hashes, and makes the archives below. The rar programs are not kept and not committed. See README.md.
set -eu
cd /tmp
get() { # name url sha256
	curl -fsSL -o "$1.tgz" "$2"
	echo "$3  $1.tgz" | sha256sum -c - >&2
	mkdir "$1" && tar xzf "$1.tgz" -C "$1"
}
get rar7 https://www.rarlab.com/rar/rarlinux-x64-730.tar.gz 34831e28e6171ec02c2c099d84062740160835db0b81c9a4935d472163bfa3da
get rar6 https://www.rarlab.com/rar/rarlinux-x64-624.tar.gz 88e22a8e84125c947637bbf28c746e338a0a63279d80f9f9d7373603875db1eb
R7=/tmp/rar7/rar/rar
R6=/tmp/rar6/rar/rar

w=/tmp/work
rm -rf "$w" && mkdir -p "$w" && cd "$w"
# The test signature the project's clamd knows: the EICAR test file, which is matched by the hash of the whole file.
printf '%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > eicar.txt
printf 'alpha\n' > a.txt
mkdir dir && printf 'bravo\n' > dir/b.txt && cp eicar.txt dir/eicar.txt

mk() { out=$1; shift; "$@" >&2; mv "$out" /out/; }

# Plain archives, RAR5 and RAR4.
$R7 a -ma5 -idq /out/basic5.rar a.txt dir
$R6 a -ma4 -idq /out/basic4.rar a.txt dir
$R7 a -ma5 -idq /out/eicar5.rar eicar.txt
$R6 a -ma4 -idq /out/eicar4.rar eicar.txt

# A password outside ASCII, for the files only and for the headers too.
$R7 a -ma5 -idq -p'pässwörd' /out/password5.rar a.txt dir
$R7 a -ma5 -idq -hp'pässwörd' /out/pwheader5.rar a.txt dir
$R6 a -ma4 -idq -p'pässwörd' /out/password4.rar a.txt dir

# Names outside ASCII, and with spaces.
mkdir -p 'ünï' && printf 'cyrillic\n' > 'ünï/файл.txt' && printf 'spaced\n' > 'a b.txt'
$R7 a -ma5 -idq /out/names5.rar 'ünï' 'a b.txt'

# Links, stored as links: one to a file of the archive, one outside it, one that leads nowhere.
mkdir links && cd links
printf 'target\n' > t.txt
ln -s t.txt rel.link && ln -s /etc/hostname abs.link && ln -s nowhere dangling.link
$R7 a -ma5 -idq -ol /out/links5.rar t.txt rel.link abs.link dangling.link
cd ..

# A name used twice: two files of the same name from two directories.
mkdir d1 d2 && printf 'one\n' > d1/x.txt && printf 'two\n' > d2/x.txt
$R7 a -ma5 -idq -ep /out/dups5.rar d1/x.txt d2/x.txt

# File attributes that make a file unreadable once extracted.
printf 'locked\n' > locked.txt && chmod 000 locked.txt
$R7 a -ma5 -idq /out/attrs5.rar locked.txt

ls -l /out >&2
