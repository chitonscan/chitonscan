package pipeline

import "bytes"

// What the first bytes of an archive's entry say it is, for the check of which archives are walked and for the walk.
// The fixed signatures only: a compound document may be an office document or an MSI, which the inspector's magic
// method tells apart.
const (
	sigNone     = ""
	sigZIP      = "zip"
	sigSevenZip = "sevenzip"
	sigTAR      = "tar"
	sigGZIP     = "gzip"
	sigBZIP2    = "bzip2"
	sigXZ       = "xz"
	sigZstd     = "zstd"
	sigDEB      = "deb"
	sigRPM      = "rpm"
	sigRAR      = "rar"
	sigISO      = "iso"
	sigUDF      = "udf"
	sigVMDK     = "vmdk"
	sigVHD      = "vhd"
	sigVHDX     = "vhdx"
	sigCompound = "ole"
)

const (
	// sniffSize is enough of an entry's start for every signature below: a disk image's first volume descriptor is the
	// furthest, at 32 KiB and the two that may follow it.
	sniffSize = 39 << 10
	// vhdFooter is the last bytes of a fixed VHD, which is marked nowhere else.
	vhdFooter = 512
)

// prefixes are the signatures at the start.
var prefixes = []struct {
	sig, typ string
}{
	{"PK\x03\x04", sigZIP},
	{"PK\x05\x06", sigZIP}, // an archive with no entries
	{"7z\xbc\xaf\x27\x1c", sigSevenZip},
	{"\x1f\x8b\x08", sigGZIP},
	{"\xfd7zXZ\x00", sigXZ},
	{"\x28\xb5\x2f\xfd", sigZstd},
	{"!<arch>\ndebian-binary", sigDEB},
	{"\xed\xab\xee\xdb", sigRPM},
	{"Rar!\x1a\x07", sigRAR},
	{"KDMV", sigVMDK},
	{"# Disk DescriptorFile", sigVMDK},
	{"conectix", sigVHD},
	{"vhdxfile", sigVHDX},
	{"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", sigCompound},
}

// sniff names what head, the first sniffSize bytes of an entry or all of a shorter one, starts as.
func sniff(head []byte) string {
	for _, p := range prefixes {
		if bytes.HasPrefix(head, []byte(p.sig)) {
			return p.typ
		}
	}
	switch {
	case len(head) >= 10 && string(head[:3]) == "BZh" && head[3] >= '1' && head[3] <= '9' &&
		(string(head[4:10]) == "1AY&SY" || string(head[4:10]) == "\x17rE8P\x90"):
		return sigBZIP2
	case len(head) >= 4 && head[0]&0xf0 == 0x50 && string(head[1:4]) == "\x2a\x4d\x18": // a skippable Zstandard frame
		return sigZstd
	case at(head, 257, "ustar"):
		return sigTAR
	}
	// Volume descriptors are 2 KiB each, from 32 KiB.
	for off := 32 << 10; off < sniffSize; off += 2 << 10 {
		switch {
		case at(head, off+1, "BEA01"), at(head, off+1, "NSR02"), at(head, off+1, "NSR03"):
			return sigUDF
		case at(head, off+1, "CD001"):
			return sigISO
		}
	}
	return sigNone
}

// isFixedVHD reports that tail, an entry's last bytes, is a fixed VHD's footer.
func isFixedVHD(tail []byte) bool {
	return len(tail) >= vhdFooter && at(tail[len(tail)-vhdFooter:], 0, "conectix")
}

func at(b []byte, off int, s string) bool {
	return off+len(s) <= len(b) && string(b[off:off+len(s)]) == s
}
