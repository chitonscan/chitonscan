package pipeline

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"io"
	"math"

	"github.com/ulikunitz/xz/lzma"

	"github.com/chitonscan/chitonscan/internal/inspect"
)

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
	sigZlib     = "zlib"
	sigDEB      = "deb"
	sigRPM      = "rpm"
	sigRAR      = "rar"
	sigISO      = inspect.DiskISO
	sigUDF      = inspect.DiskUDF
	sigVMDK     = inspect.DiskVMDK
	sigVHD      = inspect.DiskVHD
	sigVHDX     = inspect.DiskVHDX
	sigGPT      = inspect.DiskGPT
	sigMBR      = inspect.DiskMBR
	sigFAT      = inspect.DiskFAT
	sigExt      = inspect.DiskExt
	sigNTFS     = inspect.DiskNTFS
	sigHFS      = inspect.DiskHFS
	sigMSI      = "msi"
	sigXAR      = "xar"
	sigCompound = "ole"
	sigCAB      = "cab"
	sigCPIO     = "cpio"
	sigSquashFS = "squashfs"
	sigLZMA     = "lzma"
)

const (
	// sniffSize is enough of an entry's start for every signature below: a filesystem's mark is the furthest.
	sniffSize = inspect.DiskMarksSize
	// vhdFooter is the last bytes of a fixed VHD, which is marked nowhere else.
	vhdFooter = 512
	// zlibProbe is how much of what looks like a zlib stream is inflated to see that it is one.
	zlibProbe = 4 << 10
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
	{"xar!", sigXAR},
	{"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", sigCompound},
	{"MSCF\x00\x00\x00\x00", sigCAB},
	{"070701", sigCPIO},
	{"070702", sigCPIO},
	{"070707", sigCPIO},
	{"\xc7\x71", sigCPIO}, // the binary form
	{"hsqs", sigSquashFS},
}

// sniff names what head, the first sniffSize bytes of an entry or all of a shorter one, starts as.
func sniff(head []byte) string {
	for _, p := range prefixes {
		if bytes.HasPrefix(head, []byte(p.sig)) {
			return p.typ
		}
	}
	// Disk images, partition tables and filesystems, known by marks at fixed places. A compressed stream's or an
	// archive's own signature, above, is looked for first.
	switch kind := inspect.Disk(head); {
	case kind != "":
		return kind
	case len(head) >= 10 && string(head[:3]) == "BZh" && head[3] >= '1' && head[3] <= '9' &&
		(string(head[4:10]) == "1AY&SY" || string(head[4:10]) == "\x17rE8P\x90"):
		return sigBZIP2
	case len(head) >= 4 && head[0]&0xf0 == 0x50 && string(head[1:4]) == "\x2a\x4d\x18": // a skippable Zstandard frame
		return sigZstd
	case at(head, 257, "ustar"):
		return sigTAR
	case isZlib(head):
		return sigZlib
	}
	if isLZMA(head) {
		return sigLZMA
	}
	return sigNone
}

// guessed are the kinds known by no signature of their own, only by a header that other content can pass for and a
// trial. One that then cannot be read was not one.
func guessed(kind string) bool { return kind == sigZlib || kind == sigLZMA }

// The header of an LZMA stream: its properties, its dictionary's size, its content's size, and the coder's first byte,
// which is zero.
const lzmaHeader = 13

// isLZMA reports that head starts an LZMA stream, which has no signature: a header the tools write, and a first part
// that decodes.
func isLZMA(head []byte) bool {
	if len(head) <= lzmaHeader || head[0] >= 9*5*5 || head[lzmaHeader] != 0 {
		return false
	}
	dictionary := binary.LittleEndian.Uint32(head[1:])
	lowest := dictionary & -dictionary
	// 2^n, or 2^n + 2^(n-1).
	if dictionary < lzma.MinDictCap || dictionary != lowest && uint64(dictionary) != 3*uint64(lowest) {
		return false
	}
	if size := binary.LittleEndian.Uint64(head[5:]); size != math.MaxUint64 && size >= 1<<48 {
		return false
	}
	// The trial gives no more than zlibProbe bytes, so no distance in it passes that: the decoder is given that much
	// dictionary, not what the header asks for.
	trial := bytes.Clone(head)
	binary.LittleEndian.PutUint32(trial[1:], zlibProbe)
	z, err := lzma.NewReader(bytes.NewReader(trial))
	if err != nil {
		return false
	}
	n, err := io.CopyN(io.Discard, z, zlibProbe)
	return n > 0 && (err == nil || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF))
}

// isZlib reports that head starts a zlib stream. Its header is two bytes with a check that one pair in a thousand
// passes by chance, so the first of the content has to inflate too. A stream that stops short, or whose checksum is
// wrong, is still one: it is for the walk to find it broken.
func isZlib(head []byte) bool {
	// Deflate, a window of at most 32 KiB, no preset dictionary, and the header's check.
	if len(head) < 2 || head[0]&0x0f != 8 || head[0]>>4 > 7 || head[1]&0x20 != 0 ||
		binary.BigEndian.Uint16(head)%31 != 0 {
		return false
	}
	z, err := zlib.NewReader(bytes.NewReader(head))
	if err != nil {
		return false
	}
	n, err := io.CopyN(io.Discard, z, zlibProbe)
	return err == nil || errors.Is(err, io.EOF) || errors.Is(err, zlib.ErrChecksum) ||
		errors.Is(err, io.ErrUnexpectedEOF) && n > 0
}

// isFixedVHD reports that tail, an entry's last bytes, is a fixed VHD's footer.
func isFixedVHD(tail []byte) bool {
	return len(tail) >= vhdFooter && at(tail[len(tail)-vhdFooter:], 0, "conectix")
}

func at(b []byte, off int, s string) bool {
	return off+len(s) <= len(b) && string(b[off:off+len(s)]) == s
}
