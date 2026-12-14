package inspect

import (
	"encoding/binary"
	"math/bits"
)

// The disk images, partition tables and filesystems that are known by marks at fixed places. The names are their
// canonical types.
const (
	DiskISO  = "iso"
	DiskUDF  = "udf"
	DiskVMDK = "vmdk"
	DiskVHD  = "vhd"
	DiskVHDX = "vhdx"
	DiskGPT  = "gpt"
	DiskMBR  = "mbr"
	DiskFAT  = "fat"
	DiskExt  = "ext"
	DiskNTFS = "ntfs"
	DiskHFS  = "hfs" // HFS+ and HFSX

	// What 7-Zip cannot look into.
	DiskAPFS      = "apfs"
	DiskXFS       = "xfs"
	DiskBtrfs     = "btrfs"
	DiskLUKS      = "luks"
	DiskBitLocker = "bitlocker"
	DiskLVM       = "lvm"
	DiskVMDKZ     = "vmdkz" // a compressed (stream-optimised) VMDK
)

const (
	btrfsAt = 64<<10 + 64
	// DiskMarksSize is enough of a disk's start for every mark: Btrfs's is the furthest.
	DiskMarksSize = btrfsAt + 8
	mbrEntries    = 446
)

// Disk names what head, the start of something, holds by its marks; "" when it has none. A VMDK's text descriptor and
// a fixed VHD's footer, which is at the end, are known too.
func Disk(head []byte) string {
	iso, udf := Disc(head)
	switch {
	case udf:
		return DiskUDF
	case iso: // before the partition tables: a disc image can carry one as well
		return DiskISO
	case hasAt(head, 0, "KDMV"):
		if len(head) > 78 && head[10]&1 != 0 { // flags: the grains are compressed
			return DiskVMDKZ
		}
		return DiskVMDK
	case hasAt(head, 0, "# Disk DescriptorFile"):
		return DiskVMDK
	case hasAt(head, 0, "vhdxfile"):
		return DiskVHDX
	case hasAt(head, 0, "conectix"):
		return DiskVHD
	case hasAt(head, 32, "NXSB"):
		return DiskAPFS
	case hasAt(head, 0, "XFSB"):
		return DiskXFS
	case hasAt(head, btrfsAt, "_BHRfS_M"):
		return DiskBtrfs
	case hasAt(head, 0, "LUKS\xba\xbe"):
		return DiskLUKS
	case hasAt(head, 3, "-FVE-FS-"):
		return DiskBitLocker
	case hasAt(head, 512, "LABELONE"):
		return DiskLVM
	case hasAt(head, 512, "EFI PART"): // before MBR: a GPT disk starts with a protective one
		return DiskGPT
	case hasAt(head, 3, "NTFS    "): // NTFS and FAT boot sectors end as an MBR does
		return DiskNTFS
	case isFAT(head):
		return DiskFAT
	case isExt(head):
		return DiskExt
	case hasAt(head, 1024, "H+\x00\x04"), hasAt(head, 1024, "HX\x00\x05"):
		return DiskHFS
	case isMBR(head):
		return DiskMBR
	}
	return ""
}

// Disc reports which of a disc's volume descriptors head holds: 2 KiB each, from 32 KiB. A disc can have both.
func Disc(head []byte) (iso, udf bool) {
	for off := 16 * sectorSize; off < 32*sectorSize; off += sectorSize {
		switch {
		case hasAt(head, off+1, "CD001"):
			iso = true
		case hasAt(head, off+1, "NSR02"), hasAt(head, off+1, "NSR03"):
			udf = true
		}
	}
	return iso, udf
}

func isFAT(b []byte) bool {
	if len(b) < 512 || b[0] != 0xeb && b[0] != 0xe9 || !hasAt(b, 510, "\x55\xaa") {
		return false
	}
	sector := binary.LittleEndian.Uint16(b[11:])
	return sector >= 512 && sector <= 4096 && bits.OnesCount16(sector) == 1 && bits.OnesCount8(b[13]) == 1 &&
		(b[16] == 1 || b[16] == 2) && (hasAt(b, 54, "FAT") || hasAt(b, 82, "FAT32"))
}

// isExt: the superblock is at 1024, with its magic number at 56 and the size of a block, 1 KiB shifted, at 24.
func isExt(b []byte) bool {
	return hasAt(b, 1080, "\x53\xef") && binary.LittleEndian.Uint32(b[1048:]) <= 6
}

// isMBR: the boot signature, and four entries that are a partition table: each bootable or not, and at least one in
// use, with a start and a length.
func isMBR(b []byte) bool {
	if !hasAt(b, 510, "\x55\xaa") {
		return false
	}
	used := false
	for e := b[mbrEntries:510]; len(e) >= 16; e = e[16:] {
		if e[0] != 0 && e[0] != 0x80 {
			return false
		}
		if e[4] == 0 {
			continue
		}
		if binary.LittleEndian.Uint32(e[8:]) == 0 || binary.LittleEndian.Uint32(e[12:]) == 0 {
			return false
		}
		used = true
	}
	return used
}
