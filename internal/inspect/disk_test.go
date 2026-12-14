package inspect

import "testing"

// mbrSector is a boot sector whose partition table has one entry.
func mbrSector(status, kind byte, start, length byte) []byte {
	b := make([]byte, 2048)
	b[446], b[446+4], b[446+8], b[446+12] = status, kind, start, length
	b[510], b[511] = 0x55, 0xaa
	return b
}

// A mark as short as a boot signature is taken only with what goes with it.
func TestDisk(t *testing.T) {
	put := func(size int, marks map[int]string) []byte {
		b := make([]byte, size)
		for off, s := range marks {
			copy(b[off:], s)
		}
		return b
	}
	fat := put(512, map[int]string{0: "\xeb\x3c\x90", 11: "\x00\x02\x01", 16: "\x02", 54: "FAT16", 510: "\x55\xaa"})
	badFAT := put(512, map[int]string{0: "\xeb\x3c\x90", 54: "FAT16", 510: "\x55\xaa"})
	for name, c := range map[string]struct {
		head []byte
		want string
	}{
		"a partition table":          {mbrSector(0x80, 0x83, 1, 1), DiskMBR},
		"a signature and no table":   {mbrSector(0, 0, 0, 0), ""},
		"a status that is none":      {mbrSector(0x12, 0x83, 1, 1), ""},
		"a partition with no start":  {mbrSector(0, 0x83, 0, 1), ""},
		"a partition with no length": {mbrSector(0, 0x83, 1, 0), ""},
		"FAT":                        {fat, DiskFAT},
		"a jump and no parameters":   {badFAT, ""},
		"ext":                        {put(2048, map[int]string{1080: "\x53\xef"}), DiskExt},
		"ext with no block size":     {put(2048, map[int]string{1048: "\x09", 1080: "\x53\xef"}), ""},
		"NTFS":                       {put(512, map[int]string{3: "NTFS    ", 510: "\x55\xaa"}), DiskNTFS},
		"GPT after its guard MBR":    {put(1024, map[int]string{450: "\xee", 510: "\x55\xaa", 512: "EFI PART"}), DiskGPT},
		"HFS+":                       {put(2048, map[int]string{1024: "H+\x00\x04"}), DiskHFS},
		"HFSX":                       {put(2048, map[int]string{1024: "HX\x00\x05"}), DiskHFS},
		"APFS":                       {put(512, map[int]string{32: "NXSB"}), DiskAPFS},
		"XFS":                        {put(512, map[int]string{0: "XFSB"}), DiskXFS},
		"Btrfs":                      {put(DiskMarksSize, map[int]string{DiskMarksSize - 8: "_BHRfS_M"}), DiskBtrfs},
		"LUKS":                       {put(512, map[int]string{0: "LUKS\xba\xbe"}), DiskLUKS},
		"BitLocker":                  {put(512, map[int]string{3: "-FVE-FS-"}), DiskBitLocker},
		"LVM":                        {put(1024, map[int]string{512: "LABELONE"}), DiskLVM},
		"a compressed VMDK":          {put(512, map[int]string{0: "KDMV", 10: "\x01"}), DiskVMDKZ},
		"a VMDK":                     {put(512, map[int]string{0: "KDMV", 8: "\x03"}), DiskVMDK},
		"ISO with a partition table": {put(33<<10, map[int]string{510: "\x55\xaa", 32<<10 + 1: "CD001"}), DiskISO},
		"short":                      {[]byte("\xeb"), ""},
		"nothing":                    {nil, ""},
	} {
		if got := Disk(c.head); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	if iso, udf := Disc(put(40<<10, map[int]string{32<<10 + 1: "CD001", 34<<10 + 1: "NSR02"})); !iso || !udf {
		t.Errorf("a disc with both: %v %v", iso, udf)
	}
}
