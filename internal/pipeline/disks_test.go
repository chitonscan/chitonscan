package pipeline

import (
	"encoding/binary"
	"slices"
	"strings"
	"testing"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/inspect"
)

func partitioned(partition []byte) []byte {
	return holding(inspect.FormatGPT, packedEntry{Name: "0.img", Data: blob(partition)})
}

func filesystem(entries ...packedEntry) []byte { return holding(inspect.FormatExt, entries...) }

// A disk image is scanned in chunks, which take in what no partition or file covers, and walked. It is not queued again
// as a whole.
func TestWalkDisk(t *testing.T) {
	data := slices.Concat(partitioned(filesystem(packedEntry{Name: "bad", Data: "EVIL"})), []byte("EVIL between"))
	w := walkOf(t, sigGPT, data, setup{})
	wantFindings(t, "GPT", w, " Win.Evil-1", "0.img|bad Win.Evil-1")

	var whole int
	for n, queued := range w.queued {
		r, err := w.p.Part(t.Context(), w.a, queued)
		if err != nil {
			t.Fatal(err)
		}
		payload := string(queued.Payload)
		if strings.Contains(payload, `"disk":true`) {
			whole++
			if n != 0 || !r.Detail.Chunk {
				t.Errorf("part %d: the artefact's chunk %+v", n, r.Detail)
			}
		}
	}
	if whole != 1 || len(w.queued) < 2 {
		t.Errorf("%d chunks of the artefact among %d parts", whole, len(w.queued))
	}

	// In pieces, each chunk is queued before the walk's parts.
	cut := walkOf(t, sigGPT, data, setup{split: func(s *Split) { s.Stride, s.Overlap = 100, 20 }})
	wantParts := (len(data) - 20 + 99) / 100
	for n, queued := range cut.queued {
		disk := strings.Contains(string(queued.Payload), `"disk":true`)
		if disk != (n < wantParts) || disk && queued.N != n || !disk && queued.N < wantParts {
			t.Errorf("part %d numbered %d: %s", n, queued.N, queued.Payload)
		}
	}
}

// An image, its partition table and its filesystems are one level of depth. A filesystem inside a filesystem is not.
func TestWalkDiskDepth(t *testing.T) {
	fs := filesystem(packedEntry{Name: "f", Data: "EVIL"})
	image := holding(inspect.FormatVMDK, packedEntry{Data: blob(partitioned(fs))})
	depth := func(n int) func(*config.Settings) {
		return func(s *config.Settings) { s.ArchiveDepth = n }
	}
	for name, c := range map[string]struct {
		typ      string
		data     []byte
		depth    int
		rejected bool
	}{
		"an image":                 {sigVMDK, image, 1, false},
		"an image in a ZIP":        {sigZIP, zipOf(t, file{"i", string(image)}), 2, false},
		"an image too deep":        {sigZIP, zipOf(t, file{"i", string(image)}), 1, true},
		"a filesystem in one":      {sigExt, filesystem(packedEntry{Name: "f", Data: blob(fs)}), 1, true},
		"a table in a filesystem":  {sigExt, filesystem(packedEntry{Name: "d", Data: blob(partitioned(fs))}), 1, true},
		"a table in one, deeper":   {sigExt, filesystem(packedEntry{Name: "d", Data: blob(partitioned(fs))}), 2, false},
		"an image in a filesystem": {sigExt, filesystem(packedEntry{Name: "d", Data: blob(image)}), 1, true},
	} {
		w := walkOf(t, c.typ, c.data, setup{change: depth(c.depth)})
		if got := w.result.Reason == ReasonBombLimit && w.result.Detail.Text == limitDepth; got != c.rejected {
			t.Errorf("%s at depth %d: %+v", name, c.depth, w.result)
		}
	}
}

// A disc with both ISO 9660 and UDF is read as both.
func TestWalkDisc(t *testing.T) {
	data := make([]byte, 40<<10)
	copy(data[32<<10+1:], "CD001")
	copy(data[34<<10+1:], "NSR02")
	data = append(data, pack(inspect.FormatZIP, packed{})...)
	data = append(data, bridge...)
	data = append(data, holding("", packedEntry{Name: "a", Data: "EVIL"})...)
	// Whichever the type says, both are read.
	for _, typ := range []string{sigUDF, sigISO} {
		wantFindings(t, typ, walkOf(t, typ, data, setup{}), "a Win.Evil-1", "a Win.Evil-1")
	}
	one := holding(inspect.FormatISO, packedEntry{Name: "a", Data: "EVIL"})
	wantFindings(t, "ISO 9660 alone", walkOf(t, sigISO, one, setup{}), "a Win.Evil-1")
}

// An MSI is walked, wherever it is; another compound document is a file.
func TestWalkMSI(t *testing.T) {
	msi := holding(inspect.FormatCompound, packedEntry{Name: "s", Data: "EVIL"})
	office := magics[inspect.FormatCompound] + "office EVIL"
	detect := &byContent{types: map[string]string{magics[inspect.FormatCompound] + `{"Entries"`: "msi"}}
	w := walkOf(t, sigZIP, zipOf(t, file{"a.msi", string(msi)}, file{"b.doc", office}), setup{detect: detect})
	wantFindings(t, "in a ZIP", w, "a.msi|s Win.Evil-1", "b.doc Win.Evil-1")
}

// What the reader cannot look into rejects the scan, in a partition too, and so does a disk that the walk did not know
// for one, or one that lies outside every entry.
func TestWalkDiskRejected(t *testing.T) {
	xfs := partitioned([]byte("XFSB and the rest of it"))
	w := walkOf(t, sigGPT, xfs, setup{})
	if w.result.Reason != ReasonUnsupportedFormat || w.result.Detail.Text != inspect.DiskXFS {
		t.Errorf("XFS in a partition: %+v", w.result)
	}

	// A fixed VHD of an empty disk starts with nothing that names it.
	blank := zipOf(t, file{"v", "\x00\x00\x00\x00 an empty disk"})
	detect := &byContent{types: map[string]string{"\x00\x00\x00\x00": "vhd"}}
	w = walkOf(t, sigZIP, blank, setup{detect: detect})
	if w.result.Reason != ReasonUnsupportedFormat || w.result.Detail.Text != sigVHD {
		t.Errorf("a disk not walked: %+v", w.result)
	}

	gap := slices.Concat(holding(inspect.Format7z, packedEntry{Name: "a", Data: "fine"}), []byte("KDMV and more"))
	w = walkOf(t, sigSevenZip, gap, setup{split: func(s *Split) { s.WalkAbove = 0 }})
	if w.result.Reason != ReasonUnsupportedFormat || w.result.Detail.Text != sigVMDK {
		t.Errorf("a disk in a gap: %+v", w.result)
	}
}

// A type that only the model names, of bytes with no mark of a disk, such as the zeros of a disk image's gaps, which the
// model takes for a disc, does not reject the scan: the bytes are scanned as a file. Nor does one of a format clamd
// does not open, in an entry.
func TestWalkModelGuessNotRejected(t *testing.T) {
	zeros := string(make([]byte, 4096))
	guess := &byContent{guesses: map[string]string{"\x00\x00": sigISO}}
	for _, typ := range []string{sigISO, sigUDF, sigGPT, sigMBR, sigFAT, sigExt, sigNTFS, sigHFS, sigVMDK, sigVHD, sigVHDX,
		"rpm", "rar", "apfs", "xfs", "btrfs", "luks", "bitlocker", "lvm", "vmdkz"} {
		guess.guesses["\x00\x00"] = typ
		w := walkOf(t, sigZIP, zipOf(t, file{"gap.bin", zeros}, file{"b", "EVIL"}), setup{detect: guess})
		if w.result.Rejected {
			t.Errorf("%s: %+v", typ, w.result)
		}
		wantFindings(t, typ, w, "b Win.Evil-1")
	}
}

// Btrfs's mark is past what the inspector names a type by.
func TestPrepareBtrfs(t *testing.T) {
	data := make([]byte, inspect.DiskMarksSize)
	copy(data[inspect.DiskMarksSize-8:], "_BHRfS_M")
	p := pipelineWith(&fakeInspector{}, &fakeEngine{}, &fakeHashes{}, nil)
	got, err := p.Prepare(t.Context(), Artefact{Reader: &memory{data: data}})
	if err != nil || got.Found.Reason != ReasonUnsupportedFormat || got.Found.Detail.Text != inspect.DiskBtrfs {
		t.Errorf("%+v, %v", got, err)
	}
}

// entryOf is one entry of an MBR's table: a partition of a type, from a sector, so many sectors long.
func entryOf(table []byte, n int, kind byte, first, count uint32) {
	e := table[446+16*n:]
	e[4] = kind
	binary.LittleEndian.PutUint32(e[8:], first)
	binary.LittleEndian.PutUint32(e[12:], count)
	table[510], table[511] = 0x55, 0xaa
}

// hybrid is a disc with one file, and after it what tail holds, from sector 128.
func hybrid(tail []byte) []byte {
	data := make([]byte, 64<<10)
	copy(data[32<<10+1:], "CD001")
	view := append([]byte(bridge), holding("", packedEntry{Name: "a", Data: "fine"})...)
	copy(data[33<<10:], view)
	return append(data, tail...)
}

// A partition table beside a disc is walked too, but not the partition that is the disc.
func TestWalkDiscPartitions(t *testing.T) {
	appended := make([]byte, 4096)
	copy(appended, holding(inspect.FormatFAT, packedEntry{Name: "bad", Data: "EVIL"}))
	mbr := hybrid(appended)
	entryOf(mbr, 0, 0x83, 0, 128) // the disc itself
	entryOf(mbr, 1, 0xef, 128, 8)
	w := walkOf(t, sigISO, mbr, setup{})
	// The chunk of the whole disc holds the FAT's bytes, not the test content, which the fake keeps in base64.
	wantFindings(t, "MBR", w, "partition 2|bad Win.Evil-1")

	gpt := hybrid(appended)
	entryOf(gpt, 0, mbrGPT, 1, 135)
	header := gpt[sector:]
	copy(header, "EFI PART")
	binary.LittleEndian.PutUint64(header[72:], 2) // the entries are at sector 2
	binary.LittleEndian.PutUint32(header[80:], 4)
	binary.LittleEndian.PutUint32(header[84:], 128)
	entry := gpt[2*sector:]
	entry[0] = 1
	binary.LittleEndian.PutUint64(entry[32:], 128)
	binary.LittleEndian.PutUint64(entry[40:], 135)
	wantFindings(t, "GPT", walkOf(t, sigISO, gpt, setup{}), "partition 1|bad Win.Evil-1")

	// A disc's marks at a partition's start make it the disc, wherever it starts.
	again := hybrid(make([]byte, 40<<10))
	copy(again[64<<10+32<<10+1:], "CD001")
	entryOf(again, 0, 0x83, 128, 80)
	wantFindings(t, "a second disc", walkOf(t, sigISO, again, setup{}))

	// A table that cannot be read is flagged, and the disc is still walked.
	broken := hybrid(nil)
	copy(broken[sector:], "EFI PART")
	w = walkOf(t, sigISO, broken, setup{})
	if w.result.Rejected || !slices.Contains(w.result.Detail.Caution, ReasonNestedUnopenable) {
		t.Errorf("a broken GPT: %+v", w.result)
	}
}

// What a table names is clipped to the disc, and named once.
func TestPartitions(t *testing.T) {
	data := make([]byte, 8*sector)
	entryOf(data, 0, 0x83, 2, 100)
	entryOf(data, 1, 0x83, 2, 100)
	entryOf(data, 2, 0x83, 100, 2) // past the end
	entryOf(data, 3, 0x83, 1, 0)
	got, err := partitions(t.Context(), &memory{data: data})
	if err != nil || !slices.Equal(got, []span{{2 * sector, 8 * sector}}) {
		t.Errorf("%v, %v", got, err)
	}
}

// Which partitions beside a disc are walked: not one that is the disc, so that a hybrid image is not walked twice.
func TestDiscPartitions(t *testing.T) {
	data := make([]byte, 128<<10)           // 256 sectors, with a disc's marks in the partition at sector 8
	entryOf(data, 0, 0x83, 0, 8)            // where the disc starts
	entryOf(data, 1, 0x83, 8, 80)           // holds marks
	entryOf(data, 2, 0x83, 100, 4)          // plain, early
	entryOf(data, 3, 0x83, 200, 4)          // plain, late
	copy(data[8*sector+32<<10+1:], "NSR02") // UDF's alone is enough
	for name, c := range map[string]struct {
		extent int64
		want   []string
	}{
		"a disc that ends before the file": {150 * sector, []string{"partition 4"}},
		"a disc said to fill the file":     {int64(len(data)), []string{"partition 3", "partition 4"}},
		"a disc of no known size":          {0, []string{"partition 3", "partition 4"}},
	} {
		var got []string
		err := discPartitions(t.Context(), &memory{data: data}, c.extent, func(m member) error {
			got = append(got, m.name)
			return nil
		})
		if err != nil || !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
}
