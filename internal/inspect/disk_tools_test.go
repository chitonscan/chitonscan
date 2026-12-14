//go:build inspector

package inspect

import (
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// unpacked is a sample stored compressed, a disk image being mostly zeros.
func unpacked(t *testing.T, name string) []byte {
	t.Helper()
	z, err := gzip.NewReader(bytes.NewReader(container(t, name+".gz")))
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Each disk image, filesystem and XAR is named by the magic process and read by 7-Zip as that.
func TestSevenZipDisks(t *testing.T) {
	i := newInspector(t, imageExec, imageMagika, imageBinwalk, imageSevenZip, time.Minute)
	one, two := strings.Repeat("a line of text in a file\n", 200), "second\n"
	files := []string{"one.txt=" + one, "two.txt=" + two}
	for _, c := range []struct {
		file, magic, format string
		want                []string // entries among those given
		disk                string   // what the one entry of a layer holds
	}{
		{file: "ext.img", magic: DiskExt, format: FormatExt, want: files},
		{file: "fat.img", magic: DiskFAT, format: FormatFAT, want: files},
		// The second file is an alternate data stream of the first.
		{file: "ntfs.img", magic: DiskNTFS, format: FormatNTFS, want: []string{"one.txt=" + one, "one.txt:secret=" + two}},
		{file: "hfsplus.img", magic: DiskHFS, format: FormatHFS, want: []string{"untitled/one.txt=" + one,
			"untitled/two.txt=" + two}},
		{file: "plain.iso", magic: DiskISO, format: FormatISO, want: files},
		{file: "udf.iso", magic: DiskUDF, format: FormatUDF, want: files},
		{file: "udf.iso", magic: DiskUDF, format: FormatISO, want: []string{"two.txt=" + two}},
		{file: "plain.xar", magic: "xar", format: FormatXar, want: files},
		{file: "gpt.img", magic: DiskGPT, format: FormatGPT, disk: DiskExt},
		{file: "mbr.img", magic: DiskMBR, format: FormatMBR, disk: DiskExt},
		{file: "disk.vmdk", magic: DiskVMDK, format: FormatVMDK, disk: DiskGPT},
		{file: "dynamic.vhd", magic: DiskVHD, format: FormatVHD, disk: DiskGPT},
		{file: "fixed.vhd", magic: DiskVHD, format: FormatVHD, disk: DiskGPT},
		{file: "disk.vhdx", magic: DiskVHDX, format: FormatVHDX, disk: DiskGPT},
	} {
		data := unpacked(t, c.file)
		in := DetectInput{Head: data[:min(len(data), EndsSize)], Tail: data[max(len(data)-EndsSize, 0):],
			Size: int64(len(data)), EmbeddedMax: -2}
		d, err := i.client.Detect(t.Context(), in)
		if err != nil || d.Magic != c.magic || d.Type != c.magic {
			t.Errorf("%s: %+v, %v", c.file, d, err)
		}
		got, _, err := read(t, i, bytes.NewReader(data), Container{Format: c.format, Limits: wide})
		if err != nil {
			t.Errorf("%s as %s: %v", c.file, c.format, err)
			continue
		}
		for _, w := range c.want {
			// The ISO 9660 view of a disc names its files as that format does.
			has := func(g string) bool {
				return g == w || c.format == FormatISO && c.magic == DiskUDF && strings.EqualFold(g, w)
			}
			if !slices.ContainsFunc(got, has) {
				t.Errorf("%s as %s: no %.20q among %d entries", c.file, c.format, w, len(got))
			}
		}
		if c.disk != "" {
			holds := func(g string) bool {
				_, content, _ := strings.Cut(g, "=")
				return Disk([]byte(content)) == c.disk
			}
			if !slices.ContainsFunc(got, holds) {
				t.Errorf("%s: no entry is a %s", c.file, c.disk)
			}
		}
	}

	compressed := unpacked(t, "compressed.vmdk")
	if got := Disk(compressed); got != DiskVMDKZ {
		t.Errorf("a compressed VMDK is %q", got)
	}
}

// A VMDK can name files to be read: none outside the job's own directory is.
func TestSevenZipVMDKNeighbours(t *testing.T) {
	i := newInspector(t, imageExec, imageMagika, imageBinwalk, imageSevenZip, time.Minute)
	outside := filepath.Join(i.work, "secret")
	if err := os.WriteFile(outside, bytes.Repeat([]byte("S"), 512), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"../secret", outside, "/etc/passwd"} {
		descriptor := "# Disk DescriptorFile\nversion=1\nCID=fffffffe\nparentCID=ffffffff\n" +
			"createType=\"monolithicFlat\"\n\n# Extent description\nRW 1 FLAT \"" + name + "\" 0\n"
		got, _, err := read(t, i, strings.NewReader(descriptor), Container{Format: FormatVMDK, Limits: wide})
		if kind(err) != ErrorCorrupt || strings.Contains(strings.Join(got, ""), "SSSS") ||
			strings.Contains(strings.Join(got, ""), "root:") {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
}
