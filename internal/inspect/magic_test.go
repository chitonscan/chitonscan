package inspect

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"
)

// at is n zero bytes with s at off.
func at(n, off int, s string) []byte {
	b := make([]byte, n)
	copy(b[off:], s)
	return b
}

// zipOf is a ZIP with one small file of the name.
func zipOf(t *testing.T, name string) []byte {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	f, err := z.Create(name)
	if err == nil {
		_, err = f.Write([]byte("content\n"))
	}
	if err == nil {
		err = z.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestDetectMagic(t *testing.T) {
	udf := at(EndsSize, 16*sectorSize+1, "CD001")
	copy(udf[18*sectorSize+1:], "NSR02")
	isohybrid := at(EndsSize, 16*sectorSize+1, "CD001")
	copy(isohybrid, "MZ")
	fixed := at(EndsSize, EndsSize-vhdFooter, "conectix")
	for _, c := range []struct {
		name       string
		head, tail []byte
		want       string
	}{
		{"ISO 9660", at(EndsSize, 16*sectorSize+1, "CD001"), nil, "iso"},
		{"ISO 9660 that starts as a program", isohybrid, nil, "iso"},
		{"UDF", udf, nil, "udf"},
		{"VMDK", at(4096, 0, "KDMV"), nil, "vmdk"},
		{"VHDX", at(4096, 0, "vhdxfile"), nil, "vhdx"},
		{"dynamic VHD", at(4096, 0, "conectix"), nil, "vhd"},
		{"fixed VHD", make([]byte, EndsSize), fixed, "vhd"},
		{"ZIP", zipOf(t, "f.txt"), nil, "zip"},
		{"PDF", []byte("%PDF-1.7\n"), nil, "pdf"},
		{"text", []byte("words and more words\n"), nil, "text"},
		{"nothing known", bytes.Repeat([]byte{0, 1, 2, 3}, 100), nil, ""},
	} {
		if got := magicType(detectMagic(c.head, c.tail)); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestDetectLdSoCache(t *testing.T) {
	for _, c := range []struct {
		name, head, want string
	}{
		{"a cache", "glibc-ld.so.cache1.1\x01\x00\x00\x00", "ldsocache"},
		{"the auxiliary cache", "glibc-ld.so.auxcache-2.0\x00", ""},
		{"another version", "glibc-ld.so.cache2.0\x00", ""},
		{"a cut header", "glibc-ld.so.cache1.\x00", ""},
		{"the header further on", "\x00glibc-ld.so.cache1.1", ""},
	} {
		if got := magicType(detectMagic([]byte(c.head), []byte(c.head))); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestMagicProcessAnswersEachSample(t *testing.T) {
	var in, out bytes.Buffer
	for _, head := range []string{"%PDF-1.7\n", "text\n"} {
		in.Write(sample{int64(len(head)), []byte(head), []byte(head)}.encode())
	}
	if err := runMagic(&in, &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], "application/pdf") || !strings.Contains(lines[1], "text/plain") {
		t.Errorf("answers %q", lines)
	}
}
