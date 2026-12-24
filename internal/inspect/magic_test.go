package inspect

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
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
		if got := magicType(detectMagic(int64(len(c.head)), c.head, c.tail)); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// cacheOf is a cache as glibc writes one, in the byte order given: the header, an entry for each library and their names.
func cacheOf(order binary.AppendByteOrder, libraries int) []byte {
	const header, entry = ldSoCacheHeader, ldSoCacheEntry
	var names bytes.Buffer
	var entries []byte
	put := func(b []byte, v uint32) []byte { return order.AppendUint32(b, v) }
	for i := range libraries {
		name := fmt.Sprintf("libexample%d.so.1", i)
		key := header + libraries*entry + names.Len()
		names.WriteString(name + "\x00")
		value := header + libraries*entry + names.Len()
		names.WriteString("/usr/lib/x86_64-linux-gnu/" + name + "\x00")
		for _, v := range []uint32{0x0303, uint32(key), uint32(value), 0, 0, 0} { //nolint:gosec // a test file of a few kilobytes
			entries = put(entries, v)
		}
	}
	out := put([]byte(ldSoCacheMagic), uint32(libraries)) //nolint:gosec // a test file
	out = put(out, uint32(names.Len()))                   //nolint:gosec // a test file
	out = append(out, make([]byte, header-len(out))...)
	return append(append(out, entries...), names.Bytes()...)
}

// withWord is b with the four bytes at off set.
func withWord(b []byte, order binary.ByteOrder, off int, v uint32) []byte {
	b = bytes.Clone(b)
	order.PutUint32(b[off:], v)
	return b
}

// randomBytes is bytes of no format, the same in every run.
func randomBytes(n int) []byte {
	var out []byte
	sum := sha256.Sum256([]byte("random"))
	for len(out) < n {
		out = append(out, sum[:]...)
		sum = sha256.Sum256(sum[:])
	}
	return out[:n]
}

// The cache of the dynamic linker is known by its structure, not by its first 20 bytes, which any blob can start with.
func TestDetectLdSoCache(t *testing.T) {
	le, be := binary.LittleEndian, binary.BigEndian
	cache := cacheOf(le, 8)
	const table = ldSoCacheHeader + 8*ldSoCacheEntry
	end := uint32(len(cache))                                                             //nolint:gosec // a test file of a few hundred bytes
	entry := func(i, field int) int { return ldSoCacheHeader + i*ldSoCacheEntry + field } // field 4 is the key, 8 the value
	for _, c := range []struct {
		name string
		file []byte
		want string
	}{
		{"a cache", cache, "ldsocache"},
		{"a cache written big endian", cacheOf(be, 8), "ldsocache"},
		{"a cache with one library", cacheOf(le, 1), "ldsocache"},
		{"a cache with something after its strings", append(bytes.Clone(cache), randomBytes(500)...), "ldsocache"},
		{"the most entries the head holds", cacheOf(le, (EndsSize-ldSoCacheHeader)/ldSoCacheEntry), "ldsocache"},

		{"the header and random bytes", append([]byte(ldSoCacheMagic), randomBytes(4000)...), ""},
		{"the header and zeros", append([]byte(ldSoCacheMagic), make([]byte, 4000)...), ""},
		{"the header alone", []byte(ldSoCacheMagic), "text"}, // text, as the library says
		{"a header without entries or strings", cacheOf(le, 0)[:ldSoCacheHeader], ""},
		{"a key below the string table", withWord(cache, le, entry(3, 4), table-1), ""},
		{"a key at the end of the string table", withWord(cache, le, entry(3, 4), end), ""},
		{"a key far outside the string table", withWord(cache, le, entry(7, 4), 1<<30), ""},
		{"a value below the string table", withWord(cache, le, entry(0, 8), 0), ""},
		{"a value past the string table", withWord(cache, le, entry(5, 8), end+1), ""},
		{"more libraries than the file holds", withWord(cache, le, 20, 9), ""},
		{"a string table longer than the file", withWord(cache, le, 24, end), ""},
		{"a count that overflows", withWord(cache, le, 20, 0xffffffff), ""},
		{"a cut cache", cache[:end-1], ""},
		{"more entries than the head holds", cacheOf(le, (EndsSize-ldSoCacheHeader)/ldSoCacheEntry+1), ""},

		{"the auxiliary cache", []byte("glibc-ld.so.auxcache-2.0\x00"), ""},
		{"another version", append([]byte("glibc-ld.so.cache2.0"), cache[20:]...), ""},
		{"a cut header", append([]byte("glibc-ld.so.cache1.\x00"), cache[20:]...), ""},
		{"the header further on", append([]byte{0}, cache...), ""},
	} {
		head := c.file[:min(len(c.file), EndsSize)]
		if got := magicType(detectMagic(int64(len(c.file)), head, c.file[max(0, len(c.file)-EndsSize):])); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	// The file may be longer than the head: its size is what tells where the string table ends.
	if got := magicType(detectMagic(int64(len(cache)), cache[:table], nil)); got != "ldsocache" {
		t.Errorf("a cache of which the head holds the entries only: %q", got)
	}
	if got := magicType(detectMagic(int64(len(cache))-10, cache[:table], nil)); got != "" {
		t.Errorf("a cache whose size is short of its string table: %q", got)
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
