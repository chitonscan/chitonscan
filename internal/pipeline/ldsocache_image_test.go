//go:build integration && inspector

package pipeline

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"slices"
	"testing"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/inspect"
	"github.com/chitonscan/chitonscan/internal/queue"
)

// ldSoCache is a small cache as glibc writes one: its header, an entry for each library and their names.
func ldSoCache() []byte {
	const libraries, header, entry = 8, 48, 24
	var names bytes.Buffer
	var entries []byte
	for i := range libraries {
		name := "libexample" + string(rune('a'+i)) + ".so.1"
		key := header + libraries*entry + names.Len()
		names.WriteString(name + "\x00")
		value := header + libraries*entry + names.Len()
		names.WriteString("/usr/lib/x86_64-linux-gnu/" + name + "\x00")
		for _, v := range []uint32{0x0303, uint32(key), uint32(value), 0, 0, 0} {
			entries = binary.LittleEndian.AppendUint32(entries, v)
		}
	}
	out := []byte("glibc-ld.so.cache1.1")
	out = binary.LittleEndian.AppendUint32(out, libraries)
	out = binary.LittleEndian.AppendUint32(out, uint32(names.Len()))
	out = append(out, make([]byte, header-len(out))...)
	return append(append(out, entries...), names.Bytes()...)
}

// unidentifiable is bytes of no format, the same in every run.
func unidentifiable() []byte {
	var out []byte
	sum := sha256.Sum256([]byte("unidentifiable"))
	for range 64 {
		out = append(out, sum[:]...)
		sum = sha256.Sum256(sum[:])
	}
	return out
}

// A small ZIP is what has a TAR walked, and each of its entries typed. With the inspector's own tools, ld.so.cache
// beside one is no caution, and a file that nothing can name still is.
func TestWalkedLdSoCache(t *testing.T) {
	client := startInspector(t)
	settings := config.Defaults()
	small := file{"small.zip", string(zipOf(t, file{"hello.txt", "hello from a small zip\n"}))}
	cache := file{"etc/ld.so.cache", string(ldSoCache())}
	for name, c := range map[string]struct {
		files []file
		want  []string
	}{
		"ld.so.cache":              {[]file{cache, small}, nil},
		"with an unidentified one": {[]file{cache, small, {"blob", string(unidentifiable())}}, []string{inspect.ReasonTypeUnknown}},
	} {
		data := tarOf(t, c.files...)
		p := New(client, evil{}, &fakeHashes{}, &memoryParts{}, 2, func() config.Settings { return settings })
		a := Artefact{ScanID: "s", Reader: &memory{data: data}}
		prepared, err := p.Prepare(t.Context(), a)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if prepared.Split == nil || prepared.Type != "tar" {
			t.Fatalf("%s: not to be walked: %+v", name, prepared)
		}
		a.Type, a.Split = prepared.Type, prepared.Split
		got, err := p.Scan(t.Context(), a, func(queue.Part) error { return nil })
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !got.Result.Detail.Walked || got.Result.Rejected || !slices.Equal(got.Result.Detail.Caution, c.want) {
			t.Errorf("%s: caution %q, want %q: %+v", name, got.Result.Detail.Caution, c.want, got.Result)
		}
	}
}
