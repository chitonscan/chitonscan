//go:build integration && inspector

package pipeline

import (
	"bytes"
	"compress/flate"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/inspect"
	"github.com/chitonscan/chitonscan/internal/queue"
)

// noise is bytes of no format, the same in every run.
func opaqueNoise(n int) []byte {
	var out []byte
	sum := sha256.Sum256([]byte("noise"))
	for len(out) < n {
		out = append(out, sum[:]...)
		sum = sha256.Sum256(sum[:])
	}
	return out[:n]
}

// prose is n bytes of text that does not compress to nothing: hexadecimal digits of noise.
func prose(n int) []byte {
	return []byte(hex.EncodeToString(opaqueNoise(n / 2)))[:n]
}

// words is plain text of n bytes.
func words(n int) []byte {
	return bytes.Repeat([]byte("a line of plain words, as a file of text holds them\n"), n/50+1)[:n]
}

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
		for _, v := range []uint32{0x0303, uint32(key), uint32(value), 0, 0, 0} { //nolint:gosec // a test file of a few hundred bytes
			entries = binary.LittleEndian.AppendUint32(entries, v)
		}
	}
	out := []byte("glibc-ld.so.cache1.1")
	out = binary.LittleEndian.AppendUint32(out, libraries)
	out = binary.LittleEndian.AppendUint32(out, uint32(names.Len())) //nolint:gosec // a test file
	out = append(out, make([]byte, header-len(out))...)
	return append(append(out, entries...), names.Bytes()...)
}

// terminfo is a compiled terminal description in the shape ncurses writes: a header of six 16-bit numbers, the names,
// the flags, the numbers, offsets of strings, and their table.
func terminfo() []byte {
	names := []byte("standin|a stand-in terminal for a test\x00")
	flags := []byte{1, 0, 1, 1, 0, 0, 1, 0}
	if (len(names)+len(flags))%2 != 0 {
		flags = append(flags, 0)
	}
	var numbers, offsets, table []byte
	for _, n := range []int16{80, 8, 24, -1, 64, -1, 256} {
		numbers = binary.LittleEndian.AppendUint16(numbers, uint16(n)) //nolint:gosec // a small test value
	}
	for _, s := range []string{"\x1b[H\x1b[2J", "\x1b[%i%p1%d;%p2%dH", "\x1b[K", "\x1b[?1049h", "\x1b[?1049l", "\x1b[m\x0f"} {
		offsets = binary.LittleEndian.AppendUint16(offsets, uint16(len(table))) //nolint:gosec // a small test value
		table = append(append(table, s...), 0)
	}
	out := binary.LittleEndian.AppendUint16(nil, 0x011a)
	for _, v := range []int{len(names), len(flags), len(numbers) / 2, len(offsets) / 2, len(table)} {
		out = binary.LittleEndian.AppendUint16(out, uint16(v)) //nolint:gosec // a small test value
	}
	return slices.Concat(out, names, flags, numbers, offsets, table)
}

// locale is a compiled locale category in the shape glibc writes: a magic, a count, a table of offsets to the strings and
// the strings, which are UTF-8.
func locale() []byte {
	var strs [][]byte
	for i := range 40 {
		strs = append(strs, []byte("collation element "+string(rune('a'+i%26))+" of the C.UTF-8 locale\x00"))
	}
	out := binary.LittleEndian.AppendUint32(nil, 0x20090720)
	out = binary.LittleEndian.AppendUint32(out, uint32(len(strs))) //nolint:gosec // a test file
	off := uint32(8 + 4*len(strs))                                 //nolint:gosec // a small test value
	for _, s := range strs {
		out = binary.LittleEndian.AppendUint32(out, off)
		off += uint32(len(s)) //nolint:gosec // a small test value
	}
	return append(out, bytes.Join(strs, nil)...)
}

// noiseReader is an endless reader of opaqueNoise, so that the keys made from it are the same in every run, and the
// content model, which may guess a type for bytes that look random, answers the same.
type noiseReader struct{ sum [sha256.Size]byte }

func (r *noiseReader) Read(p []byte) (int, error) {
	for n := 0; n < len(p); {
		r.sum = sha256.Sum256(r.sum[:])
		n += copy(p[n:], r.sum[:])
	}
	return len(p), nil
}

// keyrings are the public parts of keys with subkeys, as gpg exports them, one after another.
func keyring(t *testing.T, n int) []byte {
	t.Helper()
	var b bytes.Buffer
	config := &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA, Rand: &noiseReader{sha256.Sum256([]byte("keys"))},
		Time: func() time.Time { return time.Unix(1700000000, 0) }}
	for i := range n {
		e, err := openpgp.NewEntity("key"+string(rune('a'+i)), "", "k@example.org", config)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.Serialize(&b); err != nil {
			t.Fatal(err)
		}
	}
	return b.Bytes()
}

func rawDeflate(t *testing.T, b []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	w, err := flate.NewWriter(&out, flate.BestCompression)
	if err == nil {
		_, err = w.Write(b)
	}
	if err == nil {
		err = w.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// encrypted is b under AES-256 in counter mode, with a key and a counter of no secret.
func encrypted(t *testing.T, b []byte) []byte {
	t.Helper()
	block, err := aes.NewCipher(opaqueNoise(32))
	if err != nil {
		t.Fatal(err)
	}
	out := make([]byte, len(b))
	cipher.NewCTR(block, opaqueNoise(aes.BlockSize)).XORKeyStream(out, b)
	return out
}

// What no method names is a caution when some of it is compressed or encrypted, which is what clamd cannot see into, and
// otherwise not: the files that images hold, and keyrings, are Clean without a name, and the same with something packed
// in them are not. Each case is a file in an archive that is walked, and the file itself.
func TestWalkedOpaque(t *testing.T) {
	client := startInspector(t)
	settings := config.Defaults()
	small := file{"small.zip", string(zipOf(t, file{"hello.txt", "hello from a small zip\n"}))}

	one := keyring(t, 1)
	ring := keyring(t, 4)
	cases := []struct {
		name string
		data []byte
		want []string
	}{
		{"ld.so.cache", ldSoCache(), nil},
		{"terminfo", terminfo(), nil},
		{"locale", locale(), nil},
		{"text", words(30000), nil},
		{"a key", one, nil},
		{"four keys", ring, nil},
		{"a keyring of the most that magic holds", bytes.Repeat(one, 2*inspect.EndsSize/len(one)), nil},

		{"a keyring with bytes after it", append(bytes.Clone(ring), opaqueNoise(600)...), []string{inspect.ReasonTypeUnknown}},
		{"a keyring with a byte after it", append(bytes.Clone(ring), 0), []string{inspect.ReasonTypeUnknown}},
		{"a keyring too large for magic", bytes.Repeat(one, 2*inspect.EndsSize/len(one)+1), []string{inspect.ReasonTypeUnknown}},
		{"raw deflate", rawDeflate(t, prose(100000)), []string{inspect.ReasonTypeUnknown}},
		{"an encrypted blob", encrypted(t, words(20000)), []string{inspect.ReasonTypeUnknown}},
		{"a small encrypted blob", encrypted(t, words(300)), []string{inspect.ReasonTypeUnknown}},
		{"random bytes", opaqueNoise(3000), []string{inspect.ReasonTypeUnknown}},
		// Magic names text from the start of a file when most of it is text, so a region that is not too large a part of
		// the start does not stop it.
		{"text with an 8 KiB encrypted region", slices.Concat(words(2000), encrypted(t, words(8192)), words(2000)),
			[]string{inspect.ReasonTypeUnknown}},
		{"text with a 1 KiB encrypted region", slices.Concat(words(2000), encrypted(t, words(1024)), words(2000)), nil},
	}
	zones, err := filepath.Glob("../inspect/testdata/zoneinfo/*")
	if err != nil || len(zones) < 4 {
		t.Fatalf("%d files of tzdata: %v", len(zones), err)
	}
	for _, z := range zones {
		b, err := os.ReadFile(z) //nolint:gosec // a fixture of the repository
		if err != nil {
			t.Fatal(err)
		}
		cases = append(cases, struct {
			name string
			data []byte
			want []string
		}{"tzdata " + filepath.Base(z), b, nil})
	}

	for _, c := range cases {
		// The file as an entry of an archive that is walked.
		data := tarOf(t, small, file{"entry", string(c.data)})
		p := New(client, evil{}, &fakeHashes{}, &memoryParts{}, 2, func() config.Settings { return settings })
		a := Artefact{ScanID: "s", Reader: &memory{data: data}}
		prepared, err := p.Prepare(t.Context(), a)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if prepared.Split == nil || prepared.Type != "tar" {
			t.Fatalf("%s: not to be walked: %+v", c.name, prepared)
		}
		a.Type, a.Split = prepared.Type, prepared.Split
		got, err := p.Scan(t.Context(), a, func(queue.Part) error { return nil })
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got.Result.Rejected || !slices.Equal(got.Result.Detail.Caution, c.want) {
			t.Errorf("%s, in an archive: caution %q, want %q: %+v", c.name, got.Result.Detail.Caution, c.want, got.Result)
		}

		// And the file as the artefact, with the entropy that the pass which hashed it recorded.
		var m inspect.Meter
		_, _ = m.Write(c.data)
		top, err := p.Prepare(t.Context(), Artefact{ScanID: "s", Reader: &memory{data: c.data}, Entropy: m.Highest()})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if !slices.Equal(top.Found.Detail.Caution, c.want) {
			t.Errorf("%s, alone: caution %q, want %q", c.name, top.Found.Detail.Caution, c.want)
		}
	}
}
