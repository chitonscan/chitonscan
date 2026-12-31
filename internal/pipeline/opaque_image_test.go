//go:build integration && inspector

package pipeline

import (
	"bytes"
	"compress/flate"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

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
	settings.ArchiveWalkAbove = 1 // every archive here is walked
	small := file{"small.zip", string(zipOf(t, file{"hello.txt", "hello from a small zip\n"}))}

	program, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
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
		// Nothing names a font's tables, whose densest windows pass 7.0.
		{"a TrueType font", trueType(t), nil},
		{"binary data with an 8 KiB encrypted region",
			slices.Concat(ldSoCache(), encrypted(t, words(8192)), ldSoCache()), []string{inspect.ReasonTypeUnknown}},
		{"a key", one, nil},
		{"four keys", ring, nil},
		{"a keyring of the most that magic holds", bytes.Repeat(one, 2*inspect.EndsSize/len(one)), nil},

		{"a keyring with bytes after it", append(bytes.Clone(ring), opaqueNoise(600)...), []string{inspect.ReasonTypeUnknown}},
		{"a keyring with a byte after it", append(bytes.Clone(ring), 0), []string{inspect.ReasonTypeUnknown}},
		// Nothing names it, and these keys' windows are no denser than a font's.
		{"a keyring too large for magic", bytes.Repeat(one, 2*inspect.EndsSize/len(one)+1), nil},
		{"raw deflate", rawDeflate(t, prose(100000)), []string{inspect.ReasonTypeUnknown}},
		{"an encrypted blob", encrypted(t, words(20000)), []string{inspect.ReasonTypeUnknown}},
		{"a small encrypted blob", encrypted(t, words(300)), []string{inspect.ReasonTypeUnknown}},
		{"random bytes", opaqueNoise(3000), []string{inspect.ReasonTypeUnknown}},
		// Magic names text from the start of a file when most of it is text, so a region that is not too large a part of
		// the start does not stop it.
		{"text with an 8 KiB encrypted region", slices.Concat(words(2000), encrypted(t, words(8192)), words(2000)),
			[]string{inspect.ReasonTypeUnknown}},
		{"text with a 1 KiB encrypted region", slices.Concat(words(2000), encrypted(t, words(1024)), words(2000)), nil},

		// What magic names text is not flagged for the content model giving it another name, as it does a bundle of
		// certificates; a program or a ZIP appended to it still is.
		{"certificates, each behind a dump of itself", caBundle(t, 150, true), nil},
		{"certificates in PEM alone", caBundle(t, 150, false), nil},
		{"text with a ZIP appended", slices.Concat(words(8000), zipOf(t, file{"hello.txt", "hello from a small zip\n"})),
			[]string{inspect.ReasonEmbedded, inspect.ReasonPolyglot}},
		{"text with a program appended", slices.Concat(words(8000), program[:65536]), []string{inspect.ReasonEmbedded}},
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

// trueType is a font's table directory and tables as dense as DejaVu's glyphs: random bytes of 162 values, about 7.3.
func trueType(t *testing.T) []byte {
	t.Helper()
	const length = 64 << 10
	out := []byte{0, 1, 0, 0, 0, 4, 0, 64, 0, 2, 0, 0} // version 1.0 and four tables
	for i, name := range []string{"glyf", "head", "loca", "maxp"} {
		out = binary.BigEndian.AppendUint32(append(out, name...), 0) // its checksum
		out = binary.BigEndian.AppendUint32(out, uint32(76+i*length))
		out = binary.BigEndian.AppendUint32(out, length)
	}
	for _, b := range opaqueNoise(8 * length) {
		if b < 162 && len(out) < 76+4*length {
			out = append(out, b)
		}
	}
	var m inspect.Meter
	_, _ = m.Write(out)
	if h := m.Highest(); h < 7.25 || h > 7.4 {
		t.Fatalf("the font is to be about 7.3: %.3f", h)
	}
	return out
}

// caBundle is n self-signed certificates in PEM, each behind a readable dump of itself when dumped is set, as some
// distributions write their bundle.
func caBundle(t *testing.T, n int, dumped bool) []byte {
	t.Helper()
	var b bytes.Buffer
	for i := range n {
		key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		name := pkix.Name{CommonName: fmt.Sprintf("Test Root CA %d", i), Organization: []string{"Test"}, Country: []string{"GB"}}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(int64(i) + 1), Subject: name, NotBefore: time.Unix(1700000000, 0),
			NotAfter: time.Unix(2000000000, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		if dumped {
			fmt.Fprintf(&b, "Certificate:\n    Data:\n        Version: 3 (0x2)\n        Serial Number: %d (0x%x)\n"+
				"        Signature Algorithm: ecdsa-with-SHA384\n        Issuer: %s\n        Validity\n"+
				"            Not Before: %s\n            Not After : %s\n        Subject: %s\n"+
				"        Subject Public Key Info:\n            Public Key Algorithm: id-ecPublicKey\n"+
				"        X509v3 extensions:\n            X509v3 Basic Constraints: critical\n                CA:TRUE\n",
				i+1, i+1, name, tmpl.NotBefore.UTC(), tmpl.NotAfter.UTC(), name)
			b.WriteString("    Signature Value:\n")
			for line := range slices.Chunk(der[len(der)-96:], 18) {
				fmt.Fprintf(&b, "        % x\n", line)
			}
		}
		if err := pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
			t.Fatal(err)
		}
	}
	return b.Bytes()
}

// chinese is n characters of punctuated prose made of 3500 Han characters, the commoner ones far more often, as in
// writing.
func chinese(n int) []rune {
	var cumulative []float64
	total := 0.0
	for i := range 3500 {
		total += 1 / float64(i+12)
		cumulative = append(cumulative, total)
	}
	noise := opaqueNoise(4 * n)
	out := make([]rune, n)
	for i := range out {
		at := float64(binary.LittleEndian.Uint32(noise[4*i:])) / (1 << 32) * total
		rank, _ := slices.BinarySearch(cumulative, at)
		switch {
		case i%64 == 63:
			out[i] = '\n'
		case i%8 == 7:
			out[i] = '，'
		default:
			out[i] = rune(0x4e00 + rank*7919%20000) // spread over the block, as common characters are
		}
	}
	return out
}

func utf16LE(s []rune) []byte {
	out := []byte{0xff, 0xfe}
	for _, u := range utf16.Encode(s) {
		out = binary.LittleEndian.AppendUint16(out, u)
	}
	return out
}

// gb18030 is n characters of punctuated Chinese as GB18030 writes the common ones: a lead byte from 0xb0 to 0xd7 and a
// second from 0xa1 to 0xfe.
func gb18030(n int) []byte {
	noise := opaqueNoise(2 * n)
	var out []byte
	for i := range n {
		if i%8 == 7 {
			out = append(out, 0xa3, 0xac) // a full-width comma
			continue
		}
		out = append(out, 0xb0+noise[2*i]%40, 0xa1+noise[2*i+1]%94)
	}
	return out
}

// Magic names a file as text from its start, so what follows is measured, against a threshold that real text stays
// under. Each case is a file in an archive that is walked, and the file itself. Only type_unknown is asserted, and for
// the Chinese in UTF-16 that nothing disagrees: the content model may add reasons of its own to the others.
func TestWalkedOpaqueText(t *testing.T) {
	client := startInspector(t)
	settings := config.Defaults()
	settings.ArchiveWalkAbove = 1 // every archive here is walked
	small := file{"small.zip", string(zipOf(t, file{"hello.txt", "hello from a small zip\n"}))}

	utf16Chinese := utf16LE(chinese(40000))
	// More than magic reads of each end, on both sides of what it does not.
	text := utf16LE([]rune(string(words(40000))))[2:]
	hidden := slices.Concat(text, opaqueNoise(64<<10), text)
	var m inspect.Meter
	_, _ = m.Write(utf16Chinese)
	if h := m.Highest(); h < inspect.ShortThreshold || h >= inspect.Threshold {
		t.Fatalf("the UTF-16 prose is to lie between the thresholds: %.3f", h)
	}

	tail := slices.Concat(words(100000), opaqueNoise(65000))
	cases := []struct {
		name string
		data []byte
		text bool // magic names it
		want bool
	}{
		{"4 KiB of text, then random bytes", slices.Concat(words(4096), opaqueNoise(8192)), true, true},
		{"100000 bytes of text, then random bytes", tail, true, true},
		{"4060 bytes of text, then random bytes", slices.Concat(words(4060), opaqueNoise(8192)), false, true},
		{"1000 bytes of text, then random bytes", slices.Concat(words(1000), opaqueNoise(8192)), false, true},
		{"an encrypted region after 8 KiB of text", slices.Concat(words(8000), encrypted(t, words(8192)), words(2000)),
			true, true},
		{"random bytes behind a UTF-16 byte-order mark", append([]byte{0xff, 0xfe}, opaqueNoise(20000)...), true, true},
		{"Chinese in UTF-16", utf16Chinese, true, false},
		{"Chinese in UTF-16 with no byte-order mark", utf16Chinese[2:], true, false},
		{"random bytes within UTF-16 text", hidden, true, true},
		{"Chinese in GB18030", gb18030(40000), true, false},
		{"a zip of dense content", zipOf(t, file{"digits.txt", string(prose(100000))}), false, false},
	}
	for _, c := range cases {
		p := New(client, evil{}, &fakeHashes{}, &memoryParts{}, 2, func() config.Settings { return settings })
		a := Artefact{ScanID: "s", Reader: &memory{data: tarOf(t, small, file{"entry", string(c.data)})}}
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
		if caution := got.Result.Detail.Caution; got.Result.Rejected ||
			slices.Contains(caution, inspect.ReasonTypeUnknown) != c.want {
			t.Errorf("%s, in an archive: caution %q, want type_unknown %v", c.name, caution, c.want)
		}

		// And the file as the artefact, with no entropy recorded: prepare measures it.
		top, err := p.Prepare(t.Context(), Artefact{ScanID: "s", Reader: &memory{data: c.data}})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if (top.Magic == "text") != c.text {
			t.Errorf("%s: magic %q, want text %v", c.name, top.Magic, c.text)
		}
		if caution := top.Found.Detail.Caution; slices.Contains(caution, inspect.ReasonTypeUnknown) != c.want {
			t.Errorf("%s, alone: caution %q, want type_unknown %v", c.name, caution, c.want)
		}
		if strings.HasPrefix(c.name, "Chinese in UTF-16") && (len(top.Found.Detail.Caution) > 0 ||
			slices.Contains(got.Result.Detail.Caution, inspect.ReasonTypeDisagreement)) {
			t.Errorf("%s: caution %q, alone %q", c.name, got.Result.Detail.Caution, top.Found.Detail.Caution)
		}
	}

	// Text above the file limit is chunked, and measured all the same.
	settings.ScanMaxFileBytes = 64 << 10
	p := New(client, evil{}, &fakeHashes{}, &memoryParts{}, 2, func() config.Settings { return settings })
	got, err := p.Prepare(t.Context(), Artefact{ScanID: "s", Reader: &memory{data: tail}})
	if err != nil {
		t.Fatal(err)
	}
	if caution := got.Found.Detail.Caution; !slices.Equal(caution, []string{inspect.ReasonTypeUnknown}) {
		t.Errorf("large text with a random tail: caution %q", caution)
	}
}
