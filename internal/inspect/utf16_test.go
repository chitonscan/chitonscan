package inspect

import (
	"bytes"
	"encoding/binary"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

// asUTF16 is the units of s in one byte order, behind a byte-order mark when bom is set.
func asUTF16(order binary.AppendByteOrder, bom bool, units ...uint16) []byte {
	var out []byte
	if bom {
		out = order.AppendUint16(out, 0xfeff)
	}
	for _, u := range units {
		out = order.AppendUint16(out, u)
	}
	return out
}

func units(s string) []uint16 { return utf16.Encode([]rune(s)) }

// samples is what magic is given of an artefact.
func samples(b []byte) (size int64, head, tail []byte) {
	return int64(len(b)), b[:min(len(b), EndsSize)], b[max(0, len(b)-EndsSize):]
}

func TestDetectMagicUTF16(t *testing.T) {
	le, be := binary.LittleEndian, binary.BigEndian
	chinese := units("春眠不觉晓，处处闻啼鸟。夜来风雨声，花落知多少。\n")
	english := units("a line of plain words\r\n")
	// within is English with the units in the middle of it.
	within := func(u ...uint16) []byte { return asUTF16(le, false, slices.Concat(english, u, english)...) }

	long := slices.Repeat(english, 100000/len(english)+1)
	long = long[:100000]
	// An emoji is a surrogate pair. One is cut by the end of the head, and one by the start of the tail.
	cut := slices.Clone(long)
	for _, at := range []int{EndsSize/2 - 1, len(cut) - EndsSize/2 - 1} {
		copy(cut[at:], units("😀"))
	}
	random := asUTF16(le, false, long...)
	copy(random[len(random)-EndsSize:], randomBytes(EndsSize))

	for _, c := range []struct {
		name  string
		data  []byte
		utf16 bool
		want  string
	}{
		{"Chinese, little endian", asUTF16(le, false, chinese...), true, "text"},
		{"Chinese, big endian", asUTF16(be, false, chinese...), true, "text"},
		{"Chinese, little endian, marked", asUTF16(le, true, chinese...), true, "text"},
		{"Chinese, big endian, marked", asUTF16(be, true, chinese...), true, "text"},
		{"English with CRLF", asUTF16(le, false, english...), true, "text"},
		{"over 128 KiB", asUTF16(le, false, long...), true, "text"},
		{"surrogate pairs cut by each sample", asUTF16(le, false, cut...), true, "text"},

		{"little endian behind a big-endian mark", append([]byte{0xfe, 0xff}, asUTF16(le, false, chinese...)...),
			false, "text"},
		{"random bytes", randomBytes(4000), false, ""},
		{"random bytes behind a mark", append([]byte{0xff, 0xfe}, randomBytes(4000)...), false, "text"},
		{"an ASCII PDF behind a mark", append([]byte{0xff, 0xfe}, "%PDF-1.7\n%%EOF\n\n"...), false, "pdf"},
		{"ASCII letters behind a mark", append([]byte{0xff, 0xfe}, strings.Repeat("abcdefgh", 100)...), false, "text"},
		{"a PDF header, then UTF-16", append([]byte("%PDF-1.7"), asUTF16(le, false, english...)...), false, "pdf"},
		{"an odd size", append(asUTF16(le, true, english...), 'a'), false, "text"},
		// Its samples are even, and read one byte out of step its tail still decodes.
		{"an odd size over 128 KiB", append(asUTF16(le, false, slices.Repeat(units("plain words "), 12000)...), 'a'), false, ""},
		{"a NUL", within(0), false, ""},
		{"a vertical tab", within('\v'), false, ""},
		{"a private-use character", within(0xe000), false, ""},
		{"an unassigned character", within(0x0378), false, ""},
		{"a lone high surrogate", within(0xd800), false, ""},
		{"a lone low surrogate", within(0xdc00), false, ""},
		{"a high surrogate at the end", asUTF16(le, true, append(slices.Clone(english), 0xd800)...), false, "text"},
		{"a low surrogate at the start", asUTF16(le, false, append([]uint16{0xdc00}, english...)...), false, ""},
		{"a table of small numbers", bytes.Repeat([]byte{0, 1, 2, 3}, 100), false, ""},
		{"a random tail", random, false, ""},
	} {
		chain := detectMagic(samples(c.data))
		if got := magicType(chain); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
		if got := len(chain) > 0 && chain[0] == utf16MIME; got != c.utf16 {
			t.Errorf("%s: marked UTF-16 %v, want %v: %q", c.name, got, c.utf16, chain)
		}
	}
}

// When magic names a file text, a binary answer of the model's is not compared.
func TestDetectTextAgainstTheModel(t *testing.T) {
	i := fakes(t, time.Minute)
	le := binary.LittleEndian
	ask := func(bom bool, s string) string { return string(asUTF16(le, bom, units(s)...)) }
	for _, c := range []struct {
		name, content, want, model, reasons string
	}{
		{"UTF-16, the model says mp3", ask(false, "say mp3 春眠不觉晓。\n"), "text", "mp3", ""},
		{"marked UTF-16, the model says mp3", ask(true, "say mp3 春眠不觉晓。\n"), "text", "mp3", ""},
		{"UTF-16, the model says eml", ask(true, "say eml, a message\n"), "eml", "eml", ""},
		{"single-byte text, the model says mp3", "say mp3, plain words\n", "text", "mp3", ""},
		{"single-byte text, the model says eml", "say eml, a message\n", "eml", "eml", ""},
		{"a PDF, the model says mp3", "%PDF-1.7\nsay mp3\n", "pdf", "mp3", ReasonTypeDisagreement},
	} {
		d, err := identify(t.Context(), i, c.content)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := strings.Join(d.Reasons, ","); d.Type != c.want || d.Model != c.model || got != c.reasons || d.Unidentified {
			t.Errorf("%s: type %q, model %q, reasons %q, unidentified %v; want %q, %q, %q, identified", c.name, d.Type,
				d.Model, got, d.Unidentified, c.want, c.model, c.reasons)
		}
	}
}
