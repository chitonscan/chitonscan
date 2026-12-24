package inspect

import (
	"encoding/binary"
	"unicode"
	"unicode/utf16"
)

// utf16MIME is magic's answer for text that isUTF16Text recognises.
const utf16MIME = "text/x-chitonscan-utf16"

// isUTF16Text reports that an artefact of size bytes, given by its two ends, is UTF-16 text: both ends decode, whole,
// to assigned characters with no controls but tab, line feed, form feed and carriage return, and the head holds a
// separator. Without the separator, a table of small numbers could pass as letters, and single-byte text behind a
// byte-order mark as Han characters. What lies between the ends is not looked at.
func isUTF16Text(size int64, head, tail []byte) bool {
	if size%2 != 0 || len(head)%2 != 0 || len(tail)%2 != 0 {
		return false
	}
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		if separated(order, head) && decodes(order, head, false, size > int64(len(head))) &&
			decodes(order, tail, size > int64(len(tail)), false) {
			return true
		}
	}
	return false
}

// separated reports that b holds a space, a line feed, or an ideographic space, comma or full stop.
func separated(order binary.ByteOrder, b []byte) bool {
	for ; len(b) >= 2; b = b[2:] {
		switch order.Uint16(b) {
		case ' ', '\n', 0x3000, 0x3001, 0x3002, 0xff0c:
			return true
		}
	}
	return false
}

// decodes reports that b is UTF-16 text. A surrogate pair may be cut by the start of b, its end, or both, when the
// artefact goes on there.
func decodes(order binary.ByteOrder, b []byte, cutStart, cutEnd bool) bool {
	for i := 0; i < len(b); i += 2 {
		r := rune(order.Uint16(b[i:]))
		if utf16.IsSurrogate(r) {
			low := r >= 0xdc00
			if low && i == 0 && cutStart {
				continue
			}
			if i+2 == len(b) {
				return cutEnd && !low
			}
			i += 2
			if r = utf16.DecodeRune(r, rune(order.Uint16(b[i:]))); r == unicode.ReplacementChar {
				return false
			}
		}
		switch {
		case r == '\t', r == '\n', r == '\f', r == '\r', unicode.IsGraphic(r), unicode.Is(unicode.Cf, r):
		default:
			return false
		}
	}
	return true
}
