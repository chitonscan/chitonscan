package inspect

import (
	"bytes"
	"encoding/binary"
)

// The dynamic linker's cache, which Debian and its like write when a package installs a shared library. No method
// knows it otherwise, and it would be a type_unknown caution wherever it is walked. Its header is 48 bytes: the 20 of
// the magic and the version, nlibs and len_strings as four bytes each, and 20 more that are not used or are flags. Then
// come nlibs entries of 24 bytes each (a four-byte flags, the key and the value, each an offset from the start of the
// file to a string, four bytes of the OS version and eight of the hardware capabilities), and then the string table of
// len_strings bytes.
const (
	ldSoCacheMIME   = "application/x-chitonscan-ldsocache"
	ldSoCacheMagic  = "glibc-ld.so.cache1.1"
	ldSoCacheHeader = 48
	ldSoCacheEntry  = 24
)

// isLdSoCache reports that an artefact of size bytes, with head as its first bytes, is a cache of the dynamic linker.
// The magic alone does not make it one, as any blob can begin with it: nlibs and len_strings must be such that the
// header, the entries and the string table lie inside the artefact, there must be at least one entry, and the key and
// the value of every entry must point inside the string table. The cache is in the byte order of the machine that wrote
// it, so either is read. The head must hold every entry, as it does for a cache of up to 2,728 libraries; a longer one
// is not recognised, and is a caution as any file that nothing can name.
func isLdSoCache(size int64, head []byte) bool {
	if size < ldSoCacheHeader || len(head) < ldSoCacheHeader || !bytes.HasPrefix(head, []byte(ldSoCacheMagic)) {
		return false
	}
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		if ldSoCacheIn(order, size, head) {
			return true
		}
	}
	return false
}

func ldSoCacheIn(order binary.ByteOrder, size int64, head []byte) bool {
	nlibs, lenStrings := int64(order.Uint32(head[20:])), int64(order.Uint32(head[24:])) // at most 2^32, so no overflow
	// A cache that names no library is not one that ldconfig wrote.
	if nlibs == 0 {
		return false
	}
	table := ldSoCacheHeader + nlibs*ldSoCacheEntry
	end := table + lenStrings
	if end > size || table > int64(len(head)) {
		return false
	}
	inTable := func(off uint32) bool { return int64(off) >= table && int64(off) < end }
	for i := range nlibs {
		e := head[ldSoCacheHeader+i*ldSoCacheEntry:]
		if !inTable(order.Uint32(e[4:])) || !inTable(order.Uint32(e[8:])) {
			return false
		}
	}
	return true
}
