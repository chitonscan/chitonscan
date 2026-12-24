package inspect

import (
	"crypto/md5"  //nolint:gosec // one of the artefact's reported hashes, as in the store
	"crypto/sha1" //nolint:gosec // one of the artefact's reported hashes, as in the store
	"crypto/sha256"
	"hash"
	"io"
	"testing"
)

// BenchmarkMeter is what measuring costs beside the hashes it runs with: the store's three, and the walker's SHA-256. The
// bytes are written in pieces of 32 KiB, as io.Copy gives them.
func BenchmarkMeter(b *testing.B) {
	data := randomBytes(8 << 20)
	const piece = 32 << 10
	for _, c := range []struct {
		name   string
		hashes func() []hash.Hash
	}{
		{"store hashes", func() []hash.Hash { return []hash.Hash{sha256.New(), sha1.New(), md5.New()} }}, //nolint:gosec // as above
		{"walker sha256", func() []hash.Hash { return []hash.Hash{sha256.New()} }},
	} {
		for _, withMeter := range []bool{false, true} {
			name := c.name + ", without the meter"
			if withMeter {
				name = c.name + ", with the meter"
			}
			b.Run(name, func(b *testing.B) {
				b.SetBytes(int64(len(data)))
				for range b.N {
					var w []io.Writer
					for _, h := range c.hashes() {
						w = append(w, h)
					}
					if withMeter {
						w = append(w, new(Meter))
					}
					out := io.MultiWriter(w...)
					for off := 0; off < len(data); off += piece {
						_, _ = out.Write(data[off : off+piece])
					}
				}
			})
		}
	}
}
