package pipeline

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"math"
	"math/rand/v2"
	"testing"

	"github.com/chitonscan/chitonscan/internal/config"
)

func TestReaderAt(t *testing.T) {
	data := make([]byte, 3*rangeSize+100)
	rng := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // the same reads every run
	for i := range data {
		data[i] = byte(rng.Uint32()) //nolint:gosec // any byte will do
	}
	m := &memory{data: data}
	a := newReaderAt(t.Context(), m)
	for range 500 {
		off := rng.Int64N(int64(len(data)) + 10)
		p := make([]byte, rng.IntN(2*rangeSize))
		n, err := a.ReadAt(p, off)
		want := bytes.NewReader(data)
		q := make([]byte, len(p))
		wn, werr := want.ReadAt(q, off)
		// bytes.Reader reports the end only when fewer bytes are left than were asked for, as readerAt does.
		if n != wn || !bytes.Equal(p[:n], q[:wn]) || (len(p) > 0 && errors.Is(err, io.EOF) != errors.Is(werr, io.EOF)) {
			t.Fatalf("%d bytes at %d: %d, %v; want %d, %v", len(p), off, n, err, wn, werr)
		}
	}
}

func TestSniff(t *testing.T) {
	var z, tb, gz bytes.Buffer
	zw := zip.NewWriter(&z)
	if _, err := zw.Create("a"); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(&tb)
	if err := tw.WriteHeader(&tar.Header{Name: "a", Mode: 0o600}); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	gw := gzip.NewWriter(&gz)
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	at := func(off int, s string) []byte {
		b := make([]byte, sniffSize)
		copy(b[off:], s)
		return b
	}
	for name, c := range map[string]struct {
		head []byte
		want string
	}{
		"zip": {z.Bytes(), sigZIP}, "tar": {tb.Bytes(), sigTAR}, "gzip": {gz.Bytes(), sigGZIP},
		"bzip2": {[]byte("BZh91AY&SY...."), sigBZIP2}, "empty bzip2": {[]byte("BZh9\x17rE8P\x90\x00"), sigBZIP2},
		"text starting BZh":    {[]byte("BZh9 is how it starts"), sigNone},
		"xz":                   {[]byte("\xfd7zXZ\x00"), sigXZ},
		"7-zip":                {[]byte("7z\xbc\xaf\x27\x1c"), sigSevenZip},
		"zstd":                 {[]byte("\x28\xb5\x2f\xfd"), sigZstd},
		"skippable zstd frame": {[]byte("\x5a\x2a\x4d\x18"), sigZstd},
		"deb":                  {[]byte("!<arch>\ndebian-binary   "), sigDEB},
		"another ar":           {[]byte("!<arch>\nfoo.o"), sigNone},
		"rpm":                  {[]byte("\xed\xab\xee\xdb"), sigRPM},
		"rar":                  {[]byte("Rar!\x1a\x07\x01\x00"), sigRAR},
		"vmdk":                 {[]byte("KDMV"), sigVMDK},
		"vhd":                  {[]byte("conectix"), sigVHD},
		"vhdx":                 {[]byte("vhdxfile"), sigVHDX},
		"compound":             {[]byte("\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"), sigCompound},
		"iso":                  {at(32<<10+1, "CD001"), sigISO},
		"udf":                  {at(32<<10+1, "NSR03"), sigUDF},
		"udf after iso marks":  {at(34<<10+1, "NSR02"), sigUDF},
		"cab":                  {[]byte("MSCF\x00\x00\x00\x00"), sigCAB},
		"cpio":                 {[]byte("070701"), sigCPIO},
		"binary cpio":          {[]byte("\xc7\x71"), sigCPIO},
		"squashfs":             {[]byte("hsqs"), sigSquashFS},
		"text":                 {[]byte("plain"), sigNone},
		"empty":                {nil, sigNone},
	} {
		if got := sniff(c.head); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	footer := make([]byte, 1024)
	copy(footer[512:], "conectix")
	if !isFixedVHD(footer) || isFixedVHD(footer[:512]) || isFixedVHD([]byte("conectix")) {
		t.Error("isFixedVHD")
	}
}

func TestLimits(t *testing.T) {
	s := config.Defaults()
	s.ArchiveDepth, s.ArchiveEntries = 3, 2
	s.ArchiveSize, s.ArchiveRatio, s.ArchiveRatioAfter = 1000, 10, 100
	over := func(err error) string {
		var b *bomb
		if errors.As(err, &b) {
			return b.limit
		}
		return ""
	}
	// Each limit holds at itself and is passed one past it.
	l := newLimits(s, 500)
	if l.open(3) != nil || over(l.open(4)) != limitDepth {
		t.Error("depth")
	}
	first, second := l.entry(), l.entry()
	if first != nil || second != nil || over(l.entry()) != limitEntries {
		t.Error("entries")
	}
	if l.add(1000) != nil || over(l.add(1)) != limitSize {
		t.Error("size")
	}
	// An artefact of 20 bytes may expand to 200; below ratio_after nothing is a ratio.
	if newLimits(s, 1).add(100) != nil {
		t.Error("ratio before ratio_after")
	}
	l = newLimits(s, 20)
	if l.add(200) != nil || over(l.add(1)) != limitRatio {
		t.Error("ratio")
	}
	// A declared size that would wrap the sum.
	l = newLimits(s, 500)
	if l.add(10) != nil || over(l.add(math.MaxInt64)) != limitSize {
		t.Error("a size that wraps")
	}
	l = newLimits(s, 500)
	if _, err := io.Copy(io.Discard, l.count(bytes.NewReader(make([]byte, 1001)))); over(err) != limitSize {
		t.Errorf("counted read: %v", err)
	}
}
