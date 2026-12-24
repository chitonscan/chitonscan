package inspect

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"sync"

	"github.com/gabriel-vasile/mimetype"
)

// magicVersion goes into the scan profile, so that a verdict cached under another is not reused. The number after the
// library's version changes with the detectors added here and with the rules that decide from the bytes what a file is
// named or flagged for: the keyring and UTF-16 checks, and the entropy windows and thresholds (entropy.go).
const magicVersion = "mimetype 1.4.17, detectors 7"

// diskMIME starts the MIME type of each disk mark's detector.
const diskMIME = "application/x-chitonscan-"

// disks are the types the detectors added to the library give. Btrfs's mark is past the sample the process is given,
// and is looked for by the caller.
var disks = []string{DiskISO, DiskUDF, DiskVMDK, DiskVHD, DiskVHDX, DiskGPT, DiskMBR, DiskFAT, DiskExt, DiskNTFS,
	DiskHFS, DiskAPFS, DiskXFS, DiskLUKS, DiskBitLocker, DiskLVM, DiskVMDKZ}

const (
	sectorSize = 2048
	vhdFooter  = 512
)

// hasAt reports that b holds s at off.
func hasAt(b []byte, off int, s string) bool {
	return len(b) >= off+len(s) && string(b[off:off+len(s)]) == s
}

// registerDetectors adds what the library does not know. Each is tried before the library's own.
var registerDetectors = sync.OnceFunc(func() {
	mimetype.SetLimit(EndsSize)
	for _, kind := range disks {
		mimetype.Extend(func(raw []byte, _ uint32) bool { return Disk(raw) == kind }, diskMIME+kind, "."+kind)
	}
})

// detectMagic returns the MIME type of an artefact and the types it is built on, nearest first.
func detectMagic(size int64, head, tail []byte) []string {
	registerDetectors()
	// A keyring is known by reading all of it, which a detector given the head only cannot do.
	if isOpenPGPKeyring(size, head, tail) {
		return []string{openPGPMIME}
	}
	// A fixed VHD is the disk's content followed by a footer, and a detector is given the head only.
	if len(tail) >= vhdFooter && bytes.HasPrefix(tail[len(tail)-vhdFooter:], []byte("conectix")) {
		return []string{diskMIME + DiskVHD}
	}
	var chain []string
	for m := mimetype.Detect(head); m != nil; m = m.Parent() {
		t, _, _ := bytes.Cut([]byte(m.String()), []byte(";"))
		chain = append(chain, string(t))
	}
	// The library names UTF-16 only by a byte-order mark, and does not look at what follows one.
	if t := magicType(chain); (t == "" || t == textType) && isUTF16Text(size, head, tail) {
		return []string{utf16MIME, "text/plain"}
	}
	return chain
}

// runMagic is the long-lived magic process: a sample in, one line of JSON out, until the input ends.
func runMagic(in io.Reader, out io.Writer) error {
	enc := json.NewEncoder(out)
	for {
		s, err := readSample(in, EndsSize)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := enc.Encode(magicAnswer{Type: detectMagic(s.size, s.head, s.tail)}); err != nil {
			return err
		}
	}
}
