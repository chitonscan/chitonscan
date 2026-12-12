package inspect

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"sync"

	"github.com/gabriel-vasile/mimetype"
)

// magicVersion goes into the scan profile. The number after the library's version changes with the detectors added
// here.
const magicVersion = "mimetype 1.4.16, detectors 1"

// The MIME types of the detectors added to the library.
const (
	mimeISO  = "application/x-iso9660-image"
	mimeUDF  = "application/x-udf-image"
	mimeVMDK = "application/x-vmdk"
	mimeVHD  = "application/x-vhd"
	mimeVHDX = "application/x-vhdx"
)

const (
	sectorSize = 2048
	vhdFooter  = 512
)

// hasAt reports that b holds s at off.
func hasAt(b []byte, off int, s string) bool {
	return len(b) >= off+len(s) && string(b[off:off+len(s)]) == s
}

// isISO looks for the volume descriptor at sector 16.
func isISO(raw []byte, _ uint32) bool { return hasAt(raw, 16*sectorSize+1, "CD001") }

// isUDF looks for UDF's descriptor in the volume recognition sequence, which starts at sector 16 and, on a disc that is
// also ISO 9660, follows that format's descriptors.
func isUDF(raw []byte, _ uint32) bool {
	for sector := 16; sector < EndsSize/sectorSize; sector++ {
		off := sector*sectorSize + 1
		if hasAt(raw, off, "NSR02") || hasAt(raw, off, "NSR03") {
			return true
		}
	}
	return false
}

// registerDetectors adds what the library does not know. The one added last is tried first, so UDF comes after ISO.
var registerDetectors = sync.OnceFunc(func() {
	mimetype.SetLimit(EndsSize)
	mimetype.Extend(isISO, mimeISO, ".iso")
	mimetype.Extend(isUDF, mimeUDF, ".udf")
	mimetype.Extend(func(raw []byte, _ uint32) bool { return hasAt(raw, 0, "KDMV") }, mimeVMDK, ".vmdk")
	mimetype.Extend(func(raw []byte, _ uint32) bool { return hasAt(raw, 0, "vhdxfile") }, mimeVHDX, ".vhdx")
	mimetype.Extend(func(raw []byte, _ uint32) bool { return hasAt(raw, 0, "conectix") }, mimeVHD, ".vhd")
})

// detectMagic returns the MIME type of an artefact and the types it is built on, nearest first.
func detectMagic(head, tail []byte) []string {
	registerDetectors()
	// A fixed VHD is the disk's content followed by a footer, and a detector is given the head only.
	if len(tail) >= vhdFooter && bytes.HasPrefix(tail[len(tail)-vhdFooter:], []byte("conectix")) {
		return []string{mimeVHD}
	}
	var chain []string
	for m := mimetype.Detect(head); m != nil; m = m.Parent() {
		t, _, _ := bytes.Cut([]byte(m.String()), []byte(";"))
		chain = append(chain, string(t))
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
		if err := enc.Encode(magicAnswer{Type: detectMagic(s.head, s.tail)}); err != nil {
			return err
		}
	}
}
