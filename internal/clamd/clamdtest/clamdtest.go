// Package clamdtest provides a fake clamd for tests. It reports FOUND for
// any content containing the marker "CHITONSCAN-TEST-MARKER-7f3a9c41".
package clamdtest

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Marker makes the fake report an infection.
//
// The real engine used by the integration tests loads a signature file with the same
// marker and name (internal/engine/testdata/db), so a test can run against either.
const Marker = "CHITONSCAN-TEST-MARKER-7f3a9c41"

// Signature is the name the fake reports.
const Signature = "ChitonScan.Test.Marker"

// Start listens on a unix socket in a temp dir and returns its address.
func Start(t testing.TB) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "clamdtest")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "c.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handle(c)
		}
	}()
	return "unix://" + sock
}

// LimitMarker makes the fake report that a clamd limit was exceeded.
const LimitMarker = "LIMIT-TEST"

func verdict(name string, data []byte) string {
	if bytes.Contains(data, []byte(LimitMarker)) {
		return name + ": Heuristics.Limits.Exceeded.MaxScanTime FOUND\x00"
	}
	// What the engine says of a zip with a password-protected entry, with AlertEncryptedArchive on.
	if len(data) >= 8 && bytes.HasPrefix(data, []byte("PK\x03\x04")) && data[6]&1 == 1 {
		return name + ": Heuristics.Encrypted.Zip FOUND\x00"
	}
	if bytes.Contains(data, []byte(Marker)) {
		return name + ": " + Signature + " FOUND\x00"
	}
	return name + ": OK\x00"
}

func handle(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	cmd, err := br.ReadString(0)
	if err != nil {
		return
	}
	cmd = strings.TrimSuffix(strings.TrimPrefix(cmd, "z"), "\x00")
	switch {
	case cmd == "PING":
		io.WriteString(c, "PONG\x00")
	case cmd == "VERSION":
		io.WriteString(c, "ClamAV 1.5.5/28192/Mon Nov 23 06:24:27 2026\x00")
	case strings.HasPrefix(cmd, "SCAN "):
		p := strings.TrimPrefix(cmd, "SCAN ")
		b, err := os.ReadFile(p)
		if err != nil {
			io.WriteString(c, p+": lstat() failed: "+err.Error()+". ERROR\x00")
			return
		}
		io.WriteString(c, verdict(p, b))
	case cmd == "INSTREAM":
		var all []byte
		for {
			var h [4]byte
			if _, err := io.ReadFull(br, h[:]); err != nil {
				return
			}
			n := binary.BigEndian.Uint32(h[:])
			if n == 0 {
				break
			}
			chunk := make([]byte, n)
			if _, err := io.ReadFull(br, chunk); err != nil {
				return
			}
			all = append(all, chunk...)
		}
		io.WriteString(c, verdict("stream", all))
	}
}
