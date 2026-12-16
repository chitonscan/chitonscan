//go:build exit

// M2's exit test, run inside TestExitDeployed on the same stack: a corpus of large files, nested and encrypted
// archives, disk images and archive bombs gives the expected outcome for each; a walk interrupted by killing its worker
// resumes with the same bundles; and a blocklisted hash inside an archive is found.
package main_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"github.com/chitonscan/chitonscan/internal/db/dbtest"
)

// The limits the stack runs with, lowered from the defaults so that a few MiB take every path that gigabytes would:
// chunks, walks and the bomb limits.
const m2Settings = `settings:
  api.sync_max: 1M
  scan.max_file_bytes: 4M
  scan.chunk_size: 1M
  scan.chunk_overlap: 64K
  archive.walk_above: 1M
  archive.ratio_after: 1M
  archive.ratio: 100
`

// The test file is in two of clamd's databases by the same hash, the official one and the stack's test.hdb, and clamd
// may name either.
const (
	eicarName     = "Eicar-Test-Signature"
	eicarTestName = "ChitonScan.Test.EICAR.UNOFFICIAL"
)

// result is what a scan is expected to give. An empty field is not checked.
type result struct {
	outcome, reason, detail, mode, coverage string
	signature                               string   // of the first finding
	location                                []string // of the first finding, outermost first; nil is not checked
}

// scanned is a scan as its row and findings hold it.
type scanned struct {
	id                                      string
	outcome, reason, detail, mode, coverage string
	findings                                []finding
}

type finding struct {
	signature string
	location  []string
}

// corpus is what the tests of M2 run against.
type corpus struct {
	t      *testing.T
	s      stack
	sc     scanner
	dir    string
	pool   *pgxpool.Pool
	client *http.Client
	logs   func(service string) func() string
}

func noise(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// fixture reads one of the inspector's samples, ungzipped when it is stored gzipped.
func fixture(t *testing.T, name string) []byte {
	t.Helper()
	path := "../../internal/inspect/testdata/containers/" + name
	b, err := os.ReadFile(path) //nolint:gosec // the test's own files
	if err != nil {
		b, err = os.ReadFile(path + ".gz") //nolint:gosec // as above
		if err != nil {
			t.Fatal(err)
		}
		z, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		if b, err = io.ReadAll(z); err != nil {
			t.Fatal(err)
		}
	}
	return b
}

// entry is a file of a ZIP.
type entry struct {
	name    string
	content []byte
	deflate bool
}

func zipOf(t *testing.T, entries ...entry) []byte {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for _, e := range entries {
		method := zip.Store
		if e.deflate {
			method = zip.Deflate
		}
		w, err := z.CreateHeader(&zip.FileHeader{Name: e.name, Method: method})
		if err == nil {
			_, err = w.Write(e.content)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func gzipOf(t *testing.T, content []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	if _, err := z.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// tarGzOf is a gzipped TAR of the files.
func tarGzOf(t *testing.T, entries ...entry) []byte {
	t.Helper()
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	w := tar.NewWriter(z)
	for _, e := range entries {
		if err := w.WriteHeader(&tar.Header{Name: e.name, Mode: 0o644, Size: int64(len(e.content))}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(e.content); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// nestedZips is content in a ZIP, in a ZIP, and so on, depth ZIPs deep, the outermost with 2 MiB of noise beside it so
// that it is walked.
func nestedZips(t *testing.T, depth int, name string, content []byte) []byte {
	t.Helper()
	b := zipOf(t, entry{name: name, content: content})
	for i := 2; i <= depth; i++ {
		entries := []entry{{name: fmt.Sprintf("level%d.zip", i-1), content: b}}
		if i == depth {
			entries = append(entries, entry{name: "pad.bin", content: noise(2 << 20)})
		}
		b = zipOf(t, entries...)
	}
	return b
}

// overlappingZip has two entries that name the same bytes of the archive, as a ZIP bomb of overlapping entries does.
func overlappingZip() []byte {
	data := bytes.Repeat([]byte("overlap "), 128)
	crc := crc32.ChecksumIEEE(data)
	n := uint32(len(data)) //nolint:gosec // a kilobyte
	le := binary.LittleEndian
	var b bytes.Buffer
	put := func(v ...any) {
		for _, x := range v {
			_ = binary.Write(&b, le, x)
		}
	}
	put(uint32(0x04034b50), uint16(20), uint16(0), uint16(0), uint16(0), uint16(0), crc, n,
		n, uint16(1), uint16(0))
	b.WriteString("a")
	b.Write(data)
	cd := b.Len()
	for _, name := range []string{"a", "b"} {
		put(uint32(0x02014b50), uint16(20), uint16(20), uint16(0), uint16(0), uint16(0), uint16(0), crc,
			n, n, uint16(1), uint16(0), uint16(0), uint16(0), uint16(0), uint32(0),
			uint32(0)) // both at the first local header
		b.WriteString(name)
	}
	size := b.Len() - cd
	put(uint32(0x06054b50), uint16(0), uint16(0), uint16(2), uint16(2), uint32(size), uint32(cd), uint16(0)) //nolint:gosec // a small archive
	return b.Bytes()
}

// zeros is a ZIP of one deflated entry of n zero bytes: a ratio of about a thousand.
func zeros(t *testing.T, n int) []byte {
	t.Helper()
	var packed bytes.Buffer
	w, err := flate.NewWriter(&packed, flate.BestCompression)
	if err != nil {
		t.Fatal(err)
	}
	chunk := make([]byte, 1<<20)
	for left := n; left > 0; left -= len(chunk) {
		if _, err := w.Write(chunk[:min(left, len(chunk))]); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	// The ZIP is made by hand, since archive/zip would compress the entry itself.
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	h := &zip.FileHeader{Name: "zeros.bin", Method: zip.Deflate}
	h.CRC32, h.CompressedSize64, h.UncompressedSize64 = crc32Zeros(n), uint64(packed.Len()), uint64(n) //nolint:gosec // sizes
	cw, err := z.CreateRaw(h)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cw.Write(packed.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func crc32Zeros(n int) uint32 {
	var sum uint32
	chunk := make([]byte, 1<<20)
	for left := n; left > 0; left -= len(chunk) {
		sum = crc32.Update(sum, crc32.IEEETable, chunk[:min(left, len(chunk))])
	}
	return sum
}

// row reads the latest scan and its findings.
func (c corpus) row() scanned {
	c.t.Helper()
	var r scanned
	err := c.pool.QueryRow(c.t.Context(), `SELECT id::text, coalesce(outcome, ''), coalesce(reason, ''),
		coalesce(detail, ''), coalesce(mode, ''), coalesce(coverage, '') FROM scans ORDER BY received_at DESC LIMIT 1`).
		Scan(&r.id, &r.outcome, &r.reason, &r.detail, &r.mode, &r.coverage)
	if err != nil {
		c.t.Fatal(err)
	}
	rows, err := c.pool.Query(c.t.Context(), `SELECT signature, location FROM scan_findings WHERE scan_id = $1 ORDER BY n`, r.id)
	if err != nil {
		c.t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var f finding
		if err := rows.Scan(&f.signature, &f.location); err != nil {
			c.t.Fatal(err)
		}
		r.findings = append(r.findings, f)
	}
	return r
}

var exitCodes = map[string]int{"clean": 0, "infected": 1, "rejected": 3}

// scan uploads content as name and compares the outcome the exit code and the scan's row give with want.
func (c corpus) scan(name string, content []byte, want result, flags ...string) scanned {
	c.t.Helper()
	path := filepath.Join(c.dir, name)
	write(c.t, path, string(content))
	var out bytes.Buffer
	err := c.sc.command(c.t, path, &out, flags...).Run()
	c.sc.check(c.t, name, err, &out, exitCodes[want.outcome])
	got := c.row()
	c.compare(name, got, want)
	return got
}

func (c corpus) compare(name string, got scanned, want result) {
	c.t.Helper()
	for _, f := range []struct{ what, got, want string }{
		{"outcome", got.outcome, want.outcome}, {"reason", got.reason, want.reason}, {"mode", got.mode, want.mode},
		{"coverage", got.coverage, want.coverage},
	} {
		if f.want != "" && f.got != f.want {
			c.t.Errorf("%s: %s is %q, want %q (detail %q)", name, f.what, f.got, f.want, got.detail)
		}
	}
	if want.detail != "" && !strings.Contains(got.detail, want.detail) {
		c.t.Errorf("%s: detail is %q, want it to name %q", name, got.detail, want.detail)
	}
	if want.signature == "" && want.location == nil {
		return
	}
	if len(got.findings) == 0 {
		c.t.Errorf("%s: no findings", name)
		return
	}
	name0 := got.findings[0].signature
	if name0 == eicarTestName {
		name0 = eicarName
	}
	if want.signature != "" && name0 != want.signature {
		c.t.Errorf("%s: signature %q, want %q", name, got.findings[0].signature, want.signature)
	}
	if want.location != nil && !slices.Equal(got.findings[0].location, want.location) {
		c.t.Errorf("%s: found at %q, want %q", name, got.findings[0].location, want.location)
	}
}

// exitM2 is M2's exit test. It stops and starts the worker, so it runs before the rest of the exit test's.
func exitM2(t *testing.T, c corpus, eicar []byte) {
	const (
		test     = eicarName
		boundary = "CHITONSCAN-TEST-BOUNDARY-PATTERN" // the stack's test signature, ChitonScan.Test.Boundary
	)
	passwordFile := filepath.Join(c.dir, "password")
	write(t, passwordFile, "sec ret\n")
	wrongFile := filepath.Join(c.dir, "wrong")
	write(t, wrongFile, "not it\n")
	clean, infected, rejected := "clean", "infected", "rejected"

	// Large files: above scan.max_file_bytes they are scanned in chunks, and a signature across a boundary is found.
	large := noise(9 << 20)
	c.scan("large-clean.bin", large, result{outcome: clean, mode: "chunked", coverage: "chunked"})
	across := noise(6 << 20)
	copy(across[1<<20-len(boundary)/2:], boundary)
	c.scan("large-infected.bin", across, result{outcome: infected, mode: "chunked", signature: "ChitonScan.Test.Boundary.UNOFFICIAL"})

	// Nested archives, walked: the path of the finding goes through each.
	c.scan("nested.tar.gz", tarGzOf(t, entry{"pad.bin", noise(2 << 20), false},
		entry{"inner.zip", zipOf(t, entry{name: "payload.gz", content: gzipOf(t, eicar)}), false}),
		result{outcome: infected, mode: "archive", signature: test})
	c.scan("gzip-in-zip.zip", zipOf(t, entry{name: "pad.bin", content: noise(2 << 20)},
		entry{name: "payload.gz", content: gzipOf(t, eicar)}),
		result{outcome: infected, mode: "archive", signature: test, location: []string{"payload.gz"}})
	c.scan("depth-6.zip", nestedZips(t, 6, "eicar.com", eicar), result{outcome: infected, signature: test,
		location: []string{"level5.zip"}})

	// Known bombs, which are rejected, each naming the limit. Their content is clean: a finding is reported before a
	// rejection.
	c.scan("depth-7.zip", nestedZips(t, 7, "clean.txt", []byte("clean\n")), result{outcome: rejected, reason: "bomb_limit", detail: "depth"})
	c.scan("overlap.zip", overlappingZip(), result{outcome: rejected, reason: "bomb_limit", detail: "overlap"})
	c.scan("ratio.zip", zeros(t, 64<<20), result{outcome: rejected, reason: "bomb_limit", detail: "ratio"})

	// Encrypted archives: the right password opens them, and a wrong or no password is a rejection of its own.
	for _, name := range []string{"closed.7z", "locked.7z", "zipcrypto.zip", "aes.zip"} {
		content := fixture(t, name)
		c.scan(name, content, result{outcome: clean}, "--password-file", passwordFile)
		c.scan("wrong-"+name, content, result{outcome: rejected, reason: "encrypted_wrong_password"}, "--password-file", wrongFile)
		c.scan("none-"+name, content, result{outcome: rejected, reason: "encrypted_no_password"})
	}

	// Disk images, installers and archives the inspector reads, with a file in each.
	for _, name := range []string{"ext.img", "fat.img", "ntfs.img", "hfsplus.img", "gpt.img", "mbr.img", "plain.iso",
		"udf.iso", "disk.vmdk", "disk.vhdx", "dynamic.vhd", "fixed.vhd", "plain.xar", "plain.squashfs",
		"plain.cab", "plain.cpio", "plain.ar", "streams.msi", "plain.7z", "one.lzma"} {
		c.scan(name, fixture(t, name), result{outcome: clean})
	}

	listBeforeTheWorkerRestarts(t)
	// A stream-optimised VMDK cannot be read, so it is rejected, as the design says.
	c.scan("compressed.vmdk", fixture(t, "compressed.vmdk"), result{outcome: rejected, reason: "unsupported_format"})

	c.walkInterrupted(t, eicar)
	c.blocklisted(t)
}

// bundles is the archive a walk is interrupted in: thousands of small entries, the test file last.
func bundles(t *testing.T, eicar []byte) []byte {
	entries := []entry{{name: "pad.bin", content: noise(2 << 20)}}
	for i := range 12000 {
		entries = append(entries, entry{name: fmt.Sprintf("files/f%05d.txt", i), content: []byte("x")})
	}
	return zipOf(t, append(entries, entry{name: "zz-last.com", content: eicar})...)
}

// walkInterrupted kills the worker while it walks an archive, and starts another: the scan ends with its result, which
// it does only if the second walk makes the bundles the first had made, since the queue fails a scan whose part differs.
// The queue compares only a part that has no result yet, so clamd is paused until the worker is dead.
func (c corpus) walkInterrupted(t *testing.T, eicar []byte) {
	t.Helper()
	rdb := redis.NewClient(&redis.Options{Addr: "127.0.0.1:6379", Password: "valkey"})
	defer func() { _ = rdb.Close() }()
	path := filepath.Join(c.dir, "bundles.zip")
	write(t, path, string(bundles(t, eicar)))
	var before int
	if err := c.pool.QueryRow(t.Context(), "SELECT count(*) FROM scans").Scan(&before); err != nil {
		t.Fatal(err)
	}
	c.s.run(t, "pause", "exit-clamd")
	var out bytes.Buffer
	cmd := c.sc.command(t, path, &out)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var id string
	within(t, time.Minute, "the scan accepted", c.logs("worker"), func() bool {
		var n int
		if err := c.pool.QueryRow(t.Context(), "SELECT count(*) FROM scans").Scan(&n); err != nil || n == before {
			return false
		}
		return c.pool.QueryRow(t.Context(), "SELECT id::text FROM scans ORDER BY received_at DESC LIMIT 1").Scan(&id) == nil
	})
	made := "chiton:part:" + id + ":made"
	within(t, 5*time.Minute, "a bundle made", c.logs("worker"), func() bool {
		n, err := rdb.HLen(t.Context(), made).Result()
		return err == nil && n > 0
	})
	// With the working store paused, the walk can write no further bundle.
	c.s.run(t, "pause", "seaweedfs")
	c.s.run(t, "kill", "worker")
	atKill, err := rdb.HLen(t.Context(), made).Result()
	if err != nil {
		t.Fatal(err)
	}
	// A part's result is under its number; the hash holds the scan's other results too.
	results, err := rdb.HKeys(t.Context(), "chiton:part:"+id+":done").Result()
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(results, func(k string) bool { _, err := strconv.Atoi(k); return err == nil }) {
		t.Errorf("bundles had a result when the worker was killed, and those are not compared: %v", results)
	}
	c.s.run(t, "unpause", "seaweedfs")
	c.s.run(t, "unpause", "exit-clamd")
	// The most parts seen from now until the scan ends, after which they are removed.
	ctx, stop := context.WithCancel(t.Context())
	most := make(chan int64, 1)
	go func() {
		var seen int64
		for ctx.Err() == nil {
			if n, err := rdb.HLen(ctx, made).Result(); err == nil {
				seen = max(seen, n)
			}
			time.Sleep(20 * time.Millisecond)
		}
		most <- seen
	}()
	c.s.run(t, "up", "-d", "--no-deps", "--force-recreate", "worker")
	within(t, 2*time.Minute, "the new worker ready", c.logs("worker"), func() bool {
		code, _, err := get(t, c.client, workerHealth, "/readyz")
		return err == nil && code == http.StatusOK
	})
	select {
	case err := <-done:
		c.sc.check(t, "bundles.zip", err, &out, 1)
	case <-time.After(10 * time.Minute):
		t.Fatalf("the interrupted walk has no result; the worker:\n%s", c.s.logs("worker"))
	}
	stop()
	// Without more parts after the kill, the walk had finished and nothing was interrupted.
	if total := <-most; atKill == 0 || total <= atKill {
		t.Errorf("%d bundles made when the worker was killed and %d in all: the walk was not interrupted", atKill, total)
	}
	c.compare("bundles.zip", c.row(), result{outcome: "infected", signature: eicarName,
		location: []string{"zz-last.com"}})
}

// The files the blocklists name.
var (
	listedSized   = []byte("a file an administrator listed, with its size\n")
	listedUnsized = []byte("a file an administrator listed, with no size\n")
	listedWhole   = []byte("a file listed while the worker runs\n")
)

func sum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// list adds entries to the blocklists as the web role will: the version goes up in the same transaction, and the
// pods are told.
func list(t *testing.T, values ...string) {
	t.Helper()
	dbtest.AdminExec(t, "chitonscan", "BEGIN; INSERT INTO hash_blocklist (list, sha256, size) VALUES "+strings.Join(values, ", ")+
		"; UPDATE hash_blocklist_version SET version = version + 1; NOTIFY chitond_config; COMMIT")
}

// listBeforeTheWorkerRestarts names a file with its size and one without: the worker applies them to clamd when it
// starts, which is at once.
func listBeforeTheWorkerRestarts(t *testing.T) {
	t.Helper()
	list(t, fmt.Sprintf("('exitlist', '%s', %d)", sum(listedSized), len(listedSized)),
		fmt.Sprintf("('exitlist', '%s', NULL)", sum(listedUnsized)))
}

// blocklisted finds the listed files inside archives, after the worker has applied the lists, and a whole file that
// is listed while it runs, within seconds and though its clean verdict was cached.
func (c corpus) blocklisted(t *testing.T) {
	t.Helper()
	var version int64
	if err := c.pool.QueryRow(t.Context(), "SELECT version FROM hash_blocklist_version").Scan(&version); err != nil {
		t.Fatal(err)
	}
	loaded := func() int64 {
		code, body, err := get(t, c.client, workerHealth, "/status")
		if err != nil || code != http.StatusOK {
			return -2
		}
		var s struct {
			Blocklist struct {
				Clamd   int64  `json:"clamd"`
				Failure string `json:"failure"`
			} `json:"blocklist"`
		}
		if json.Unmarshal(body, &s) != nil {
			return -2
		}
		return s.Blocklist.Clamd
	}
	within(t, 5*time.Minute, "clamd loaded the blocklists", c.logs("worker"), func() bool { return loaded() == version })

	found := "Blocklist.exitlist"
	// In a ZIP below the walk limit, which clamd opens itself.
	c.scan("listed-sized.zip", zipOf(t, entry{name: "inner/a.txt", content: listedSized}),
		result{outcome: "infected", signature: found})
	// In one the worker walks.
	c.scan("listed-unsized.zip", zipOf(t, entry{name: "pad.bin", content: noise(2 << 20)},
		entry{name: "b.txt", content: listedUnsized}),
		result{outcome: "infected", mode: "archive", signature: found, location: []string{"b.txt"}})

	// A whole file, clean and cached, then listed: the cache is not asked before the lists.
	c.scan("whole.txt", listedWhole, result{outcome: "clean"})
	list(t, fmt.Sprintf("('exitlist', '%s', %d)", sum(listedWhole), len(listedWhole)))
	within(t, time.Minute, "the whole file blocked", c.logs("worker"), func() bool {
		path := filepath.Join(c.dir, "whole.txt")
		var out bytes.Buffer
		err := c.sc.command(t, path, &out).Run()
		var exit *exec.ExitError
		return err != nil && errors.As(err, &exit) && exit.ExitCode() == 1
	})
	c.compare("whole.txt", c.row(), result{outcome: "infected", signature: found})
}
