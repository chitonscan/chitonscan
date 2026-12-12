package pipeline

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	md5A    = "0123456789abcdef0123456789abcdef"
	md5B    = "1123456789abcdef0123456789abcdef"
	sha1A   = "0123456789abcdef0123456789abcdef01234567"
	sha256A = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	sha256B = "1123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

func write(t *testing.T, dir, name string, lines ...string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// container writes a database container holding files, as name and content pairs: a header, then a tar, gzipped or not.
func container(t *testing.T, path string, zipped bool, files ...string) []byte {
	t.Helper()
	var content bytes.Buffer
	w := tar.NewWriter(&content)
	for pair := range slices.Chunk(files, 2) {
		if err := w.WriteHeader(&tar.Header{Name: pair[0], Size: int64(len(pair[1])), Mode: 0o600}); err != nil { //nolint:gosec // files holds pairs
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(pair[1])); err != nil { //nolint:gosec // as above
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	out := bytes.NewBuffer(append([]byte("ClamAV-VDB:test"), bytes.Repeat([]byte(" "), containerHeader-15)...))
	if zipped {
		z := gzip.NewWriter(out)
		if _, err := z.Write(content.Bytes()); err != nil {
			t.Fatal(err)
		}
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
	} else {
		out.Write(content.Bytes())
	}
	if err := os.WriteFile(path, out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func lines(l ...string) string { return strings.Join(l, "\n") + "\n" }

func TestEngineHashes(t *testing.T) {
	for _, zipped := range []bool{true, false} {
		testEngineHashes(t, zipped)
	}
}

func testEngineHashes(t *testing.T, zipped bool) {
	db := t.TempDir()
	container(t, filepath.Join(db, "daily.cvd"), zipped,
		"daily.hdb", lines(md5A+":10:Md5.One", md5B+":20:Allowed.By.Hash", "not a signature", "zz:1:Bad.Hash",
			md5A+":x:Bad.Size", "# a comment"),
		"daily.hsb", lines(sha256A+":*:Sha256.Any:73", sha1A+":30:Sha1.One", sha256B+":40:Ignored.By.Name"),
		"daily.hdu", lines(md5A+":50:PUA.One", md5A+":10:PUA.Same.As.Md5.One"),
		"daily.ndb", strings.Repeat("x", 100_000)) // not read, however long its lines
	// The allow lists are honoured wherever they are, one in a .cld here.
	container(t, filepath.Join(db, "local.cld"), zipped,
		"local.fp", lines(md5B+":20:False.Positive"), "local.ign2", lines("Ignored.By.Name"))
	// Loose databases are read too, but the service's own blocklist is not.
	write(t, db, "local.hsb", sha256B+":60:Loose.One")
	write(t, db, blocklistFile, sha256B+":70:Blocklist.vendors")

	load := func(pua bool) *EngineHashes {
		t.Helper()
		set, err := LoadEngineHashes(t.Context(), db, pua)
		if err != nil {
			t.Fatal(err)
		}
		return set
	}
	for _, pua := range []bool{false, true} {
		set := load(pua)
		for _, c := range []struct {
			name string
			size int64
			h    Hashes
			want string
		}{
			{"MD5", 10, Hashes{MD5: md5A}, "Md5.One"},
			{"MD5 of another size", 11, Hashes{MD5: md5A}, ""},
			{"SHA-1", 30, Hashes{SHA1: sha1A}, "Sha1.One"},
			{"any size", 12345, Hashes{SHA256: sha256A}, "Sha256.Any"},
			{"allowed by hash", 20, Hashes{MD5: md5B}, ""},
			{"ignored by name", 40, Hashes{SHA256: sha256B}, ""},
			{"a loose database", 60, Hashes{SHA256: sha256B}, "Loose.One"},
			{"the blocklist file", 70, Hashes{SHA256: sha256B}, ""},
			{"no hashes", 10, Hashes{}, ""},
		} {
			name, isPUA, ok := set.Engine(c.size, c.h)
			if name != c.want || ok != (c.want != "") || isPUA {
				t.Errorf("pua %v, %s: %q %v %v, want %q", pua, c.name, name, isPUA, ok, c.want)
			}
		}
		name, isPUA, ok := set.Engine(50, Hashes{MD5: md5A})
		if ok != pua || isPUA != pua || pua && name != "PUA.One" {
			t.Errorf("pua %v, a PUA signature: %q %v %v", pua, name, isPUA, ok)
		}
		// Malware by one hash is preferred to PUA by another.
		name, isPUA, _ = set.Engine(50, Hashes{MD5: md5A, SHA256: sha256A})
		if name != "Sha256.Any" || isPUA {
			t.Errorf("pua %v, malware and PUA: %q %v", pua, name, isPUA)
		}
	}
}

func TestEngineHashesFailure(t *testing.T) {
	for _, zipped := range []bool{true, false} {
		db := t.TempDir()
		path := filepath.Join(db, "main.cvd")
		whole := container(t, path, zipped, "main.hdb", strings.Repeat(lines(md5A+":10:Md5.One"), 100))
		cut := containerHeader + (len(whole)-containerHeader)/4
		if err := os.WriteFile(path, whole[:cut], 0o600); err != nil {
			t.Fatal(err)
		}
		if set, err := LoadEngineHashes(t.Context(), db, false); set != nil || err == nil || !strings.Contains(err.Error(), "main.cvd") {
			t.Errorf("zipped %v, a container cut short: %v, %v", zipped, set, err)
		}
	}
	if _, err := LoadEngineHashes(t.Context(), filepath.Join(t.TempDir(), "none"), false); err == nil {
		t.Error("no database directory")
	}
}
