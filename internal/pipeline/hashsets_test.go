package pipeline

import (
	"os"
	"path/filepath"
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

// standInSigtool "unpacks" a container by copying the files beside it named after it, or fails when the container
// holds "broken".
func standInSigtool(t *testing.T) {
	t.Helper()
	script := filepath.Join(t.TempDir(), "sigtool")
	body := `#!/bin/sh
src=${1#--unpack=}
grep -q broken "$src" && { echo "cannot unpack" >&2; exit 1; }
cp "$src".d/* .
`
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil { //nolint:gosec // a script to run
		t.Fatal(err)
	}
	old := sigtool
	sigtool = script
	t.Cleanup(func() { sigtool = old })
}

// container makes a database container whose unpacked files are the ones written into the returned directory.
func container(t *testing.T, dbDir, name string) string {
	t.Helper()
	write(t, dbDir, name, "a container")
	inside := filepath.Join(dbDir, name+".d")
	if err := os.Mkdir(inside, 0o700); err != nil {
		t.Fatal(err)
	}
	return inside
}

func TestEngineHashes(t *testing.T) {
	standInSigtool(t)
	db, work := t.TempDir(), t.TempDir()
	in := container(t, db, "daily.cvd")
	write(t, in, "daily.hdb", md5A+":10:Md5.One", md5B+":20:Allowed.By.Hash", "not a signature", "zz:1:Bad.Hash",
		md5A+":x:Bad.Size", "# a comment")
	write(t, in, "daily.hsb", sha256A+":*:Sha256.Any:73", sha1A+":30:Sha1.One", sha256B+":40:Ignored.By.Name")
	write(t, in, "daily.hdu", md5A+":50:PUA.One", md5A+":10:PUA.Same.As.Md5.One")
	write(t, in, "daily.fp", md5B+":20:False.Positive")
	write(t, in, "daily.ign2", "Ignored.By.Name")
	// Loose databases are read too, but the service's own blocklist is not.
	write(t, db, "local.hsb", sha256B+":60:Loose.One")
	write(t, db, blocklistFile, sha256B+":70:Blocklist.vendors")

	load := func(pua bool) *EngineHashes {
		t.Helper()
		set, err := LoadEngineHashes(t.Context(), db, work, pua)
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
	if left, err := os.ReadDir(work); err != nil || len(left) != 0 {
		t.Errorf("work directory not emptied: %v, %v", left, err)
	}
}

func TestEngineHashesFailure(t *testing.T) {
	standInSigtool(t)
	db, work := t.TempDir(), t.TempDir()
	write(t, db, "main.cvd", "broken")
	set, err := LoadEngineHashes(t.Context(), db, work, false)
	if set != nil || err == nil || !strings.Contains(err.Error(), "cannot unpack") {
		t.Errorf("a failed unpack: %v, %v", set, err)
	}
	if left, _ := os.ReadDir(work); len(left) != 0 {
		t.Errorf("work directory not emptied: %v", left)
	}
	if _, err := LoadEngineHashes(t.Context(), filepath.Join(db, "none"), work, false); err == nil {
		t.Error("no database directory")
	}
}
