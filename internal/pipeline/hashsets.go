package pipeline

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// blocklistFile is the service's own database, whose entries are checked as blocklists, not as the engine's signatures.
const blocklistFile = "chitonscan-blocklist.hsb"

// anySize is the size of a signature that matches a file of any size.
const anySize = -1

// hashKey is a signature's hash, of any of the three kinds, and the size of the file it names.
type hashKey struct {
	size int64
	n    uint8 // the hash's length, which tells the kinds apart
	hash [32]byte
}

type signature struct {
	name string
	pua  bool
}

// EngineHashes is the set of ClamAV's whole-file hash signatures, held in memory.
type EngineHashes struct{ m map[hashKey]signature }

// Len is the number of signatures.
func (e *EngineHashes) Len() int { return len(e.m) }

// Engine looks an artefact up. A match that is not PUA is preferred to one that is.
func (e *EngineHashes) Engine(size int64, h Hashes) (string, bool, bool) {
	var found signature
	ok := false
	for _, digest := range []string{h.SHA256, h.SHA1, h.MD5} {
		key, valid := newKey(digest, size)
		if !valid {
			continue
		}
		for _, key.size = range []int64{size, anySize} {
			s, hit := e.m[key]
			if hit && (!ok || found.pua && !s.pua) {
				found, ok = s, true
			}
		}
	}
	return found.name, found.pua, ok
}

// newKey reads a hex digest of MD5, SHA-1 or SHA-256.
func newKey(digest string, size int64) (hashKey, bool) {
	k := hashKey{size: size}
	switch len(digest) {
	case 32, 40, 64:
	default:
		return k, false
	}
	n, err := hex.Decode(k.hash[:], []byte(digest))
	k.n = uint8(n) //nolint:gosec // at most 32
	return k, err == nil
}

// LoadEngineHashes reads the whole-file hash signatures of the databases in dbDir: those that lie loose and those
// inside each container. ClamAV's allow lists are honoured; the PUA databases are read only with pua.
func LoadEngineHashes(ctx context.Context, dbDir string, pua bool) (*EngineHashes, error) {
	// The allow lists first: a hash or a name on one is not to be loaded.
	allowed, ignored := map[hashKey]bool{}, map[string]bool{}
	err := eachDatabase(ctx, dbDir, []string{".fp", ".sfp", ".ign2"}, func(ext string, r io.Reader) error {
		return eachLine(r, func(fields []string) {
			if ext == ".ign2" {
				ignored[fields[0]] = true
			} else if k, ok := newKey(fields[0], 0); ok {
				allowed[k] = true
			}
		})
	})
	if err != nil {
		return nil, fmt.Errorf("pipeline: hash sets: %w", err)
	}

	set := &EngineHashes{m: map[hashKey]signature{}}
	wanted := []string{".hdb", ".hsb"}
	if pua {
		wanted = append(wanted, ".hdu", ".hsu")
	}
	err = eachDatabase(ctx, dbDir, wanted, func(ext string, r io.Reader) error {
		unwanted := ext == ".hdu" || ext == ".hsu"
		return eachLine(r, func(fields []string) {
			if len(fields) < 3 || ignored[fields[2]] {
				return
			}
			size := int64(anySize)
			if fields[1] != "*" {
				n, err := strconv.ParseInt(fields[1], 10, 64)
				if err != nil || n < 0 {
					return
				}
				size = n
			}
			key, ok := newKey(fields[0], size)
			if !ok {
				return
			}
			bare := key
			bare.size = 0
			if allowed[bare] {
				return
			}
			if have, dup := set.m[key]; dup && !have.pua {
				return
			}
			set.m[key] = signature{name: strings.Clone(fields[2]), pua: unwanted}
		})
	})
	if err != nil {
		return nil, fmt.Errorf("pipeline: hash sets: %w", err)
	}
	return set, nil
}

// eachDatabase calls f with each database in dbDir that has one of the extensions, the service's own blocklist
// excepted: the loose files, and those inside each .cvd and .cld.
func eachDatabase(ctx context.Context, dbDir string, exts []string, f func(ext string, r io.Reader) error) error {
	entries, err := os.ReadDir(dbDir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		ext := filepath.Ext(e.Name())
		container := ext == ".cvd" || ext == ".cld"
		if e.IsDir() || e.Name() == blocklistFile || !container && !slices.Contains(exts, ext) {
			continue
		}
		if err := readDatabase(filepath.Join(dbDir, e.Name()), container, func(name string, r io.Reader) error {
			if ext := filepath.Ext(name); slices.Contains(exts, ext) {
				return f(ext, r)
			}
			return nil
		}); err != nil {
			return fmt.Errorf("%s: %w", e.Name(), err)
		}
	}
	return nil
}

// containerHeader is the size of the header of a .cvd or .cld, before its tar.
const containerHeader = 512

// readDatabase calls f with a loose database file, or with each file inside a container: a header followed by a tar,
// gzipped in a .cvd and, if freshclam is set to compress it, in a .cld. freshclam has verified it.
func readDatabase(path string, container bool, f func(name string, r io.Reader) error) error {
	file, err := os.Open(path) //nolint:gosec // a database file
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	if !container {
		return f(path, file)
	}
	if _, err := io.CopyN(io.Discard, file, containerHeader); err != nil {
		return fmt.Errorf("the header: %w", err)
	}
	buffered := bufio.NewReader(file)
	var content io.Reader = buffered
	if magic, err := buffered.Peek(2); err == nil && magic[0] == 0x1f && magic[1] == 0x8b {
		if content, err = gzip.NewReader(buffered); err != nil {
			return err
		}
	}
	for t := tar.NewReader(content); ; {
		h, err := t.Next()
		switch {
		case errors.Is(err, io.EOF):
			return nil
		case err != nil:
			return err
		}
		if err := f(h.Name, t); err != nil {
			return err
		}
	}
}

// eachLine calls f with the colon-separated fields of each line that has any.
func eachLine(r io.Reader, f func(fields []string)) error {
	lines := bufio.NewScanner(r)
	for lines.Scan() {
		if line := strings.TrimSpace(lines.Text()); line != "" && line[0] != '#' {
			f(strings.Split(line, ":"))
		}
	}
	return lines.Err()
}
