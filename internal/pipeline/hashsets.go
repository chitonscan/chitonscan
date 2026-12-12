package pipeline

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// sigtool unpacks ClamAV's database containers. A variable so that tests can stand in for it.
var sigtool = "sigtool"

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

// LoadEngineHashes reads the whole-file hash signatures of the databases in dbDir, unpacking the containers in a
// directory of its own under workDir. ClamAV's allow lists are honoured; the PUA databases are read only with pua.
func LoadEngineHashes(ctx context.Context, dbDir, workDir string, pua bool) (*EngineHashes, error) {
	dbDir, err := filepath.Abs(dbDir)
	if err != nil {
		return nil, fmt.Errorf("pipeline: hash sets: %w", err)
	}
	tmp, err := os.MkdirTemp(workDir, "unpack-")
	if err != nil {
		return nil, fmt.Errorf("pipeline: hash sets: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmp) }()

	files, err := databases(ctx, dbDir, tmp)
	if err != nil {
		return nil, fmt.Errorf("pipeline: hash sets: %w", err)
	}

	// The allow lists first: a hash or a name on one is not to be loaded.
	allowed, ignored := map[hashKey]bool{}, map[string]bool{}
	for _, file := range files {
		switch filepath.Ext(file) {
		case ".fp", ".sfp":
			err = eachLine(file, func(fields []string) {
				if k, ok := newKey(fields[0], 0); ok {
					allowed[k] = true
				}
			})
		case ".ign2":
			err = eachLine(file, func(fields []string) { ignored[fields[0]] = true })
		}
		if err != nil {
			return nil, fmt.Errorf("pipeline: hash sets: %w", err)
		}
	}

	set := &EngineHashes{m: map[hashKey]signature{}}
	for _, file := range files {
		ext := filepath.Ext(file)
		unwanted := ext == ".hdu" || ext == ".hsu"
		if !slices.Contains([]string{".hdb", ".hsb", ".hdu", ".hsu"}, ext) || unwanted && !pua {
			continue
		}
		err := eachLine(file, func(fields []string) {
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
		if err != nil {
			return nil, fmt.Errorf("pipeline: hash sets: %w", err)
		}
	}
	return set, nil
}

// databases gives the files to read: those loose in dbDir, and those unpacked from its containers into tmp.
func databases(ctx context.Context, dbDir, tmp string) ([]string, error) {
	entries, err := os.ReadDir(dbDir)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, e := range entries {
		path := filepath.Join(dbDir, e.Name())
		switch ext := filepath.Ext(e.Name()); {
		case e.IsDir() || e.Name() == blocklistFile:
		case ext == ".cvd" || ext == ".cld":
			into := filepath.Join(tmp, e.Name())
			if err := os.Mkdir(into, 0o700); err != nil {
				return nil, err
			}
			cmd := exec.CommandContext(ctx, sigtool, "--unpack="+path) //nolint:gosec // our own program and directory
			cmd.Dir = into
			if out, err := cmd.CombinedOutput(); err != nil {
				return nil, fmt.Errorf("unpacking %s: %w: %.200s", e.Name(), err, strings.TrimSpace(string(out)))
			}
		default:
			files = append(files, path)
		}
	}
	err = filepath.WalkDir(tmp, func(path string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			files = append(files, path)
		}
		return err
	})
	return files, err
}

// eachLine calls f with the colon-separated fields of each line that has any.
func eachLine(path string, f func(fields []string)) error {
	file, err := os.Open(path) //nolint:gosec // a database file
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	lines := bufio.NewScanner(file)
	for lines.Scan() {
		if line := strings.TrimSpace(lines.Text()); line != "" && line[0] != '#' {
			f(strings.Split(line, ":"))
		}
	}
	if err := lines.Err(); err != nil && !errors.Is(err, fs.ErrClosed) {
		return fmt.Errorf("reading %s: %w", filepath.Base(path), err)
	}
	return nil
}
