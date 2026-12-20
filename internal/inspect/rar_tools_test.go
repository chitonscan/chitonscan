//go:build inspector && rar

package inspect

import (
	"bytes"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/obs"
)

// These run in the inspector image with `unrar` added: see deploy/inspector/Dockerfile.rar-test. The archives in
// testdata/rar were made as its README says.
const imageUnrar = "/usr/bin/unrar"

const (
	eicar      = `X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`
	unicodeKey = "pässwörd"
)

func rarSample(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/rar/" + name) //nolint:gosec // the test's own files
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func rarInImage(t *testing.T) (inspector, Container) {
	t.Helper()
	i := newInspector(t, imageExec, imageMagika, imageBinwalk, imageSevenZip, time.Minute)
	return i, Container{Format: FormatRAR, Limits: wide, Command: imageUnrar, RARTimeout: time.Minute, RARScratch: 1 << 20}
}

func sorted(got []string) []string {
	slices.Sort(got)
	return got
}

func TestRARTool(t *testing.T) {
	i, job := rarInImage(t)
	basic := []string{"a.txt=alpha\n", "dir/b.txt=bravo\n", "dir/eicar.txt=" + eicar}
	for _, c := range []struct {
		file, password string
		want           []string
	}{
		{"basic5.rar", "", basic},
		{"basic4.rar", "", basic},
		{"password5.rar", unicodeKey, basic},
		{"password4.rar", unicodeKey, basic},
		{"pwheader5.rar", unicodeKey, basic},
		{"eicar5.rar", "", []string{"eicar.txt=" + eicar}},
		{"eicar4.rar", "", []string{"eicar.txt=" + eicar}},
		{"names5.rar", "", []string{"a b.txt=spaced\n", "ünï/файл.txt=cyrillic\n"}},
		// A link is nothing to read; what is beside it is.
		{"links5.rar", "", []string{"t.txt=target\n"}},
		// The second of a name is the one the command renames, and both are sent.
		{"dups5.rar", "", []string{"x(1).txt=two\n", "x.txt=one\n"}},
		{"attrs5.rar", "", []string{"locked.txt=locked\n"}},
	} {
		job.Passwords = secrets(c.password)
		data := rarSample(t, c.file)
		got, layout, err := read(t, i, bytes.NewReader(data), job)
		if !slices.Equal(sorted(got), c.want) || err != nil {
			t.Errorf("%s: %q, %v", c.file, got, err)
		}
		if layout != (Layout{Offset: 0, Size: int64(len(data))}) {
			t.Errorf("%s: layout %+v", c.file, layout)
		}
		if c.password == "" {
			continue
		}
		for _, wrong := range []obs.Secret{"", "wrong"} {
			job.Passwords = secrets(string(wrong))
			if _, _, err := read(t, i, bytes.NewReader(data), job); kind(err) != ErrorPassword {
				t.Errorf("%s with %d bytes of password: %v", c.file, len(string(wrong)), err)
			}
		}
		// Of several, the first that opens it does, and when none does it is the password that is refused.
		job.Passwords = secrets("wrong", c.password, "worse")
		if got, _, err := read(t, i, bytes.NewReader(data), job); err != nil || !slices.Equal(sorted(got), c.want) {
			t.Errorf("%s with the right password second: %q, %v", c.file, got, err)
		}
		job.Passwords = secrets("wrong", "worse")
		if _, _, err := read(t, i, bytes.NewReader(data), job); kind(err) != ErrorPassword {
			t.Errorf("%s with two wrong passwords: %v", c.file, err)
		}
	}

	// The command says which version read the archive.
	job.Passwords = nil
	c, err := i.client.OpenContainer(t.Context(), bytes.NewReader(rarSample(t, "basic5.rar")), job)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := c.(Versioned); !ok || !strings.HasPrefix(v.Version(), "UNRAR ") {
		t.Errorf("version %v", c)
	}
	_ = c.Close()
	scratchEmpty(t, i.work)
}

func TestRARToolLimits(t *testing.T) {
	i, job := rarInImage(t)
	data := bytes.NewReader(rarSample(t, "basic5.rar"))
	job.RARScratch = 4 // the archive holds more than that
	if _, _, err := read(t, i, data, job); kind(err) != ErrorSize {
		t.Errorf("scratch: %v", err)
	}
	job.RARScratch = 1 << 20
	job.Limits.Memory = 1 << 10 // a dictionary of 128 KiB
	if _, _, err := read(t, i, bytes.NewReader(rarSample(t, "basic5.rar")), job); kind(err) != ErrorMemory {
		t.Errorf("memory: %v", err)
	}
	job.Limits = Limits{Entries: 1, Size: 1 << 30, Memory: 1 << 30}
	if _, _, err := read(t, i, bytes.NewReader(rarSample(t, "basic5.rar")), job); kind(err) != ErrorEntries {
		t.Errorf("entries: %v", err)
	}
	scratchEmpty(t, i.work)
}

// A RAR cut short is never taken for the whole of it: what the command reads of it is sent, and the end says it is
// corrupt, but for a RAR4 cut between two blocks, which is as an archive with fewer files, as 7-Zip lists it.
func TestRARToolCutShort(t *testing.T) {
	i, job := rarInImage(t)
	for _, name := range []string{"basic5.rar", "basic4.rar"} {
		whole := rarSample(t, name)
		all, _, err := read(t, i, bytes.NewReader(whole), job)
		if err != nil || len(all) != 3 {
			t.Fatalf("%s: %q, %v", name, all, err)
		}
		clean, failed := 0, 0
		for n := 8; n < len(whole); n++ {
			got, _, err := read(t, i, bytes.NewReader(whole[:n]), job)
			if err == nil {
				clean++
				if name == "basic5.rar" && len(got) < len(all) {
					t.Errorf("%s cut at %d: %d files and no error", name, n, len(got))
				}
			} else if k := kind(err); k == "failure" && strings.Contains(err.Error(), "exit status 9") && name == "basic4.rar" {
				// The command ends 9, "cannot create", for a RAR4 cut within a directory's header: by the design
				// any status but those it names is a failure of the attempt, not a fault of the archive.
				failed++
			} else if k != ErrorCorrupt {
				t.Errorf("%s cut at %d: %v", name, n, err)
			}
			for _, entry := range got {
				if !slices.Contains(all, entry) {
					t.Errorf("%s cut at %d: %q is not an entry of the whole", name, n, entry)
				}
			}
		}
		t.Logf("%s: %d of %d cuts read cleanly, %d ended 9", name, clean, len(whole)-8, failed)
	}
	if _, _, err := read(t, i, strings.NewReader("Rar!\x1a\x07\x01\x00 and then nothing"), job); kind(err) != ErrorCorrupt {
		t.Errorf("a mark alone: %v", err)
	}
	scratchEmpty(t, i.work)
}

// A RAR appended to a program is found at the marks the embedded search gives, wherever it starts.
func TestRARToolAppended(t *testing.T) {
	i, job := rarInImage(t)
	decoy := []byte("Rar!\x1a\x07\x01\x00 not an archive")
	for _, stub := range []string{"stub.elf", "stub.exe"} {
		for _, rar := range []string{"eicar4.rar", "eicar5.rar"} {
			program := rarSample(t, stub)
			for name, padding := range map[string]int{"near": 0, "past 1 MiB": 3 << 20} {
				before := append(slices.Clone(program), make([]byte, padding)...)
				data := slices.Concat(before, decoy, rarSample(t, rar))
				at := int64(len(before) + len(decoy))
				// Offsets as the search gives them, each a mark; the first is no RAR.
				job.Offsets = []int64{int64(len(before)), at}
				got, layout, err := read(t, i, bytes.NewReader(data), job)
				if err != nil || !slices.Equal(got, []string{"eicar.txt=" + eicar}) || layout.Offset != at ||
					layout.Size != int64(len(rarSample(t, rar))) {
					t.Errorf("%s + %s, %s: %q %+v %v", stub, rar, name, got, layout, err)
				}
				// The same samples, whole and as committed.
				job.Offsets = []int64{int64(len(program))}
				whole := rarSample(t, "sfx"+rar[5:6]+"."+stub[5:])
				if got, _, err := read(t, i, bytes.NewReader(whole), job); err != nil || len(got) != 1 {
					t.Errorf("sfx sample of %s + %s: %q %v", stub, rar, got, err)
				}
				// No mark confirmed.
				job.Offsets = []int64{int64(len(before))}
				if _, _, err := read(t, i, bytes.NewReader(data), job); kind(err) != ErrorNoRAR {
					t.Errorf("%s + %s, %s: a mark that is no RAR: %v", stub, rar, name, err)
				}
			}
		}
	}
	scratchEmpty(t, i.work)
}
