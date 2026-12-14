//go:build inspector

package inspect

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"image"
	"image/png"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// These run in the inspector image, with its tools, under the filter.
const (
	imageExec     = "/usr/local/bin/inspect-exec"
	imageMagika   = "/usr/local/bin/magika-pipe"
	imageBinwalk  = "/usr/local/bin/binwalk-pipe"
	imageSevenZip = "/usr/lib/7zip/7z"
)

func picture(t *testing.T) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 64, 64))
	for i := range img.Pix {
		img.Pix[i] = byte(i * 7)
	}
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func tarball(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	content := bytes.Repeat([]byte("a line of text in a file\n"), 200)
	err := w.WriteHeader(&tar.Header{Name: "file.txt", Mode: 0o644, Size: int64(len(content)), ModTime: time.Unix(1700000000, 0), Format: tar.FormatUSTAR})
	if err == nil {
		_, err = w.Write(content)
	}
	if err == nil {
		err = w.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func gzipped(t *testing.T, content []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, err := w.Write(content)
	if err == nil {
		err = w.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestTools(t *testing.T) {
	i := newInspector(t, imageExec, imageMagika, imageBinwalk, imageSevenZip, time.Minute)

	b, err := os.ReadFile("testdata/magika-standard_v3_3.min.json")
	if err != nil || !json.Valid(b) {
		t.Fatal("no model configuration", err)
	}
	versions := i.client.Versions()
	for tool, want := range map[string]string{"mimetype": magicVersion, "magika": "magika 1.1.0 standard_v3_3", "binwalk": "binwalk 3.1.0"} {
		if versions[tool] != want {
			t.Errorf("version of %s is %q, want %q", tool, versions[tool], want)
		}
	}

	program, err := os.ReadFile(imageMagika) // an ELF much larger than both ends
	if err != nil {
		t.Fatal(err)
	}
	source, err := os.ReadFile("supervisor.go")
	if err != nil {
		t.Fatal(err)
	}
	pic := picture(t)
	archive := zipOf(t, "f.txt")
	iso := at(64<<10, 16*sectorSize+1, "CD001")
	iso[16*sectorSize] = 1
	for _, c := range []struct {
		name    string
		content []byte
		want    string
		reasons []string
	}{
		{"program", program, "elf", nil},
		{"Go source", source, "text", nil},
		{"picture", pic, "png", nil},
		{"ZIP", archive, "zip", nil},
		{"TAR", tarball(t), "tar", nil},
		{"GZIP", gzipped(t, source), "gzip", nil},
		{"ISO 9660", iso, "iso", nil},
		{"ZIP after a picture", slices.Concat(pic, archive), "png", []string{ReasonEmbedded, ReasonPolyglot}},
		{"program after a picture", slices.Concat(pic, program), "png", []string{ReasonEmbedded}},
		{"nothing", nil, "", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			d, err := i.client.Detect(t.Context(), DetectInput{Size: int64(len(c.content)), Stream: bytes.NewReader(c.content), EmbeddedMax: anySize})
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("%+v", d)
			if c.name == "nothing" {
				return // only that an empty artefact is answered
			}
			if d.Type != c.want {
				t.Errorf("type %q, want %q", d.Type, c.want)
			}
			// Another method may not know a type; only what the case is about is checked.
			for _, r := range c.reasons {
				if !slices.Contains(d.Reasons, r) {
					t.Errorf("no reason %q in %v", r, d.Reasons)
				}
			}
			if c.reasons == nil && len(d.Reasons) != 0 {
				t.Errorf("reasons %s, want none", strings.Join(d.Reasons, ","))
			}
		})
	}
	scratchEmpty(t, i.work)
}

// The real binwalk-pipe answers with the number of bytes it scanned, and gives no answer for input it cannot read.
func TestBinwalkPipeRead(t *testing.T) {
	run := func(stdin string) ([]byte, error) {
		t.Helper()
		in, err := os.Open(stdin) //nolint:gosec // the test's own files
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = in.Close() }()
		cmd := exec.CommandContext(t.Context(), imageBinwalk) //nolint:gosec // the image's tool
		cmd.Stdin = in
		return cmd.Output()
	}
	content := zipOf(t, "f.txt")
	file := filepath.Join(t.TempDir(), "in")
	if err := os.WriteFile(file, content, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := run(file)
	if err != nil || !bytes.Contains(out, fmt.Appendf(nil, `"size":%d`, len(content))) || !bytes.Contains(out, []byte(`"name":"zip"`)) {
		t.Errorf("a ZIP of %d bytes: %v, %s", len(content), err, out)
	}
	// Reading a directory fails.
	if out, err := run(t.TempDir()); err == nil || len(out) != 0 {
		t.Errorf("input that cannot be read: %v, %s", err, out)
	}
}
