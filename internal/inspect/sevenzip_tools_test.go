//go:build inspector

package inspect

import (
	"archive/zip"
	"bytes"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/obs"
)

// The containers in testdata/containers were made with Debian's tools: see its README.
func container(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/containers/" + name) //nolint:gosec // the test's own files
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSevenZip(t *testing.T) {
	i := newInspector(t, imageExec, imageMagika, imageBinwalk, imageSevenZip, time.Minute)
	// Each container holds these two files.
	text := strings.Repeat("a line of text in a file\n", 200)
	want := []string{"one.txt=" + text, "two.txt=second\n"}
	for _, c := range []struct{ file, format, password string }{
		{file: "plain.7z", format: Format7z},
		{file: "closed.7z", format: Format7z, password: "sec ret"},
		{file: "locked.7z", format: Format7z, password: "sec ret"},
		{file: "aes.zip", format: FormatZIP, password: "sec ret"},
		{file: "zipcrypto.zip", format: FormatZIP, password: "sec ret"},
		{file: "plain.cab", format: FormatCAB},
		{file: "plain.cpio", format: FormatCPIO},
		{file: "plain.ar", format: FormatAr},
		{file: "plain.squashfs", format: FormatSquashFS},
		{file: "bzip2.zip", format: FormatZIP},
	} {
		job := Container{Format: c.format, Passwords: secrets(c.password), Limits: wide}
		got, layout, err := read(t, i, bytes.NewReader(container(t, c.file)), job)
		slices.Sort(got)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: %d entries, %v", c.file, len(got), err)
		}
		if c.format == Format7z && layout.Size != int64(len(container(t, c.file))) {
			t.Errorf("%s: layout %+v", c.file, layout)
		}
		if c.password == "" {
			continue
		}
		for _, wrong := range []obs.Secret{"", "wrong"} {
			job.Passwords = secrets(string(wrong))
			if _, _, err := read(t, i, bytes.NewReader(container(t, c.file)), job); kind(err) != ErrorPassword {
				t.Errorf("%s with %d bytes of password: %v", c.file, len(string(wrong)), err)
			}
		}
	}

	got, _, err := read(t, i, bytes.NewReader(container(t, "one.lzma")), Container{Format: FormatLZMA, Limits: wide})
	if err != nil || len(got) != 1 || got[0] != "="+text {
		t.Errorf("lzma: %d, %v", len(got), err)
	}

	// Bytes before and after are not of the archive.
	seven := container(t, "plain.7z")
	padded := slices.Concat(bytes.Repeat([]byte("before "), 100), seven, []byte("after"))
	l, err := i.client.ListContainer(t.Context(), bytes.NewReader(padded), Container{Format: Format7z, Limits: wide})
	if err != nil || l.Offset != 700 || l.Size != int64(len(seven)) {
		t.Errorf("padded: %+v, %v", l.Layout, err)
	}

	// An archive appended to a program is found where it starts, as far in as the worker looks for one.
	far := slices.Concat([]byte("MZ"), make([]byte, 1<<20-2), seven)
	l, err = i.client.ListContainer(t.Context(), bytes.NewReader(far), Container{Format: Format7z, Limits: wide})
	if err != nil || l.Offset != 1<<20 || len(l.Entries) != 2 {
		t.Errorf("appended: %+v, %v", l.Layout, err)
	}

	// A damaged byte in the content, and a file that is no archive.
	broken := bytes.Clone(container(t, "bzip2.zip"))
	broken[60] ^= 0xff
	for name, b := range map[string][]byte{"damaged": broken, "cut": seven[:len(seven)-20], "text": []byte(text)} {
		format := Format7z
		if name == "damaged" {
			format = FormatZIP
		}
		if _, _, err := read(t, i, bytes.NewReader(b), Container{Format: format, Limits: wide}); kind(err) != ErrorCorrupt {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The format is the one asked for: 7-Zip left to itself would open what it found inside.
func TestSevenZipForcedFormat(t *testing.T) {
	i := newInspector(t, imageExec, imageMagika, imageBinwalk, imageSevenZip, time.Minute)
	var inner bytes.Buffer
	w := zip.NewWriter(&inner)
	f, err := w.Create("within.txt")
	if err == nil {
		_, err = f.Write([]byte("within"))
	}
	if err == nil {
		err = w.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	// A compound document holds its streams, of which the archive is one.
	got, _, err := read(t, i, bytes.NewReader(container(t, "streams.msi")), Container{Format: FormatCompound, Limits: wide})
	if err != nil || len(got) < 2 {
		t.Errorf("msi: %d streams, %v", len(got), err)
	}
	_, _, err = read(t, i, bytes.NewReader(inner.Bytes()), Container{Format: Format7z, Limits: wide})
	if kind(err) != ErrorCorrupt {
		t.Errorf("a ZIP opened as 7z: %v", err)
	}
}

// What 7-Zip may map is the memory given and its headroom.
func TestSevenZipMemory(t *testing.T) {
	i := newInspector(t, imageExec, imageMagika, imageBinwalk, imageSevenZip, time.Minute)
	for _, c := range []struct{ file, format string }{{"big-dictionary.7z", Format7z}, {"ppmd.7z", Format7z}} {
		for memory, want := range map[int64]string{128 << 20: "", 32 << 20: ErrorMemory, 0: ErrorMemory} {
			limits := wide
			limits.Memory = memory
			_, _, err := read(t, i, bytes.NewReader(container(t, c.file)), Container{Format: c.format, Limits: limits})
			if kind(err) != want {
				t.Errorf("%s with %d: %v, want %q", c.file, memory, err, want)
			}
		}
	}
}

// Several passwords: each encrypted entry is opened by the first that opens it, and the scan is refused for the password
// only when none does.
func TestSevenZipSeveralPasswords(t *testing.T) {
	i := newInspector(t, imageExec, imageMagika, imageBinwalk, imageSevenZip, time.Minute)
	text := strings.Repeat("a line of text in a file\n", 200)
	all := []string{"one.txt=" + text, "plain.txt=plain", "two.txt=second\n"}
	for _, c := range []struct {
		name, file string
		passwords  []string
		want       []string // what is read before the end
		kind       string   // how it ends
	}{
		{"each entry has its own, the first one right", "mixed.zip", []string{"sec ret", "other"}, all, ""},
		{"the right ones are not first", "mixed.zip", []string{"wrong", "other", "sec ret"}, all, ""},
		{"AES, the right ones last", "mixed-aes.zip", []string{"wrong", "other", "sec ret"}, all, ""},
		{"none for the second entry", "mixed.zip", []string{"sec ret", "wrong"}, all[:2], ErrorPassword},
		{"none for any", "mixed.zip", []string{"wrong", "worse"}, nil, ErrorPassword},
		{"one is not enough", "mixed.zip", []string{"sec ret"}, []string{"one.txt=" + text, "plain.txt=plain"}, ErrorPassword},
		// A wrong password that passes the check of the header: the checksum fails, and the next is tried.
		{"a lookalike, then the right one", "lookalike.zip", []string{"lk734", "sec ret"}, []string{"one.txt=" + text}, ""},
		{"a lookalike alone", "lookalike.zip", []string{"lk734"}, nil, ErrorPassword},
		{"a lookalike, then another", "lookalike.zip", []string{"lk734", "wrong"}, nil, ErrorPassword},
	} {
		job := Container{Format: FormatZIP, Passwords: secrets(c.passwords...), Limits: wide}
		got, _, err := read(t, i, bytes.NewReader(container(t, c.file)), job)
		slices.Sort(got)
		names := make([]string, len(got))
		for n, g := range got {
			names[n], _, _ = strings.Cut(g, "=")
		}
		if kind(err) != c.kind || !slices.Equal(got, c.want) && (c.kind == "" || len(got) > len(c.want)) {
			t.Errorf("%s: read %v, %v; want %d entries, ending %q", c.name, names, err, len(c.want), c.kind)
		}
	}

	// The most there may be, and no more.
	many := make([]string, MaxPasswords+1)
	for n := range many {
		many[n] = "p" + strings.Repeat("x", n)
	}
	job := Container{Format: FormatZIP, Passwords: secrets(many...), Limits: wide}
	if _, err := i.client.OpenContainer(t.Context(), bytes.NewReader(container(t, "mixed.zip")), job); err == nil {
		t.Error("more than the most passwords were sent")
	}
	job.Passwords = secrets(many[:MaxPasswords-1]...)
	job.Passwords = append(job.Passwords, "sec ret")
	if _, err := i.client.ListContainer(t.Context(), bytes.NewReader(container(t, "mixed.zip")), job); err != nil {
		t.Errorf("the most passwords: %v", err)
	}

	// 7-Zip with encrypted headers is opened by the first password that opens them.
	got, _, err := read(t, i, bytes.NewReader(container(t, "closed.7z")),
		Container{Format: Format7z, Passwords: secrets("wrong", "sec ret"), Limits: wide})
	if err != nil || len(got) != 2 {
		t.Errorf("closed headers, the second password: %v, %v", got, err)
	}
	if _, _, err := read(t, i, bytes.NewReader(container(t, "closed.7z")),
		Container{Format: Format7z, Passwords: secrets("wrong", "worse"), Limits: wide}); kind(err) != ErrorPassword {
		t.Errorf("closed headers, no password: %v", err)
	}
}
