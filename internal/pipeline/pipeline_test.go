package pipeline

import (
	"bytes"
	"context"
	"errors"
	"io"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/engine"
	"github.com/chitonscan/chitonscan/internal/inspect"
	"github.com/chitonscan/chitonscan/internal/queue"
)

// memory is a Reader over bytes, which may claim another size than it has.
type memory struct {
	data  []byte
	size  int64 // what Size says; 0 for the data's length
	opens int
}

func (m *memory) Size() int64 {
	if m.size != 0 {
		return m.size
	}
	return int64(len(m.data))
}

func (m *memory) Open(context.Context) (io.ReadCloser, error) {
	m.opens++
	return io.NopCloser(bytes.NewReader(m.data)), nil
}

func (m *memory) OpenRange(_ context.Context, off, n int64) (io.ReadCloser, error) {
	// An artefact that claims a large size repeats its data.
	b := make([]byte, n)
	for i := range b {
		if len(m.data) > 0 {
			b[i] = m.data[(off+int64(i))%int64(len(m.data))]
		}
	}
	return io.NopCloser(bytes.NewReader(b)), nil
}

type fakeInspector struct {
	fakeReader
	d            inspect.Detection
	err          error
	head, tail   []byte
	size         int64
	streamed     []byte
	streamAbsent bool
}

func (f *fakeInspector) Detect(_ context.Context, in inspect.DetectInput) (inspect.Detection, error) {
	f.head, f.tail, f.size, f.streamAbsent = in.Head, in.Tail, in.Size, in.Stream == nil
	if in.Stream != nil {
		f.streamed, _ = io.ReadAll(in.Stream)
	}
	return f.d, f.err
}

func (f *fakeInspector) Versions() map[string]string { return nil }

type fakeEngine struct {
	reply engine.Reply
	err   error
	got   []byte
}

func (f *fakeEngine) Scan(_ context.Context, r io.Reader) (engine.Reply, error) {
	f.got, _ = io.ReadAll(r)
	return f.reply, f.err
}

type fakeHashes struct {
	signature, list string
	pua             bool
	engineAsked     bool
}

func (f *fakeHashes) Engine(int64, Hashes) (string, bool, bool) {
	f.engineAsked = true
	return f.signature, f.pua, f.signature != ""
}

func (f *fakeHashes) Blocklist(int64, string) (string, bool) { return f.list, f.list != "" }

func pipelineWith(i *fakeInspector, e *fakeEngine, h *fakeHashes, change func(*config.Settings)) *Pipeline {
	s := config.Defaults()
	if change != nil {
		change(&s)
	}
	return New(i, e, h, nil, 1, func() config.Settings { return s })
}

// sample is a small archive for a type that the bomb check reads; nil for any other.
func sample(t *testing.T, typ string) []byte {
	t.Helper()
	switch typ {
	case "zip", "docx", "apk", "jar":
		return zipOf(t, file{"a", "hi"})
	case "tar":
		return tarOf(t, file{"a", "hi"})
	case "gzip":
		return gzipOf(t, []byte("hi"))
	case "bzip2":
		return bzip2Hi
	case "xz":
		return xzOf(t, []byte("hi"))
	case "zstd":
		return zstdOf(t, []byte("hi"))
	case "zlib":
		return zlibOf(t, []byte("hi"))
	case "lzma":
		return lzmaOf(t, []byte("hi"))
	case "msi":
		return holding(inspect.FormatCompound, packedEntry{Name: "a", Data: "hi"})
	}
	if format, ok := containerKinds[typ]; ok {
		return holding(format, packedEntry{Name: "a", Data: "hi"})
	}
	return nil
}

// prepare runs Prepare on size bytes detected as typ, or for an archive the worker reads on a real one.
func prepare(t *testing.T, typ string, size int64, h *fakeHashes, change func(*config.Settings)) Prepared {
	t.Helper()
	return prepareAs(t, inspect.Detection{Type: typ, Magic: typ}, size, h, change)
}

// prepareAs is prepare for what the methods are given as answering.
func prepareAs(t *testing.T, d inspect.Detection, size int64, h *fakeHashes, change func(*config.Settings)) Prepared {
	t.Helper()
	typ := d.Type
	p := pipelineWith(&fakeInspector{d: d}, &fakeEngine{}, h, change)
	data := []byte("content")
	if real := sample(t, typ); real != nil {
		data, size = real, 0
	}
	got, err := p.Prepare(t.Context(), Artefact{Reader: &memory{data: data, size: size}})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func signatures(r PartResult) []string {
	var out []string
	for _, f := range r.Detail.Findings {
		out = append(out, f.Kind+" "+f.Severity+" "+f.Signature)
	}
	return out
}

// What the model alone takes for a format clamd does not open and nothing walks, with no mark of it, is a guess: the
// artefact is not rejected for it, at any size.
func TestModelGuessNotUnreadable(t *testing.T) {
	max := int64(config.Defaults().ScanMaxFileBytes)
	for _, typ := range []string{"rpm", "rar", "apfs", "xfs", "btrfs", "luks", "bitlocker", "lvm", "vmdkz"} {
		for _, size := range []int64{100, max + 1} {
			got := prepareAs(t, inspect.Detection{Type: typ, Model: typ}, size, &fakeHashes{}, nil)
			if got.Found.Rejected && got.Found.Reason == ReasonUnsupportedFormat {
				t.Errorf("%s of %d bytes: %+v", typ, size, got.Found)
			}
		}
	}
}

// What clamd does not open and nothing walks is rejected, at any size.
func TestRejectedUntilItCanBeScanned(t *testing.T) {
	max := int64(config.Defaults().ScanMaxFileBytes)
	for _, typ := range []string{"rpm", "rar", "apfs", "xfs", "btrfs", "luks", "bitlocker", "lvm", "vmdkz"} {
		for _, size := range []int64{100, max + 1} {
			got := prepare(t, typ, size, &fakeHashes{}, nil)
			if !got.Decided || got.Found.Reason != ReasonUnsupportedFormat || got.Found.Detail.Text != typ {
				t.Errorf("%s of %d bytes: %+v", typ, size, got.Found)
			}
		}
	}
	// At the limit everything else is scanned, whole or walked.
	walked := []string{"zip", "docx", "apk", "tar", "gzip", "bzip2", "xz"}
	always := []string{"zstd", "zlib", "sevenzip", "cab", "cpio", "deb", "squashfs", "lzma", "xar", "iso", "udf", "vmdk",
		"vhd", "vhdx", "gpt", "mbr", "fat", "ext", "ntfs", "hfs", "msi"}
	unchunkable := []string{"dmg"}
	chunked := []string{"pdf", "pe", "elf", "doc", "outlook", "eml", "png", "text", ""}
	for _, typ := range slices.Concat(walked, unchunkable, chunked) {
		if got := prepare(t, typ, max, &fakeHashes{}, nil); got.Decided || got.Split != nil {
			t.Errorf("%q at the limit: %+v", typ, got)
		}
	}
	// What clamd does not open, or only the inspector's reader can look into, is walked at any size.
	for _, typ := range always {
		if got := prepare(t, typ, max, &fakeHashes{}, nil); got.Decided || got.Split == nil {
			t.Errorf("%s: %+v", typ, got)
		}
	}
	// Above it, what has to be walked by no walker and what nothing walks are rejected, and the rest is walked or chunked.
	for _, typ := range unchunkable {
		got := prepare(t, typ, max+1, &fakeHashes{}, nil)
		if !got.Decided || !got.Found.Rejected || got.Found.Reason != ReasonEngineLimit ||
			!strings.Contains(got.Found.Detail.Text, "cannot be scanned in chunks") {
			t.Errorf("%q above the limit: %+v", typ, got.Found)
		}
	}
	for _, typ := range walked {
		got := prepare(t, typ, max, &fakeHashes{}, func(s *config.Settings) { s.ScanMaxFileBytes = 1 })
		if got.Decided {
			t.Errorf("%q above the limit: rejected %s %s", typ, got.Found.Reason, got.Found.Detail.Text)
		}
	}
	for _, typ := range chunked {
		if got := prepare(t, typ, max+1, &fakeHashes{}, nil); got.Decided {
			t.Errorf("%q above the limit: rejected %s", typ, got.Found.Reason)
		}
	}
}

// A file scanned in chunks that neither magic nor the embedded search names, or on which the methods disagree, is
// flagged. The content model's answer alone does not name a file.
func TestPrepareChunkedUnidentified(t *testing.T) {
	max := int64(config.Defaults().ScanMaxFileBytes)
	for _, c := range []struct {
		name    string
		d       inspect.Detection
		entropy float64
		size    int64
		want    []string
	}{
		{"no method, packed", inspect.Detection{Unidentified: true}, 7.9, max + 1, []string{"type_unknown", "chunked_unidentified"}},
		{"no method, plain", inspect.Detection{Unidentified: true}, 5, max + 1, []string{"chunked_unidentified"}},
		{"the model alone", inspect.Detection{Type: "text", Model: "text", Unidentified: true}, 5, max + 1, []string{"chunked_unidentified"}},
		{"the model alone, packed", inspect.Detection{Type: "text", Model: "text", Unidentified: true}, 7.9, max + 1,
			[]string{"type_unknown", "chunked_unidentified"}},
		{"text, packed", inspect.Detection{Type: "text", Magic: "text"}, 7.9, max + 1, []string{"type_unknown"}},
		{"text, plain", inspect.Detection{Type: "text", Magic: "text"}, 7.2, max + 1, nil},
		{"named by the embedded search", inspect.Detection{Type: "pe", Embedded: "pe"}, 7.9, max + 1, nil},
		{"the methods disagree", inspect.Detection{Type: "pe", Magic: "pe", Reasons: []string{inspect.ReasonTypeDisagreement}}, 5, max + 1,
			[]string{"type_disagreement", "chunked_unidentified"}},
		{"polyglot", inspect.Detection{Type: "pe", Magic: "pe", Reasons: []string{inspect.ReasonPolyglot}}, 5, max + 1, []string{"polyglot"}},
		{"not chunked, packed", inspect.Detection{Unidentified: true}, 7.9, max, []string{"type_unknown"}},
		{"not chunked, plain", inspect.Detection{Unidentified: true}, 5, max, nil},
	} {
		i := &fakeInspector{d: c.d}
		p := pipelineWith(i, &fakeEngine{}, &fakeHashes{}, nil)
		got, err := p.Prepare(t.Context(), Artefact{Reader: &memory{data: []byte("content"), size: c.size}, Entropy: c.entropy})
		if err != nil || !slices.Equal(got.Found.Detail.Caution, c.want) {
			t.Errorf("%s: %v, %v; want %v", c.name, got.Found.Detail.Caution, err, c.want)
		}
	}
}

// A job queued before the entropy was recorded has none: it is not taken for 0. An artefact that is unidentified, or that
// magic names text, is read once to measure it, beyond the read that detection makes, and one otherwise named, or empty,
// or whose entropy is recorded, is not read.
func TestPrepareWithoutRecordedEntropy(t *testing.T) {
	packed := noise(5000)
	plain := bytes.Repeat([]byte("plain words "), 400)
	for _, c := range []struct {
		name    string
		d       inspect.Detection
		data    []byte
		entropy float64
		want    []string
		opens   int
	}{
		{"not recorded, packed", inspect.Detection{Unidentified: true}, packed, 0, []string{"type_unknown"}, 2},
		{"not recorded, plain", inspect.Detection{Unidentified: true}, plain, 0, nil, 2},
		{"recorded, packed", inspect.Detection{Unidentified: true}, packed, 7.9, []string{"type_unknown"}, 1},
		{"recorded, plain, whatever it holds", inspect.Detection{Unidentified: true}, packed, 5, nil, 1},
		{"not recorded, text, packed", inspect.Detection{Type: "text", Magic: "text"}, packed, 0, []string{"type_unknown"}, 2},
		{"not recorded, text, plain", inspect.Detection{Type: "text", Magic: "text"}, plain, 0, nil, 2},
		{"not recorded, mail", inspect.Detection{Type: "eml", Magic: "text", Model: "eml"}, packed, 0, []string{"type_unknown"}, 2},
		{"recorded, text", inspect.Detection{Type: "text", Magic: "text"}, packed, 5, nil, 1},
		{"not recorded, named", inspect.Detection{Type: "zip", Magic: "zip"}, packed, 0, nil, 1},
		{"not recorded, empty", inspect.Detection{Unidentified: true}, nil, 0, nil, 1},
	} {
		m := &memory{data: c.data}
		i := &fakeInspector{d: c.d}
		p := pipelineWith(i, &fakeEngine{}, &fakeHashes{}, nil)
		got, err := p.Prepare(t.Context(), Artefact{Reader: m, Entropy: c.entropy})
		if err != nil || !slices.Equal(got.Found.Detail.Caution, c.want) || m.opens != c.opens {
			t.Errorf("%s: %v, %v, opened %d times; want %v, %d", c.name, got.Found.Detail.Caution, err, m.opens, c.want, c.opens)
		}
	}
}

// opensOnce fails every Open after the first, which is detection's.
type opensOnce struct{ memory }

func (o *opensOnce) Open(ctx context.Context) (io.ReadCloser, error) {
	if o.opens > 0 {
		return nil, errors.New("gone")
	}
	return o.memory.Open(ctx)
}

// An artefact that cannot be read to be measured is an error, never a result without the reason.
func TestPrepareEntropyReadFails(t *testing.T) {
	for _, d := range []inspect.Detection{{Unidentified: true}, {Type: "text", Magic: "text"}} {
		p := pipelineWith(&fakeInspector{d: d}, &fakeEngine{}, &fakeHashes{}, nil)
		_, err := p.Prepare(t.Context(), Artefact{Reader: &opensOnce{memory{data: noise(5000)}}})
		if err == nil || !strings.Contains(err.Error(), "gone") {
			t.Errorf("magic %q: %v", d.Magic, err)
		}
	}
}

func TestPrepareHashes(t *testing.T) {
	max := int64(config.Defaults().ScanMaxFileBytes)
	// What clamd is given whole, it checks itself.
	h := &fakeHashes{signature: "Win.Test-1"}
	if got := prepare(t, "text", 100, h, nil); h.engineAsked || got.Decided {
		t.Errorf("a whole scan: asked %v, %+v", h.engineAsked, got.Found)
	}
	// What it is not given is checked here, and a match is Infected rather than rejected.
	for _, size := range []int64{100, max + 1} {
		typ := "text" // chunked, when above the limit
		if size == 100 {
			typ = "rar"
		}
		got := prepare(t, typ, size, &fakeHashes{signature: "Win.Test-1"}, nil)
		if !got.Decided || !got.Found.Infected || got.Found.Rejected ||
			!slices.Equal(signatures(got.Found), []string{"malware critical Win.Test-1"}) {
			t.Errorf("%s of %d bytes: %+v", typ, size, got.Found)
		}
	}
	// A PUA match is a finding, and the checks go on.
	got := prepare(t, "rar", 100, &fakeHashes{signature: "PUA.Test-1", pua: true}, nil)
	if !got.Found.PUA || got.Found.Infected || !got.Found.Rejected ||
		!slices.Equal(signatures(got.Found), []string{"pua medium PUA.Test-1"}) {
		t.Errorf("a PUA hash: %+v", got.Found)
	}
	// Blocklists are checked against every artefact.
	got = prepare(t, "text", 100, &fakeHashes{list: "vendors"}, nil)
	if !got.Decided || !got.Found.Infected ||
		!slices.Equal(signatures(got.Found), []string{"malware critical Blocklist.vendors"}) {
		t.Errorf("a blocklisted artefact: %+v", got.Found)
	}
}

func TestPrepareExecutables(t *testing.T) {
	policy := func(p string) func(*config.Settings) {
		return func(s *config.Settings) { s.ScanExecMaxBytes, s.ScanExecPolicy = 10, p }
	}
	for _, typ := range []string{"pe", "elf", "macho", "dmg"} {
		if got := prepare(t, typ, 11, &fakeHashes{}, policy(config.ExecReject)); !got.Decided ||
			got.Found.Reason != ReasonExecutableTooLarge {
			t.Errorf("%s rejected: %+v", typ, got.Found)
		}
		got := prepare(t, typ, 11, &fakeHashes{}, policy(config.ExecFlag))
		if got.Decided || got.Found.Infected || got.Found.PUA ||
			!slices.Equal(signatures(got.Found), []string{"policy medium ChitonScan.Policy.LargeExecutable"}) {
			t.Errorf("%s flagged: %+v", typ, got.Found)
		}
		for name, got := range map[string]Prepared{
			"allowed":      prepare(t, typ, 11, &fakeHashes{}, policy(config.ExecAllow)),
			"at the limit": prepare(t, typ, 10, &fakeHashes{}, policy(config.ExecReject)),
		} {
			if got.Decided || len(got.Found.Detail.Findings) != 0 {
				t.Errorf("%s %s: %+v", typ, name, got.Found)
			}
		}
	}
	// An APK is also a ZIP: the policy applies to it before it is walked or given whole.
	n := int64(len(sample(t, "apk")))
	over := func(s *config.Settings) { s.ScanExecMaxBytes, s.ScanExecPolicy = config.Size(n-1), config.ExecReject }
	if got := prepare(t, "apk", n, &fakeHashes{}, over); got.Found.Reason != ReasonExecutableTooLarge {
		t.Errorf("apk rejected: %+v", got.Found)
	}
	// The other installers: the policy comes before anything else decides them.
	for _, typ := range []string{"msi", "deb", "rpm"} {
		if got := prepare(t, typ, 11, &fakeHashes{}, policy(config.ExecReject)); got.Found.Reason != ReasonExecutableTooLarge {
			t.Errorf("%s: %+v", typ, got.Found)
		}
	}
	for _, typ := range []string{"zip", "jar", "pdf", "text"} {
		if got := prepare(t, typ, 11, &fakeHashes{}, policy(config.ExecReject)); got.Decided {
			t.Errorf("%s is not an executable: %+v", typ, got.Found)
		}
	}
}

func TestPrepareDetection(t *testing.T) {
	content := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(i % 251)
		}
		return b
	}
	for _, n := range []int{0, 10, inspect.EndsSize, inspect.EndsSize + 1, 3 * inspect.EndsSize} {
		i := &fakeInspector{}
		p := pipelineWith(i, &fakeEngine{}, &fakeHashes{}, nil)
		data := content(n)
		if _, err := p.Prepare(t.Context(), Artefact{Reader: &memory{data: data}}); err != nil {
			t.Fatalf("%d bytes: %v", n, err)
		}
		ends := min(n, inspect.EndsSize)
		if i.head == nil || !bytes.Equal(i.head, data[:ends]) || !bytes.Equal(i.tail, data[n-ends:]) ||
			i.size != int64(n) || !bytes.Equal(i.streamed, data) {
			t.Errorf("%d bytes: head %d, tail %d, size %d, stream %d", n, len(i.head), len(i.tail), i.size, len(i.streamed))
		}
	}

	// An artefact too large to search is not opened for it.
	i := &fakeInspector{d: inspect.Detection{Type: "zip", Magic: "zip", Model: "jar", EmbeddedSkipped: true,
		Reasons: []string{inspect.ReasonTypeDisagreement}}}
	p := pipelineWith(i, &fakeEngine{}, &fakeHashes{}, func(s *config.Settings) { s.ScanEmbeddedMaxBytes = 5 })
	r := &memory{data: sample(t, "zip")}
	got, err := p.Prepare(t.Context(), Artefact{Reader: r, SignatureVersion: "daily-1"})
	if err != nil {
		t.Fatal(err)
	}
	if !i.streamAbsent || r.opens != 0 {
		t.Errorf("opened for a search it is too large for: %d", r.opens)
	}
	want := Detail{Caution: []string{inspect.ReasonTypeDisagreement}, EmbeddedSkipped: true, SignatureVersion: "daily-1"}
	if got.Type != "zip" || got.Magic != "zip" || got.Model != "jar" || !reflect.DeepEqual(got.Found.Detail, want) {
		t.Errorf("prepared %+v", got)
	}

	failed := errors.New("the inspector is down")
	p = pipelineWith(&fakeInspector{err: failed}, &fakeEngine{}, &fakeHashes{}, nil)
	if _, err := p.Prepare(t.Context(), Artefact{Reader: &memory{}}); !errors.Is(err, failed) {
		t.Errorf("an inspector failure: %v", err)
	}
}

func TestClassify(t *testing.T) {
	for signature, want := range map[string]class{
		"ChitonScan.BlocklistVersion.7":                   classMarker,
		"ChitonScan.BlocklistVersion.7.UNOFFICIAL":        classMarker,
		"Blocklist.vendors.UNOFFICIAL":                    classBlocklist,
		"Heuristics.Encrypted.Zip":                        classEncrypted,
		"Heuristics.Limits.Exceeded.MaxFiles":             classLimit,
		"Heuristics.Limits.Exceeded":                      classLimit,
		"Heuristics.Broken.Executable":                    classBroken,
		"PUA.Win.Tool.X":                                  classPUA,
		"Win.Trojan.Agent-1":                              classMalware,
		"Heuristics.Phishing.Email":                       classMalware,
		"ChitonScan.Test.EICAR.UNOFFICIAL":                classMalware,
		"Blocklist.not-from-our-file":                     classMalware,
		"Win.Trojan.PUA.Heuristics.Encrypted.Confusables": classMalware,
	} {
		if got := classify(engine.Reply{Signature: signature}); got != want {
			t.Errorf("%s: class %d, want %d", signature, got, want)
		}
	}
	if classify(engine.Reply{Clean: true}) != classClean {
		t.Error("a clean reply")
	}
}

func TestWhole(t *testing.T) {
	type want struct {
		infected, pua, rejected bool
		reason                  string
		findings                []string
	}
	reply := func(s string) engine.Reply { return engine.Reply{Signature: s} }
	for _, c := range []struct {
		name     string
		reply    engine.Reply
		typ      string
		password bool
		want     want
	}{
		{"clean", engine.Reply{Clean: true}, "zip", false, want{}},
		{"the marker", reply("ChitonScan.BlocklistVersion.1.UNOFFICIAL"), "text", false, want{}},
		{"blocklisted", reply("Blocklist.v.UNOFFICIAL"), "zip", false,
			want{infected: true, findings: []string{"malware critical Blocklist.v"}}},
		{"malware", reply("Win.Test-1"), "pe", false,
			want{infected: true, findings: []string{"malware critical Win.Test-1"}}},
		{"broken", reply("Heuristics.Broken.Executable"), "pe", false,
			want{infected: true, findings: []string{"malware critical Heuristics.Broken.Executable"}}},
		{"encrypted", reply("Heuristics.Encrypted.Zip"), "zip", false,
			want{rejected: true, reason: ReasonEncryptedNoPassword}},
		{"encrypted, with a password", reply("Heuristics.Encrypted.Zip"), "zip", true,
			want{rejected: true, reason: ReasonUnopenable}},
		{"a limit", reply("Heuristics.Limits.Exceeded.MaxFiles"), "zip", false,
			want{rejected: true, reason: ReasonEngineLimit}},
		{"PUA in text", reply("PUA.X"), "text", false, want{pua: true, findings: []string{"pua medium PUA.X"}}},
		{"PUA in a picture", reply("PUA.X"), "png", false, want{pua: true, findings: []string{"pua medium PUA.X"}}},
	} {
		got := whole(c.reply, c.typ, c.password)
		g := want{got.Infected, got.PUA, got.Rejected, got.Reason, signatures(got)}
		if !reflect.DeepEqual(g, c.want) {
			t.Errorf("%s: %+v, want %+v", c.name, g, c.want)
		}
	}
	// A PUA match on what may hold other content could have hidden that it was not looked at.
	for _, typ := range []string{"", "pdf", "pe", "elf", "macho", "eml", "mht", "outlook", "zip", "docx", "apk", "cab",
		"cpio", "doc", "dmg", "tar"} {
		got := whole(reply("PUA.X"), typ, false)
		if !got.PUA || !got.Rejected || got.Reason != ReasonEngineLimit || got.Detail.Text != "pua" ||
			len(got.Detail.Findings) != 1 {
			t.Errorf("PUA on %q: %+v", typ, got)
		}
	}
}

func TestScan(t *testing.T) {
	e := &fakeEngine{reply: engine.Reply{Signature: "Win.Test-1"}}
	p := pipelineWith(&fakeInspector{}, e, &fakeHashes{}, nil)
	a := Artefact{Reader: &memory{data: []byte("all of it")}, Type: "text", SignatureVersion: "daily-2"}
	got, err := p.Scan(t.Context(), a, nil)
	if err != nil || !got.Result.Infected || got.Result.Detail.SignatureVersion != "daily-2" || string(e.got) != "all of it" {
		t.Errorf("%+v, %v, scanned %q", got, err, e.got)
	}
	e.err = engine.ErrSizeLimit
	if got, err := p.Scan(t.Context(), a, nil); err != nil || got.Result.Reason != ReasonEngineLimit || !got.Result.Rejected {
		t.Errorf("too large for clamd: %+v, %v", got, err)
	}
	e.err = errors.New("clamd is down")
	if _, err := p.Scan(t.Context(), a, nil); !errors.Is(err, e.err) {
		t.Errorf("a clamd failure: %v", err)
	}
}

func TestResult(t *testing.T) {
	p := pipelineWith(&fakeInspector{}, &fakeEngine{}, &fakeHashes{}, nil)
	kept := func(r PartResult) queue.PartResult {
		q, err := r.Queue()
		if err != nil {
			t.Fatal(err)
		}
		return q
	}
	prepared := PartResult{Detail: Detail{Caution: []string{"polyglot", "embedded"}, SignatureVersion: "daily-3",
		Findings: []Finding{{Signature: "P", Kind: KindPolicy, Severity: SeverityMedium}}}}
	scanned := PartResult{Rejected: true, Reason: ReasonEngineLimit, Detail: Detail{Text: "pua",
		Caution: []string{"embedded"}, EmbeddedSkipped: true,
		Findings: []Finding{{Signature: "PUA.X", Kind: KindPUA, Severity: SeverityMedium}}}}
	job := &queue.Job{Outcome: queue.OutcomeRejected, Reason: ReasonEngineLimit, Format: "zip", Size: 9, SHA256: "ab"}
	got, err := p.Result(t.Context(), job, map[string]queue.PartResult{"whole": kept(scanned), "prepare": kept(prepared)})
	if err != nil {
		t.Fatal(err)
	}
	want := Result{Outcome: "rejected", Reason: ReasonEngineLimit, Detail: "pua", Coverage: CoverageEmbeddedSkipped,
		Caution: true, CautionReasons: []string{"embedded", "polyglot"}, Mode: ModeWhole, DetectedType: "zip",
		SignatureVersion: "daily-3", Size: 9, SHA256: "ab",
		Findings: []Finding{prepared.Detail.Findings[0], scanned.Detail.Findings[0]}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("result\n%+v\nwant\n%+v", got, want)
	}

	got, err = p.Result(t.Context(), &queue.Job{Outcome: queue.OutcomeFailed, Reason: "cancelled"}, nil)
	if err != nil || got.Coverage != CoverageFull || got.Mode != "" || got.Caution || got.Detail != "" {
		t.Errorf("nothing kept: %+v, %v", got, err)
	}
	if _, err := p.Result(t.Context(), &queue.Job{}, nil); err == nil {
		t.Error("a result for an undecided scan")
	}
	if _, err := p.Result(t.Context(), job, map[string]queue.PartResult{"whole": {Detail: []byte("{")}}); err == nil {
		t.Error("a result from a detail that cannot be read")
	}
}

func TestProfile(t *testing.T) {
	tools := map[string]string{"magic": "1", "model": "2"}
	base := func(change func(*config.Settings)) string {
		s := config.Defaults()
		if change != nil {
			change(&s)
		}
		return Profile(s, "v1", "1.5.5", "daily-1", 7, tools)
	}
	first := base(nil)
	if len(first) != 16 || first != base(nil) {
		t.Fatalf("profile %q is not 16 characters and stable", first)
	}
	seen := map[string]string{first: "nothing changed"}
	differ := func(name, got string) {
		t.Helper()
		if other, ok := seen[got]; ok {
			t.Errorf("changing %s gives the same profile as %s", name, other)
		}
		seen[got] = name
	}
	for name, change := range map[string]func(*config.Settings){
		"scan.pua":                func(s *config.Settings) { s.ScanPUA = true },
		"scan.pua_categories":     func(s *config.Settings) { s.ScanPUACategories = []string{"Tool"} },
		"archive.depth":           func(s *config.Settings) { s.ArchiveDepth++ },
		"archive.entries":         func(s *config.Settings) { s.ArchiveEntries++ },
		"archive.size":            func(s *config.Settings) { s.ArchiveSize++ },
		"archive.ratio":           func(s *config.Settings) { s.ArchiveRatio++ },
		"archive.ratio_after":     func(s *config.Settings) { s.ArchiveRatioAfter++ },
		"archive.decoder_memory":  func(s *config.Settings) { s.ArchiveDecoderMemory++ },
		"scan.max_file_bytes":     func(s *config.Settings) { s.ScanMaxFileBytes++ },
		"scan.chunk_size":         func(s *config.Settings) { s.ScanChunkSize++ },
		"scan.chunk_overlap":      func(s *config.Settings) { s.ScanChunkOverlap++ },
		"scan.exec_policy":        func(s *config.Settings) { s.ScanExecPolicy = config.ExecFlag },
		"scan.exec_max_bytes":     func(s *config.Settings) { s.ScanExecMaxBytes++ },
		"scan.embedded_max_bytes": func(s *config.Settings) { s.ScanEmbeddedMaxBytes++ },
	} {
		differ(name, base(change))
	}
	s := config.Defaults()
	differ("the version", Profile(s, "v2", "1.5.5", "daily-1", 7, tools))
	differ("the engine", Profile(s, "v1", "1.5.6", "daily-1", 7, tools))
	differ("the signatures", Profile(s, "v1", "1.5.5", "daily-2", 7, tools))
	differ("the blocklist", Profile(s, "v1", "1.5.5", "daily-1", 8, tools))
	more := maps.Clone(tools)
	more["magic"] = "3"
	differ("a tool", Profile(s, "v1", "1.5.5", "daily-1", 7, more))

	// The order the categories are given in means nothing.
	ordered := func(c ...string) string { return base(func(s *config.Settings) { s.ScanPUACategories = c }) }
	if ordered("Tool", "Win") != ordered("Win", "Tool") {
		t.Error("the order of the categories changes the profile")
	}
}

// The RAR command's version is "none" with no command, and asked once with one.
func TestRARVersion(t *testing.T) {
	p := New(&fakeInspector{}, nil, nil, nil, 1, config.Defaults)
	if v := p.RARVersion(t.Context()); v != "none" {
		t.Errorf("%q", v)
	}
	p.WithRAR("/usr/bin/unrar")
	for range 2 {
		if v := p.RARVersion(t.Context()); v != "fake-rar 1" {
			t.Errorf("%q", v)
		}
	}
}

// A command that gives no version is "unavailable", asked again only after the retry time, and never an error.
func TestRARVersionBroken(t *testing.T) {
	in := &fakeInspector{}
	in.rarErr = errors.New("the command prints nothing")
	p := New(in, nil, nil, nil, 1, config.Defaults).WithRAR("/usr/bin/unrar")
	for range 3 {
		if v := p.RARVersion(t.Context()); v != RARUnavailable {
			t.Errorf("%q", v)
		}
	}
	if in.rarAsked != 1 {
		t.Errorf("asked %d times within the retry time", in.rarAsked)
	}
	p.rarFailed.Store(time.Now().Add(-2 * rarRetry).UnixNano())
	in.rarErr = nil
	if v := p.RARVersion(t.Context()); v != "fake-rar 1" || in.rarAsked != 2 {
		t.Errorf("%q after %d asks", v, in.rarAsked)
	}
}

func TestBlocked(t *testing.T) {
	p := New(&fakeInspector{}, nil, &fakeHashes{list: "list"}, nil, 1, config.Defaults)
	if !p.Blocked(1, Hashes{SHA256: "ab"}) {
		t.Error("a listed hash was not blocked")
	}
}

// A failed part's detail is the result's when its reason is the scan's, as a rejected part's is.
func TestResultDetailOfAFailedPart(t *testing.T) {
	p := pipelineWith(&fakeInspector{}, &fakeEngine{}, &fakeHashes{}, nil)
	kept := func(r PartResult) queue.PartResult {
		q, err := r.Queue()
		if err != nil {
			t.Fatal(err)
		}
		return q
	}
	fetchFailed := kept(PartResult{Failed: true, Reason: queue.ReasonFetchFailed, Detail: Detail{Text: "HTTP 404"}})
	other := kept(PartResult{Failed: true, Reason: queue.ReasonPartFailed, Detail: Detail{Text: "something else"}})
	for name, c := range map[string]struct {
		reason string
		parts  map[string]queue.PartResult
		want   string
	}{
		"the scan's reason":   {queue.ReasonFetchFailed, map[string]queue.PartResult{"prepare": fetchFailed}, "HTTP 404"},
		"another reason":      {queue.ReasonFetchFailed, map[string]queue.PartResult{"prepare": other}, ""},
		"a different failure": {queue.ReasonExpired, map[string]queue.PartResult{"prepare": fetchFailed}, ""},
	} {
		got, err := p.Result(t.Context(), &queue.Job{Outcome: queue.OutcomeFailed, Reason: c.reason}, c.parts)
		if err != nil || got.Detail != c.want {
			t.Errorf("%s: detail %q, %v; want %q", name, got.Detail, err, c.want)
		}
	}
}
