package inspect

import (
	"encoding/json"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
)

// The configuration of the model that magika-pipe embeds lists every label it can answer with.
func TestEveryModelLabelHasAType(t *testing.T) {
	b, err := os.ReadFile("testdata/magika-standard_v3_3.min.json")
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		Labels    []string          `json:"target_labels_space"`
		Overwrite map[string]string `json:"overwrite_map"`
	}
	if err := json.Unmarshal(b, &config); err != nil {
		t.Fatal(err)
	}
	if len(config.Labels) < 200 {
		t.Fatalf("only %d labels", len(config.Labels))
	}
	// Besides the model's labels, magika answers with these for what the model cannot say or is not asked.
	noAnswer := []string{"unknown", "empty"}
	for _, l := range append(slices.Clone(config.Labels), "txt", "unknown", "empty") {
		if to, ok := config.Overwrite[l]; ok {
			l = to
		}
		if _, ok := modelTypes[l]; !ok && !slices.Contains(noAnswer, l) {
			t.Errorf("label %q has no type", l)
		}
	}
	for l := range maps.Keys(modelTypes) {
		if l != "txt" && !slices.Contains(config.Labels, l) {
			t.Errorf("label %q is not the model's", l)
		}
	}
}

// Every type a rule names must be one that some method can answer with.
func TestRulesNameRealTypes(t *testing.T) {
	known := map[string]bool{}
	for _, m := range []map[string]string{magicTypes, modelTypes, embeddedTypes} {
		for _, v := range m {
			known[v] = true
		}
	}
	for _, list := range [][]string{holders, slices.Collect(maps.Keys(builtOn)), slices.Collect(maps.Values(builtOn))} {
		for _, name := range list {
			if !known[name] {
				t.Errorf("no method answers %q", name)
			}
		}
	}
}

func TestMagicVersionNamesTheLibrarys(t *testing.T) {
	b, err := os.ReadFile("../../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	version := strings.TrimPrefix(strings.Split(magicVersion, ",")[0], "mimetype ")
	if !strings.Contains(string(b), "github.com/gabriel-vasile/mimetype v"+version+"\n") {
		t.Errorf("magicVersion %q does not name the version in go.mod", magicVersion)
	}
}

func TestAgree(t *testing.T) {
	for _, c := range []struct {
		magic, model, embedded, want, reason string
	}{
		{"pdf", "pdf", "pdf", "pdf", ""},
		{"text", "text", "", "text", ""},
		{"zip", "docx", "zip", "docx", ""},
		{"docx", "zip", "zip", "docx", ""},
		{"ole", "msi", "", "msi", ""},
		{"jar", "apk", "zip", "apk", ""},
		{"", "png", "", "png", ""},
		{"", "", "zip", "zip", ""},
		{"pdf", "pe", "", "pdf", ReasonTypeDisagreement},
		{"", "png", "zip", "png", ReasonTypeDisagreement},
		{"docx", "xlsx", "zip", "docx", ReasonTypeDisagreement},
		{"", "", "", "", ""},
	} {
		got, reasons := agree(c.magic, c.model, c.embedded)
		if got != c.want || strings.Join(reasons, ",") != c.reason {
			t.Errorf("agree(%q, %q, %q) = %q, %v, want %q, %q", c.magic, c.model, c.embedded, got, reasons, c.want, c.reason)
		}
	}
}

func TestInspectFound(t *testing.T) {
	at := func(name string, offset, size int64) []Signature { return []Signature{{offset, size, name}} }
	for _, c := range []struct {
		name, t string
		found   []Signature
		want    string
	}{
		{"nothing", "png", nil, ""},
		{"at the start", "zip", at("zip", 0, 100), ""},
		{"a program in a picture", "png", at("pe", 10, 50), "embedded"},
		{"an archive in a picture", "png", at("7zip", 10, 50), "embedded"},
		{"a ZIP appended", "png", at("zip", 10, 90), "embedded,polyglot"},
		{"a ZIP appended to a document", "pdf", at("zip", 10, 90), "polyglot"},
		{"a member of a document", "docx", at("zip", 10, 50), ""},
		{"a program's resource", "pe", at("pe", 10, 50), ""},
		{"an unsized format to the end", "png", at("gzip", 10, 90), "embedded"},
		{"a picture in text", "text", at("png", 10, 90), ""},
		{"a program in an unknown", "", at("elf", 10, 50), "embedded"},
	} {
		var reasons []string
		embedded, polyglot := inspectFound(c.t, 100, c.found)
		if embedded != nil {
			reasons = append(reasons, ReasonEmbedded)
		}
		if polyglot != nil {
			reasons = append(reasons, ReasonPolyglot)
		}
		if got := strings.Join(reasons, ","); got != c.want {
			t.Errorf("%s: reasons %q, want %q", c.name, got, c.want)
		}
	}
}

// Where several signatures give a reason, the one at the lowest offset is what it rests on.
func TestInspectFoundFirst(t *testing.T) {
	embedded, polyglot := inspectFound("png", 100,
		[]Signature{{40, 10, "elf"}, {20, 80, "zip"}, {30, 10, "pe"}, {10, 90, "png"}, {60, 40, "zip"}})
	if embedded == nil || *embedded != (Signature{20, 80, "zip"}) || polyglot == nil || *polyglot != *embedded {
		t.Errorf("embedded %+v, polyglot %+v", embedded, polyglot)
	}
}

func TestMagicType(t *testing.T) {
	for want, chain := range map[string][]string{
		"text": {"text/x-python", "text/plain", "application/octet-stream"},
		"docx": {"application/vnd.openxmlformats-officedocument.wordprocessingml.document", "application/zip", "application/octet-stream"},
		"elf":  {"application/x-sharedlib", "application/x-elf", "application/octet-stream"},
		"":     {"application/octet-stream"},
	} {
		if got := magicType(chain); got != want {
			t.Errorf("magicType(%v) = %q, want %q", chain, got, want)
		}
	}
}
