package config

import (
	"encoding/json"
	"log/slog"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func testDeployment(t *testing.T) *Deployment {
	t.Helper()
	d, err := parseDeployment([]byte(minimal), RoleWorker)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func build(t *testing.T, raw Raw) (*Snapshot, []Violation, error) {
	t.Helper()
	return Build(raw, testDeployment(t), slog.New(slog.DiscardHandler))
}

func locations(m map[string]string) map[string]RawLocation {
	out := map[string]RawLocation{}
	for name, cfg := range m {
		out[name] = RawLocation{Config: json.RawMessage(cfg)}
	}
	return out
}

func ruleNames(v []Violation) []string {
	var out []string
	for _, x := range v {
		out = append(out, x.Rule)
	}
	return out
}

func TestApplicationRules(t *testing.T) {
	cases := []struct {
		name      string
		settings  string
		locations map[string]string
		want      []string
	}{
		{name: "defaults keep every rule"},
		{name: "sign_in_available", settings: `{"auth.local_accounts": false}`, want: []string{"sign_in_available"}},
		{name: "session_idle", settings: `{"auth.session_idle": "13h"}`, want: []string{"session_idle"}},
		{name: "session_idle equal", settings: `{"auth.session_idle": "12h"}`},
		{name: "audit_retention", settings: `{"audit.retention_days": 0}`, want: []string{"audit_retention"}},
		{name: "scan_timeout", settings: `{"scan.timeout": "25h"}`, want: []string{"scan_timeout"}},
		{name: "scan_timeout equal", settings: `{"scan.timeout": "24h"}`},
		{name: "sync_max", settings: `{"api.sync_max": "5G"}`, want: []string{"sync_max"}},
		{name: "engine_timeout below a second", settings: `{"scan.engine_timeout": "999ms"}`, want: []string{"engine_timeout"}},
		{name: "engine_timeout of a second", settings: `{"scan.engine_timeout": "1s"}`},
		{name: "engine_timeout and the margin reach scan.timeout",
			settings: `{"scan.engine_timeout": "10m", "scan.timeout": "10m30s"}`, want: []string{"engine_timeout"}},
		{name: "engine_timeout and the margin within scan.timeout",
			settings: `{"scan.engine_timeout": "10m", "scan.timeout": "10m31s"}`},
		{name: "chunking overlap", settings: `{"scan.chunk_overlap": "1G"}`, want: []string{"chunking"}},
		{name: "a chunk and its overlap at the file limit",
			settings: `{"scan.max_file_bytes": "100M", "scan.chunk_size": "90M", "scan.chunk_overlap": "10M"}`},
		{name: "a chunk and its overlap past the file limit",
			settings: `{"scan.max_file_bytes": "100M", "scan.chunk_size": "91M", "scan.chunk_overlap": "10M"}`,
			want:     []string{"chunking"}},
		{name: "chunking size", settings: `{"scan.chunk_size": "2048M"}`, want: []string{"chunking"}},
		{name: "a chunk as large as the file limit", settings: `{"scan.chunk_size": "2047M"}`, want: []string{"chunking"}},
		{name: "exec_policy", settings: `{"scan.exec_policy": "maybe"}`, want: []string{"exec_policy"}},
		{name: "exec_policy flag", settings: `{"scan.exec_policy": "flag"}`},
		{name: "bomb_probe", settings: `{"archive.bomb_probe": "33G"}`, want: []string{"bomb_probe"}},
		{name: "good locations", locations: map[string]string{
			"archive":    `{"type": "s3", "url": "https://s3.example/archive", "deliver": true, "unsure": "quarantine", "infected": "delete"}`,
			"quarantine": `{"type": "volume", "path": "/mnt/q", "record": "tag", "deliver": true}`,
		}},
		{name: "location_type unknown", locations: map[string]string{"a": `{"type": "nfs"}`}, want: []string{"location_type"}},
		{name: "location_type s3 without url", locations: map[string]string{"a": `{"type": "s3"}`}, want: []string{"location_type"}},
		{name: "location_type s3 with path", locations: map[string]string{"a": `{"type": "s3", "url": "https://h/b", "path": "/x"}`}, want: []string{"location_type"}},
		{name: "location_type s3 bad url", locations: map[string]string{"a": `{"type": "s3", "url": "s3://h/b"}`}, want: []string{"location_type"}},
		{name: "location_type volume relative", locations: map[string]string{"a": `{"type": "volume", "path": "mnt", "record": "tag"}`}, want: []string{"location_type"}},
		{name: "location_type volume with url", locations: map[string]string{"a": `{"type": "volume", "path": "/m", "record": "tag", "url": "https://h/b"}`}, want: []string{"location_type"}},
		{name: "record unknown", locations: map[string]string{"a": `{"type": "volume", "path": "/m", "record": "copy"}`}, want: []string{"location_type"}},
		{name: "record move on s3", locations: map[string]string{"a": `{"type": "s3", "url": "https://h/b", "record": "move"}`}, want: []string{"location_type"}},
		{name: "move without outcome_paths", locations: map[string]string{"a": `{"type": "volume", "path": "/m"}`}, want: []string{"location_type"}},
		{name: "move missing one outcome path", locations: map[string]string{"a": `{"type": "volume", "path": "/m", "outcome_paths": {"clean": "c", "pua": "p", "unsure": "u"}}`}, want: []string{"location_type"}},
		{name: "record tag on volume", locations: map[string]string{"a": `{"type": "volume", "path": "/m", "record": "tag"}`}},
		{name: "outcome_paths good", locations: map[string]string{"a": `{"type": "volume", "path": "/m", "outcome_paths": {"clean": "done/clean", "pua": "done/pua", "infected": "quarantine", "unsure": "u"}}`}},
		{name: "outcome_paths absolute", locations: map[string]string{"a": `{"type": "volume", "path": "/m", "outcome_paths": {"clean": "/c", "pua": "p", "infected": "i", "unsure": "u"}}`}, want: []string{"location_type"}},
		{name: "outcome_paths dotdot", locations: map[string]string{"a": `{"type": "volume", "path": "/m", "outcome_paths": {"clean": "c", "pua": "a/../../p", "infected": "i", "unsure": "u"}}`}, want: []string{"location_type"}},
		{name: "outcome_paths empty segment", locations: map[string]string{"a": `{"type": "volume", "path": "/m", "outcome_paths": {"clean": "c", "pua": "p", "infected": "a//i", "unsure": "u"}}`}, want: []string{"location_type"}},
		{name: "outcome_paths empty", locations: map[string]string{"a": `{"type": "volume", "path": "/m", "outcome_paths": {"clean": "", "pua": "p", "infected": "i", "unsure": "u"}}`}, want: []string{"location_type"}},
		{name: "outcome_paths control", locations: map[string]string{"a": `{"type": "volume", "path": "/m", "outcome_paths": {"clean": "c\u0007", "pua": "p", "infected": "i", "unsure": "u"}}`}, want: []string{"location_type"}},
		{name: "location_not_working_bucket", locations: map[string]string{"a": `{"type": "s3", "url": "http://SeaweedFS:8333/work/other"}`}, want: []string{"location_not_working_bucket"}},
		{name: "location_not_working_bucket default port", locations: map[string]string{"a": `{"type": "s3", "url": "https://seaweedfs/work"}`}},
		{name: "location_targets missing", locations: map[string]string{"a": `{"type": "volume", "path": "/m", "record": "tag", "deliver": true, "infected": "nowhere"}`}, want: []string{"location_targets"}},
		{name: "location_targets not deliver", locations: map[string]string{
			"a": `{"type": "volume", "path": "/m", "record": "tag", "deliver": true, "unsure": "b"}`,
			"b": `{"type": "volume", "path": "/n", "record": "tag"}`,
		}, want: []string{"location_targets"}},
		{name: "location_targets ignored without deliver", locations: map[string]string{"a": `{"type": "volume", "path": "/m", "record": "tag", "unsure": "b"}`}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dep := testDeployment(t)
			_, v, err := Build(Raw{Settings: json.RawMessage(c.settings), Locations: locations(c.locations)}, dep, slog.New(slog.DiscardHandler))
			if err != nil {
				t.Fatal(err)
			}
			if got := ruleNames(v); !slices.Equal(got, c.want) {
				t.Errorf("violations %v, want %v", v, c.want)
			}
		})
	}

	dep := testDeployment(t)
	dep.OIDC.Issuer = "https://idp.example"
	if _, v, _ := Build(Raw{Settings: json.RawMessage(`{"auth.local_accounts": false}`)}, dep, slog.New(slog.DiscardHandler)); len(v) != 0 {
		t.Errorf("OIDC configured, local accounts off: %v", v)
	}
}

func TestLocationDecoding(t *testing.T) {
	s, v, err := build(t, Raw{
		Locations: map[string]RawLocation{
			"s":   {Config: json.RawMessage(`{"type": "s3", "url": "https://h:9000/b/p?region=x"}`), Credentials: []byte{1, 2}},
			"vol": {Config: json.RawMessage(`{"type": "volume", "path": "/m", "record": "tag", "outcome_paths": {"clean": "c", "pua": "p", "infected": "i", "unsure": "u"}}`)},
		},
		GroupMap:         []GroupMapping{{ClaimValue: "admins", GroupID: "g1", Permission: "admin"}},
		BlocklistVersion: 7,
	})
	if err != nil || len(v) != 0 {
		t.Fatal(err, v)
	}
	sl := s.Locations["s"]
	if sl.Name != "s" || sl.Unsure != "delete" || sl.Infected != "delete" || sl.Record != "tag" ||
		!slices.Equal(sl.Credentials, []byte{1, 2}) || sl.S3.Port != 9000 || sl.S3.Region != "x" || sl.S3.Prefix != "p" {
		t.Errorf("s3 location %+v", sl)
	}
	vl := s.Locations["vol"]
	if vl.Record != "tag" || vl.OutcomePaths == nil || vl.OutcomePaths.PUA != "p" {
		t.Errorf("volume location %+v", vl)
	}
	if s.BlocklistVersion != 7 || len(s.GroupMap) != 1 {
		t.Errorf("snapshot %+v", s)
	}
	if s, _, _ := build(t, Raw{Locations: locations(map[string]string{"v": `{"type": "volume", "path": "/m"}`})}); s.Locations["v"].Record != "move" {
		t.Errorf("a volume's record defaults to %q", s.Locations["v"].Record)
	}

	for _, cfg := range []string{`{"type": "s3", "url": "https://h/b", "endpoint": "x"}`, `{"type": 3}`, `[]`} {
		if _, _, err := build(t, Raw{Locations: locations(map[string]string{"bad": cfg})}); err == nil || !strings.Contains(err.Error(), "storage location bad") {
			t.Errorf("%s: error %v", cfg, err)
		}
	}
}

func TestValidPath(t *testing.T) {
	seg := strings.Repeat("a", 255)
	for p, ok := range map[string]bool{
		"a":        true,
		"a/b/c":    true,
		"./a":      true,
		"é/" + seg: true,
		seg + "/" + seg + "/" + seg + "/" + seg[:252]:  true,  // 1,023 characters
		seg + "/" + seg + "/" + seg + "/" + seg + "/a": false, // 1,025 characters
		seg + "a": false,
		"":        false,
		"/a":      false,
		"a/":      false,
		"a//b":    false,
		"../a":    false,
		"a/..":    false,
		"a\x00b":  false,
		"a\nb":    false,
		"\xff":    false,
	} {
		if validPath(p) != ok {
			t.Errorf("validPath(%q) = %v", p, !ok)
		}
	}
}

// TestLocationSchema checks that Location decodes exactly the fields schemas/storage-location.schema.json defines.
func TestLocationSchema(t *testing.T) {
	b, err := os.ReadFile("../../schemas/storage-location.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var schema struct {
		Properties map[string]struct {
			Properties map[string]any `json:"properties"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(b, &schema); err != nil {
		t.Fatal(err)
	}
	fields := func(typ reflect.Type) []string {
		var out []string
		for f := range typ.Fields() {
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if name != "-" {
				out = append(out, name)
			}
		}
		slices.Sort(out)
		return out
	}
	keys := func(m map[string]any) []string {
		out := make([]string, 0, len(m))
		for k := range m {
			out = append(out, k)
		}
		slices.Sort(out)
		return out
	}
	var top []string
	for k := range schema.Properties {
		top = append(top, k)
	}
	slices.Sort(top)
	if got := fields(reflect.TypeFor[Location]()); !slices.Equal(got, top) {
		t.Errorf("Location's fields %v, the schema's %v", got, top)
	}
	op, _ := reflect.TypeFor[Location]().FieldByName("OutcomePaths")
	if got, want := fields(op.Type.Elem()), keys(schema.Properties["outcome_paths"].Properties); !slices.Equal(got, want) {
		t.Errorf("outcome_paths fields %v, the schema's %v", got, want)
	}
}
