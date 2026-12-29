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

func locations(m map[string]string) map[string]json.RawMessage {
	out := map[string]json.RawMessage{}
	for name, cfg := range m {
		out[name] = json.RawMessage(cfg)
	}
	return out
}

// Storages and locations as the tests write them.
const (
	s3Store   = `{"url": "https://s3.example/archive", "credentials": "archive"}`
	tagLoc    = `{"group": "g", "flow": "tag", "store": ` + s3Store + `}`
	volStore  = `{"path": "/mnt/q"}`
	moveLoc   = `{"user": "u", "flow": "move", "clean": ` + s3Store + `, "pua": ` + volStore + `, "unsure": "delete"}`
	moveOwner = `"user": "u", "flow": "move", "pua": "delete", "unsure": "delete"`
	moveClean = `{` + moveOwner + `, "clean": `
)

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
		{name: "good locations", locations: map[string]string{"tagged": tagLoc, "moved": moveLoc}},
		{name: "no flow", locations: map[string]string{"a": `{"user": "u"}`}, want: []string{"location_type"}},
		{name: "unknown flow", locations: map[string]string{"a": `{"user": "u", "flow": "copy"}`}, want: []string{"location_type"}},
		{name: "no owner", locations: map[string]string{"a": `{"flow": "tag", "store": ` + s3Store + `}`}, want: []string{"location_type"}},
		{name: "two owners", locations: map[string]string{"a": `{"user": "u", "group": "g", "flow": "tag", "store": ` + s3Store + `}`}, want: []string{"location_type"}},
		{name: "tag without a store", locations: map[string]string{"a": `{"user": "u", "flow": "tag"}`}, want: []string{"location_type"}},
		{name: "tag store on a volume", locations: map[string]string{"a": `{"user": "u", "flow": "tag", "store": ` + volStore + `}`}, want: []string{"location_type"}},
		{name: "tag result to a storage", locations: map[string]string{"a": `{"user": "u", "flow": "tag", "store": ` + s3Store + `, "pua": ` + s3Store + `}`}, want: []string{"location_type"}},
		{name: "tag deletes clean", locations: map[string]string{"a": `{"user": "u", "flow": "tag", "store": ` + s3Store + `, "clean": "delete"}`}, want: []string{"location_type"}},
		{name: "move with a store", locations: map[string]string{"a": `{` + moveOwner + `, "clean": ` + s3Store + `, "store": ` + s3Store + `}`}, want: []string{"location_type"}},
		{name: "move without clean", locations: map[string]string{"a": `{` + moveOwner + `}`}, want: []string{"location_type"}},
		{name: "move deletes clean", locations: map[string]string{"a": moveClean + `"delete"}`}, want: []string{"location_type"}},
		{name: "move keeps clean", locations: map[string]string{"a": moveClean + `"keep"}`}, want: []string{"location_type"}},
		{name: "move without pua", locations: map[string]string{"a": `{"user": "u", "flow": "move", "clean": ` + s3Store + `, "unsure": "delete"}`}, want: []string{"location_type"}},
		{name: "move without unsure", locations: map[string]string{"a": `{"user": "u", "flow": "move", "clean": ` + s3Store + `, "pua": "delete"}`}, want: []string{"location_type"}},
		{name: "storage with nothing", locations: map[string]string{"a": moveClean + `{}}`}, want: []string{"location_type"}},
		{name: "s3 without credentials", locations: map[string]string{"a": moveClean + `{"url": "https://h/b"}}`}, want: []string{"location_type"}},
		{name: "s3 credentials outside the directory", locations: map[string]string{"a": moveClean + `{"url": "https://h/b", "credentials": "../key"}}`}, want: []string{"location_type"}},
		{name: "s3 credentials dot dot", locations: map[string]string{"a": moveClean + `{"url": "https://h/b", "credentials": ".."}}`}, want: []string{"location_type"}},
		{name: "s3 with path", locations: map[string]string{"a": moveClean + `{"url": "https://h/b", "credentials": "c", "path": "/x"}}`}, want: []string{"location_type"}},
		{name: "s3 bad url", locations: map[string]string{"a": moveClean + `{"url": "s3://h/b", "credentials": "c"}}`}, want: []string{"location_type"}},
		{name: "volume relative", locations: map[string]string{"a": moveClean + `{"path": "mnt"}}`}, want: []string{"location_type"}},
		{name: "volume with credentials", locations: map[string]string{"a": moveClean + `{"path": "/m", "credentials": "c"}}`}, want: []string{"location_type"}},
		{name: "location_not_working_bucket", locations: map[string]string{"a": moveClean + `{"url": "http://SeaweedFS:8333/work/other", "credentials": "c"}}`}, want: []string{"location_not_working_bucket"}},
		{name: "location_not_working_bucket store", locations: map[string]string{"a": `{"user": "u", "flow": "tag", "store": {"url": "http://seaweedfs:8333/work", "credentials": "c"}}`}, want: []string{"location_not_working_bucket"}},
		{name: "location_not_working_bucket default port", locations: map[string]string{"a": moveClean + `{"url": "https://seaweedfs/work", "credentials": "c"}}`}},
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
		Locations:        locations(map[string]string{"tagged": tagLoc, "moved": moveLoc}),
		GroupMap:         []GroupMapping{{ClaimValue: "admins", GroupID: "g1", Permission: "admin"}},
		BlocklistVersion: 7,
	})
	if err != nil || len(v) != 0 {
		t.Fatal(err, v)
	}
	keep, del := Setting{Keep: true}, Setting{Delete: true}
	tag := s.Locations["tagged"]
	if tag.Name != "tagged" || tag.Group != "g" || tag.Store == nil || tag.Store.Credentials != "archive" ||
		tag.Clean != keep || tag.PUA != keep || tag.Unsure != keep || tag.Infected != del {
		t.Errorf("tag location %+v", tag)
	}
	move := s.Locations["moved"]
	if move.User != "u" || move.Infected != del || move.Unsure != del || move.Clean.To == nil ||
		move.Setting("pua").To == nil || move.Setting("pua").To.Path != "/mnt/q" {
		t.Errorf("move location %+v", move)
	}
	if s.BlocklistVersion != 7 || len(s.GroupMap) != 1 {
		t.Errorf("snapshot %+v", s)
	}

	for _, cfg := range []string{`{"flow": "tag", "endpoint": "x"}`, `{"flow": 3}`, `[]`,
		`{"flow": "tag", "clean": "drop"}`, `{"flow": "move", "clean": {"url": "u", "endpoint": "x"}}`} {
		if _, _, err := build(t, Raw{Locations: locations(map[string]string{"bad": cfg})}); err == nil ||
			!strings.Contains(err.Error(), "storage location bad") {
			t.Errorf("%s: error %v", cfg, err)
		}
	}

	// A decoded location is written back as it reads.
	for name, loc := range s.Locations {
		b, err := json.Marshal(loc)
		if err != nil {
			t.Fatal(err)
		}
		again, err := DecodeLocation(name, b)
		if err != nil || !reflect.DeepEqual(again, loc) {
			t.Errorf("%s: %s decodes to %+v, %v", name, b, again, err)
		}
	}
}

// TestLocationSchema checks that Location decodes exactly the fields schemas/storage-location.schema.json defines.
func TestLocationSchema(t *testing.T) {
	b, err := os.ReadFile("../../schemas/storage-location.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	type object struct {
		Properties map[string]any `json:"properties"`
	}
	var schema struct {
		Properties map[string]any    `json:"properties"`
		Defs       map[string]object `json:"$defs"`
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
	keys := func(maps ...map[string]any) []string {
		var out []string
		for _, m := range maps {
			for k := range m {
				out = append(out, k)
			}
		}
		slices.Sort(out)
		return out
	}
	if got, want := fields(reflect.TypeFor[Location]()), keys(schema.Properties); !slices.Equal(got, want) {
		t.Errorf("Location's fields %v, the schema's %v", got, want)
	}
	got, want := fields(reflect.TypeFor[Storage]()), keys(schema.Defs["s3"].Properties, schema.Defs["volume"].Properties)
	if !slices.Equal(got, want) {
		t.Errorf("Storage's fields %v, the schema's %v", got, want)
	}
}
