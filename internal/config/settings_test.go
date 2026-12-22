package config

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

// table is the system design's settings table: every key, in order, with its default as JSON.
var table = []struct{ key, value string }{
	{"auth.local_accounts", `true`}, {"auth.require_mfa", `false`},
	{"auth.session_ttl", `"12h"`}, {"auth.session_idle", `"1h"`},
	{"auth.token_max_ttl", `"8760h"`},
	{"audit.retention_days", `30`},
	{"records.retention", `"720h"`},
	{"scan.max_total_bytes", `"4G"`},
	{"scan.embedded_max_bytes", `"128M"`},
	{"scan.max_file_bytes", `"2047M"`},
	{"scan.chunk_size", `"1G"`}, {"scan.chunk_overlap", `"16M"`}, {"scan.engine_timeout", `"5m"`},
	{"scan.pua", `false`}, {"scan.pua_categories", `null`},
	{"scan.exec_max_bytes", `"2G"`}, {"scan.exec_policy", `"allow"`},
	{"scan.timeout", `"2h"`}, {"scan.password_wait", `"15m"`},
	{"scan.max_wait", `"24h"`},
	{"archive.depth", `6`}, {"archive.entries", `100000`},
	{"archive.size", `"32G"`}, {"archive.ratio", `1000`}, {"archive.ratio_after", `"1G"`},
	{"archive.walk_above", `"256M"`}, {"archive.bomb_probe", `"64M"`}, {"archive.decoder_memory", `"256M"`},
	{"api.sync_max", `"256M"`}, {"api.sync_wait", `"1m"`},
	{"admission.queue_limit", `100`},
	{"admission.owner_share", `40`},
	{"webhook.max_expiry", `"24h"`},
	{"callback.retry_for", `"24h"`},
	{"cache.enabled", `true`},
	{"cache.clean_ttl", `"24h"`}, {"cache.infected_ttl", `"168h"`},
	{"metadefender.enabled", `false`}, {"metadefender.pua_allowed", `false`},
}

func TestDefaults(t *testing.T) {
	b, err := json.Marshal(Defaults())
	if err != nil {
		t.Fatal(err)
	}
	// Marshalling keeps the struct's order, so the keys come out in the table's order.
	var keys []string
	dec := json.NewDecoder(strings.NewReader(string(b)))
	_, _ = dec.Token()
	for dec.More() {
		k, _ := dec.Token()
		keys = append(keys, k.(string))
		var skip json.RawMessage
		_ = dec.Decode(&skip)
	}
	var want []string
	for _, row := range table {
		want = append(want, row.key)
	}
	if !slices.Equal(keys, want) {
		t.Errorf("Settings keys:\n%v\nwant the table's:\n%v", keys, want)
	}
	var got map[string]json.RawMessage
	_ = json.Unmarshal(b, &got)
	for _, row := range table {
		if string(got[row.key]) != row.value {
			t.Errorf("%s defaults to %s, want %s", row.key, got[row.key], row.value)
		}
	}
	for _, k := range RestartSettings {
		if _, ok := got[k]; !ok {
			t.Errorf("restart setting %s is not a setting", k)
		}
	}
}

// A database that still holds a setting the service no longer has keeps loading: the row is ignored and every other
// setting is read as stored.
func TestStoredSettingOfARemovedKeyStillLoads(t *testing.T) {
	s, err := decodeSettings(json.RawMessage(`{"autoscale.target_wait": "45s", "scan.timeout": "30m"}`))
	if err != nil {
		t.Fatal(err)
	}
	if time.Duration(s.ScanTimeout) != 30*time.Minute {
		t.Errorf("scan.timeout %v, want the stored 30m", time.Duration(s.ScanTimeout))
	}
	want := Defaults()
	want.ScanTimeout = Duration(30 * time.Minute)
	if !equalSettings(s, want) {
		t.Errorf("the stored row changed another setting: %+v", s)
	}
}

func TestDecodeSettings(t *testing.T) {
	for _, raw := range []string{"", "null", "{}"} {
		s, err := decodeSettings(json.RawMessage(raw))
		if err != nil || !equalSettings(s, Defaults()) {
			t.Errorf("%q: %v, not the defaults", raw, err)
		}
	}

	s, err := decodeSettings(json.RawMessage(`{"scan.timeout": "30m", "archive.depth": 3, "scan.pua_categories": ["Win"], "future.setting": 1}`))
	if err != nil {
		t.Fatal(err)
	}
	if time.Duration(s.ScanTimeout) != 30*time.Minute || s.ArchiveDepth != 3 || !slices.Equal(s.ScanPUACategories, []string{"Win"}) {
		t.Errorf("stored values not used: %+v", s)
	}
	if s.ScanMaxWait != Defaults().ScanMaxWait {
		t.Error("a setting with no row lost its default")
	}

	for raw, key := range map[string]string{
		`{"archive.depth": "six"}`:        "archive.depth",
		`{"scan.timeout": "soon"}`:        "scan.timeout",
		`{"scan.timeout": "0s"}`:          "scan.timeout",
		`{"scan.chunk_size": 1073741824}`: "scan.chunk_size",
		`{"auth.local_accounts": "yes"}`:  "auth.local_accounts",
		`{"a": 1, "scan.max_wait": "1x"}`: "scan.max_wait",
	} {
		_, err := decodeSettings(json.RawMessage(raw))
		if err == nil || !strings.Contains(err.Error(), key) {
			t.Errorf("%s: error %v, want one naming %s", raw, err, key)
		}
	}
	if _, err := decodeSettings(json.RawMessage(`[1]`)); err == nil {
		t.Error("an array decoded")
	}
}

func equalSettings(a, b Settings) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}
