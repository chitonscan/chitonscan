package config

import (
	"strings"
	"testing"
)

func TestParseApplyFile(t *testing.T) {
	f, err := ParseApplyFile(strings.NewReader(`
settings:
  scan.timeout: 1h
  archive.depth: 4
storage_locations:
  archive: {type: s3, url: "https://s3.example/archive", credentials: {accessKey: a, secretKey: b}}
`))
	if err != nil {
		t.Fatal(err)
	}
	if f.Settings["scan.timeout"] != "1h" || f.Settings["archive.depth"] != 4.0 || f.Locations["archive"]["type"] != "s3" {
		t.Errorf("file %+v", f)
	}
	if _, err := ParseApplyFile(strings.NewReader(`{"settings": {}, "groups": {}}`)); err == nil || !strings.Contains(err.Error(), `"groups"`) {
		t.Errorf("unknown key: %v", err)
	}
}
