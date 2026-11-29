package schemas

import (
	"os"
	"path/filepath"
	"testing"
)

// The schemas compile, and mean something: each accepts a message of its kind and refuses one that is not.
func TestSchemas(t *testing.T) {
	s, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		schema, msg string
		ok          bool
	}{
		{Job, `{"type":"ping","scanner":"chitonscan"}`, true},
		{Job, `{"type":"scan","scanner":"x","jobId":"j1","artifactUrl":"https://a/b","callbackUrl":"https://c/d","token":"t","expiresAt":"2026-11-28T10:00:00Z"}`, true},
		{Job, `{"type":"scan","scanner":"x","jobId":"j1","artefactUrl":"https://a/b","callbackUrl":"https://c/d","token":"t","expiresAt":"2026-11-28T10:00:00Z"}`, true},
		{Job, `{"type":"scan","scanner":"x","jobId":"j1","callbackUrl":"https://c/d","token":"t","expiresAt":"2026-11-28T10:00:00Z"}`, false},
		{Job, `{"type":"scan","scanner":"x","artifactUrl":"ftp://a","callbackUrl":"https://c/d","token":"t","expiresAt":"2026-11-28T10:00:00Z"}`, false},
		{Callback, `{"format":"entrepot","findings":[]}`, true},
		{Callback, `{"error":"scan failed"}`, true},
		{Callback, `{"unsupported":true}`, true},
		{Callback, `{"format":"entrepot","findings":[{"vulnId":"X","severity":"urgent","package":"p","title":"t"}]}`, false},
		{Callback, `{"format":"other","findings":[]}`, false},
		{ScanResult, `{"outcome":"rejected","findings":[],"sha256":"` + string(make([]byte, 0)) + `0000000000000000000000000000000000000000000000000000000000000000","size":1,"mode":"whole","chunks":0,"scannerVersion":""}`, true},
		{ScanResult, `{"outcome":"maybe","findings":[],"sha256":"0000000000000000000000000000000000000000000000000000000000000000","size":1,"mode":"whole","chunks":0,"scannerVersion":""}`, false},
	} {
		if err := s.Validate(tc.schema, []byte(tc.msg)); (err == nil) != tc.ok {
			t.Errorf("%s %s: err = %v, want ok = %v", tc.schema, tc.msg, err, tc.ok)
		}
	}
}

// With a checkout of the design repository (CHITONSCAN_DESIGN_DIR), the copies are the design's files, byte for byte.
func TestSchemasAreTheDesigns(t *testing.T) {
	dir := os.Getenv("CHITONSCAN_DESIGN_DIR")
	if dir == "" {
		t.Skip("CHITONSCAN_DESIGN_DIR is not set")
	}
	for _, n := range []string{Job, Callback, ScanResult} {
		want, err := os.ReadFile(filepath.Join(dir, "docs", "schemas", n))
		if err != nil {
			t.Fatal(err)
		}
		got, _ := File(n)
		if string(got) != string(want) {
			t.Errorf("%s differs from the design's: copy it from docs/schemas", n)
		}
	}
}
