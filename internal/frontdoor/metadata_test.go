package frontdoor

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/chitonscan/chitonscan/internal/obs"
	"github.com/chitonscan/chitonscan/internal/problem"
)

const layerJSON = `{"repository":"example/app","component":"web","version":"1.4.2","digest":"sha256:0123456789abcdef"}`

func layer() map[string]string {
	return map[string]string{"repository": "example/app", "component": "web", "version": "1.4.2", "digest": "sha256:0123456789abcdef"}
}

func withMetadata(r request, value string) request {
	r.header = map[string]string{"metadata": value}
	return r
}

// The metadata of a submission is stored as sent, whether it was given as JSON or URL-encoded, and the API gives it back.
func TestMetadataIsStoredAndReturned(t *testing.T) {
	for name, value := range map[string]string{
		"as JSON":     layerJSON,
		"URL-encoded": url.PathEscape(layerJSON),
	} {
		e := newEnv(t)
		a := e.do(t, withMetadata(stream("alice", "?async=true", []byte("x")), value))
		if a.status != 202 {
			t.Fatalf("%s: %d %s", name, a.status, a.body)
		}
		got := a.scan(t)
		if !maps.Equal(got.Metadata, layer()) || !maps.Equal(e.rows[got.ScanID].Metadata, layer()) {
			t.Errorf("%s: answer %v, row %v", name, got.Metadata, e.rows[got.ScanID].Metadata)
		}
		// A read of the scan gives it back.
		if g := e.do(t, request{method: "GET", path: "/v1/scans/" + got.ScanID, who: "alice"}).scan(t); !maps.Equal(g.Metadata, layer()) {
			t.Errorf("%s: GET gave %v", name, g.Metadata)
		}
	}
}

// A multipart upload takes it from the header too.
func TestMetadataOfAMultipartUpload(t *testing.T) {
	e := newEnv(t)
	a := e.do(t, withMetadata(multipartOf("alice", "?async=true", part{name: "file", file: "a.zip", value: "PK"}), layerJSON))
	if a.status != 202 || !maps.Equal(a.scan(t).Metadata, layer()) {
		t.Errorf("%d %s", a.status, a.body)
	}
}

// Without metadata, and with an empty object, the row has none and the answer says null.
func TestNoMetadata(t *testing.T) {
	for name, r := range map[string]request{
		"no header":            stream("alice", "?async=true", []byte("x")),
		"empty value":          withMetadata(stream("alice", "?async=true", []byte("x")), ""),
		"empty object":         withMetadata(stream("alice", "?async=true", []byte("x")), "{}"),
		"encoded empty object": withMetadata(stream("alice", "?async=true", []byte("x")), url.PathEscape("{}")),
	} {
		e := newEnv(t)
		a := e.do(t, r)
		if a.status != 202 {
			t.Fatalf("%s: %d %s", name, a.status, a.body)
		}
		got := a.scan(t)
		if got.Metadata != nil || e.rows[got.ScanID].Metadata != nil || !strings.Contains(string(a.body), `"metadata":null`) {
			t.Errorf("%s: %s, row %v", name, a.body, e.rows[got.ScanID].Metadata)
		}
	}
}

// A reference gives its metadata in its body, and a header on it is refused.
func TestMetadataOfAReference(t *testing.T) {
	e := newEnv(t)
	a := e.do(t, jsonScan("alice", map[string]any{"storage": "builds", "path": "x", "metadata": layer()}))
	if a.status != 202 || !maps.Equal(a.scan(t).Metadata, layer()) || !maps.Equal(e.rows[a.scan(t).ScanID].Metadata, layer()) {
		t.Fatalf("%d %s", a.status, a.body)
	}
	if a := e.do(t, jsonScan("alice", map[string]any{"storage": "builds", "path": "x", "metadata": nil})); a.status != 202 || a.scan(t).Metadata != nil {
		t.Errorf("a null metadata: %d %s", a.status, a.body)
	}
	e = newEnv(t)
	r := withMetadata(jsonScan("alice", map[string]any{"storage": "builds", "path": "x"}), layerJSON)
	if a := e.do(t, r); a.status != 400 || a.code(t) != problem.Schema || e.left() != [4]int{} || len(e.tasks) != 0 {
		t.Errorf("a header on a reference: %d %s", a.status, a.body)
	}
}

func many(n int) string {
	pairs := make([]string, n)
	for i := range pairs {
		pairs[i] = fmt.Sprintf(`"k%d":"v"`, i)
	}
	return "{" + strings.Join(pairs, ",") + "}"
}

// exactly is metadata of n bytes of JSON, in values of at most 8,192 characters.
func exactly(n int) string {
	var b strings.Builder
	b.WriteString("{")
	for i := 0; ; i++ {
		key := fmt.Sprintf(`"k%02d":"`, i)
		sep := ""
		if i > 0 {
			sep = ","
		}
		room := n - b.Len() - 1 // the closing brace
		fixed := len(sep) + len(key) + 1
		if room-fixed <= 8192 {
			b.WriteString(sep + key + strings.Repeat("v", room-fixed) + `"}`)
			return b.String()
		}
		b.WriteString(sep + key + strings.Repeat("v", 8000) + `"`)
	}
}

// breaking is metadata that breaks a limit, with the reason the metric gives.
var breaking = map[string]struct{ value, reason string }{
	"257 keys":                          {many(257), "keys"},
	"a key of 257 characters":           {`{"` + strings.Repeat("k", 257) + `":"v"}`, "key"},
	"an empty key":                      {`{"":"v"}`, "key"},
	"a key with a control char":         {`{"a\u0007b":"v"}`, "key"},
	"a key with a zero-width char":      {`{"a\u200bb":"v"}`, "key"},
	"a value of 8,193 characters":       {`{"k":"` + strings.Repeat("v", 8193) + `"}`, "value"},
	"a control character":               {`{"k":"a\u0007b"}`, "value"},
	"a newline":                         {`{"k":"a\nb"}`, "value"},
	"a right-to-left override":          {`{"k":"a\u202eb"}`, "value"},
	"a zero-width space":                {`{"k":"a\u200bb"}`, "value"},
	"a zero-width joiner":               {`{"k":"a\u200db"}`, "value"},
	"a number":                          {`{"k":1}`, "format"},
	"a boolean":                         {`{"k":true}`, "format"},
	"null":                              {`{"k":null}`, "format"},
	"a nested object":                   {`{"k":{"a":"b"}}`, "format"},
	"an array value":                    {`{"k":["a"]}`, "format"},
	"over 64 KiB":                       {`{"k":"` + strings.Repeat("v", 64<<10) + `"}`, "size"},
	"text that is not JSON":             {`not json`, "format"},
	"an array":                          {`["a"]`, "format"},
	"a string":                          {`"a"`, "format"},
	"URL-encoded text that is not JSON": {url.PathEscape("not json"), "format"},
	"a bad escape":                      {"%zz", "encoding"},
	"a JSON object cut short":           {`{"k":"v"`, "format"},
	"a value that is not UTF-8":         {"{\"k\":\"\xff\"}", "encoding"},
	"a lone surrogate escape":           {`{"k":"a\ud800b"}`, "value"},
	"a lone surrogate in a key":         {`{"a\ud800":"v"}`, "key"},
	"two keys that decode alike":        {`{"a\ud800":"1","a\ud801":"2"}`, "key"},
}

// Metadata that breaks a limit is refused as a schema error, and leaves no reservation, row, object or task.
func TestMetadataLimits(t *testing.T) {
	for name, tt := range breaking {
		e := newEnv(t)
		a := e.do(t, withMetadata(stream("alice", "?async=true", []byte("x")), tt.value))
		if a.status != 400 || a.code(t) != problem.Schema {
			t.Errorf("%s: %d %s", name, a.status, a.body)
		}
		if left := e.left(); left != [4]int{} || len(e.tasks) != 0 {
			t.Errorf("%s left %v and queued %v", name, left, e.tasks)
		}
		// A reference refuses the same in its body.
		var fields map[string]string
		if json.Unmarshal([]byte(tt.value), &fields) == nil && tt.value != `{"k":null}` && utf8.ValidString(tt.value) {
			if a := e.do(t, jsonScan("alice", map[string]any{"storage": "builds", "path": "x", "metadata": fields})); a.status != 400 || a.code(t) != problem.Schema {
				t.Errorf("%s by reference: %d %s", name, a.status, a.body)
			}
		}
	}
}

// DropBadMetadata gives what ParseMetadata does when the metadata is right, and nothing, with the reason counted and
// logged, when it is not.
func TestDropBadMetadata(t *testing.T) {
	e := newEnv(t)
	if got := e.s.DropBadMetadata(t.Context(), layerJSON); !maps.Equal(got, layer()) {
		t.Errorf("good metadata: %v", got)
	}
	if got := e.s.DropBadMetadata(t.Context(), ""); got != nil {
		t.Errorf("none: %v", got)
	}
	for name, tt := range breaking {
		before := testutil.ToFloat64(obs.MetadataDropped.WithLabelValues(tt.reason))
		if got := e.s.DropBadMetadata(t.Context(), tt.value); got != nil {
			t.Errorf("%s: %v", name, got)
		}
		if after := testutil.ToFloat64(obs.MetadataDropped.WithLabelValues(tt.reason)); after != before+1 {
			t.Errorf("%s: metadata_dropped_total{reason=%q} went from %v to %v", name, tt.reason, before, after)
		}
	}
}

// The limits are on the edge: 256 keys, a key of 256 characters, a value of 8,192 characters (not bytes) and 64 KiB in
// all are accepted.
func TestMetadataAtTheLimits(t *testing.T) {
	for name, value := range map[string]string{
		"256 keys":                          many(256),
		"a key of 256 characters":           `{"` + strings.Repeat("é", 256) + `":"v"}`,
		"a key with spaces and punctuation": `{"my key: (1)/2":"v"}`,
		"8,192 characters":                  `{"k":"` + strings.Repeat("é", 8192) + `"}`,
		"an empty value":                    `{"k":""}`,
		"64 KiB":                            exactly(64 << 10),
	} {
		e := newEnv(t)
		if a := e.do(t, withMetadata(stream("alice", "?async=true", []byte("x")), value)); a.status != 202 {
			t.Errorf("%s: %d %.200s", name, a.status, a.body)
		}
	}
	// By reference the body holds it all.
	e := newEnv(t)
	// A body of more than 64 KiB, which the old limit of the body refused, holding metadata near its own limit.
	near := map[string]any{"storage": "builds", "path": "x", "metadata": json.RawMessage(exactly(65500))}
	if body := jsonScan("alice", near).body; len(body) <= 64<<10 {
		t.Fatalf("the body is %d bytes", len(body))
	}
	if a := e.do(t, jsonScan("alice", near)); a.status != 202 {
		t.Errorf("a reference with 65,500 bytes of metadata: %d %.200s", a.status, a.body)
	}
	over := map[string]any{"storage": "builds", "path": "x", "metadata": json.RawMessage(exactly(64<<10 + 1))}
	if a := e.do(t, jsonScan("alice", over)); a.status != 400 || a.code(t) != problem.Schema {
		t.Errorf("a reference with 64 KiB and a byte of metadata: %d %.200s", a.status, a.body)
	}
}

// A second metadata header is refused.
func TestMetadataGivenTwice(t *testing.T) {
	e := newEnv(t)
	r := stream("alice", "?async=true", []byte("x"))
	req := r.build("https://scan.test")
	req.Header.Add("metadata", layerJSON)
	req.Header.Add("metadata", layerJSON)
	if _, err := parse(req, e.principals["alice"]); err == nil {
		t.Error("two headers were read")
	}
}

func TestParseMetadata(t *testing.T) {
	for _, tt := range []struct {
		in   string
		want map[string]string
		ok   bool
	}{
		{"", nil, true},
		{"   ", nil, true},
		{`{"a":"b"}`, map[string]string{"a": "b"}, true},
		{` {"a":"b"} `, map[string]string{"a": "b"}, true},
		{"%7B%22a%22%3A%22b%22%7D", map[string]string{"a": "b"}, true},
		{"%7B%22a%22%3A%22caf%C3%A9%22%7D", map[string]string{"a": "café"}, true},
		{"%7B%22a%22%3A%22%2B%22%7D", map[string]string{"a": "+"}, true},
		{`{"a":"b"`, nil, false},
		{"%7Bnot", nil, false},
	} {
		got, err := ParseMetadata(tt.in)
		if (err == nil) != tt.ok || !maps.Equal(got, tt.want) {
			t.Errorf("%q: %v, %v", tt.in, got, err)
		}
	}
}
