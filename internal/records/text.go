package records

import (
	"bytes"
	"encoding/json"
	"strings"
)

// A name read from a scanned file is that file's own bytes. PostgreSQL holds neither a NUL nor invalid UTF-8, in text
// or in jsonb, and a write it refuses would leave the scan without its end. So what can carry such a name is cleaned
// here, where it is written: each of the two becomes U+FFFD, which shows that something was there.

const replacement = "\uFFFD"

// text is s as PostgreSQL can hold it.
func text(s string) string {
	return strings.ReplaceAll(strings.ToValidUTF8(s, replacement), "\x00", replacement)
}

// document is v as JSON that jsonb can hold.
func document(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	// Decoded, so that the strings are cleaned as they are and not as they are escaped, and encoded again.
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var decoded any
	if err := d.Decode(&decoded); err != nil {
		return nil, err
	}
	return json.Marshal(cleaned(decoded))
}

// cleaned is a decoded JSON value with its strings and keys cleaned.
func cleaned(v any) any {
	switch v := v.(type) {
	case string:
		return text(v)
	case []any:
		for i := range v {
			v[i] = cleaned(v[i])
		}
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, x := range v {
			out[text(k)] = cleaned(x)
		}
		return out
	}
	return v
}
