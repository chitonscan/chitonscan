package frontdoor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/chitonscan/chitonscan/internal/obs"
	"github.com/chitonscan/chitonscan/internal/problem"
)

const (
	// maxMetadata is the longest metadata, in bytes of JSON once decoded, and maxMetadataKeys how many keys it has.
	maxMetadata     = 64 << 10
	maxMetadataKeys = 256
	// maxMetadataKey and maxMetadataValue are the longest key and value, in characters.
	maxMetadataKey   = 256
	maxMetadataValue = 8192
)

// The reasons metadata is refused or dropped, as the metric names them.
const (
	reasonSize     = "size"     // more bytes of JSON than the limit
	reasonEncoding = "encoding" // not URL-encoded as it should be, or not UTF-8
	reasonFormat   = "format"   // not a JSON object of strings
	reasonKeys     = "keys"     // more keys than the limit
	reasonKey      = "key"      // a key that is empty, too long or not printable
	reasonValue    = "value"    // a value that is too long or holds a control or format character
)

// MetadataError is metadata that breaks a rule, with the reason as the metric names it. It is a schema problem to the
// caller of the API.
type MetadataError struct {
	Reason, Detail string
	err            error
}

func (e *MetadataError) Error() string { return e.err.Error() }
func (e *MetadataError) Unwrap() error { return e.err }

func refuse(reason, detail string) error {
	return &MetadataError{Reason: reason, Detail: detail, err: problem.With(problem.Schema, detail)}
}

// ParseMetadata reads the metadata of a header: what a submission says its file belongs to, as one JSON object of
// strings. A value that starts with a brace is the JSON as it is, and any other is URL-decoded first, so a client that
// encodes it and one that does not are both read. An empty value, and an empty object, are no metadata (nil). It is
// text from the caller, which is checked and trusted for nothing. A refusal is a *MetadataError.
func ParseMetadata(raw string) (map[string]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	// At its longest, every byte of the JSON is written as three.
	if len(raw) > 3*maxMetadata {
		return nil, refuse(reasonSize, "metadata is at most 64 KiB")
	}
	if !strings.HasPrefix(raw, "{") {
		decoded, err := url.PathUnescape(raw)
		if err != nil {
			return nil, refuse(reasonEncoding, "metadata is not URL-encoded")
		}
		raw = decoded
	}
	return metadataOf([]byte(raw))
}

// DropBadMetadata is ParseMetadata for a caller that is not told it was wrong, as a request in the MetaDefender
// dialect is not: metadata that breaks a rule is dropped, with the reason logged and counted, and the scan goes on
// without it.
func (s *Server) DropBadMetadata(ctx context.Context, raw string) map[string]string {
	m, err := ParseMetadata(raw)
	if err == nil {
		return m
	}
	reason, detail := reasonFormat, err.Error()
	if me, ok := errors.AsType[*MetadataError](err); ok {
		reason, detail = me.Reason, me.Detail
	}
	obs.MetadataDropped.WithLabelValues(reason).Inc()
	s.Log.WarnContext(ctx, "metadata dropped", "reason", reason, "detail", detail)
	return nil
}

// metadataOf reads the JSON of metadata, from a header or from the body of a reference, and checks it.
func metadataOf(raw []byte) (map[string]string, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) > maxMetadata {
		return nil, refuse(reasonSize, "metadata is at most 64 KiB")
	}
	// The decoder turns a byte that is not UTF-8 into U+FFFD without a word, so the bytes are checked first.
	if !utf8.Valid(raw) {
		return nil, refuse(reasonEncoding, "metadata is UTF-8 text")
	}
	if len(raw) == 0 || raw[0] != '{' {
		return nil, refuse(reasonFormat, "metadata is a JSON object")
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, refuse(reasonFormat, "metadata is a JSON object")
	}
	out := make(map[string]string, len(fields))
	for k, v := range fields {
		s, ok := v.(string)
		if !ok {
			return nil, refuse(reasonFormat, "every value of metadata is a string")
		}
		out[k] = s
	}
	return checkMetadata(out)
}

// checkMetadata refuses metadata that breaks a limit, and returns it, or nil when it is empty.
func checkMetadata(m map[string]string) (map[string]string, error) {
	if len(m) > maxMetadataKeys {
		return nil, refuse(reasonKeys, "metadata has at most 256 keys")
	}
	for k, v := range m {
		switch {
		case !validMetadataKey(k):
			return nil, refuse(reasonKey, "a key of metadata is 1 to 256 printable characters")
		case !validMetadataValue(v):
			return nil, refuse(reasonValue, "a value of metadata is at most 8,192 characters, none of them a "+
				"control or format character")
		}
	}
	if len(m) == 0 {
		return nil, nil
	}
	return m, nil
}

// validMetadataKey holds a key of 1 to 256 printable characters: letters, marks, numbers, punctuation, symbols and the
// space, which leaves out the control and format characters. U+FFFD is left out of keys and values: the JSON decoder
// writes it for an escape that is not text (\ud800), which would change what was sent, and let two keys become one.
func validMetadataKey(k string) bool {
	n := utf8.RuneCountInString(k)
	return utf8.ValidString(k) && n >= 1 && n <= maxMetadataKey &&
		!strings.ContainsFunc(k, func(r rune) bool { return !unicode.IsPrint(r) || r == utf8.RuneError })
}

// validMetadataValue holds a value of at most 8,192 characters with no control character (category Cc) and no format
// character (Cf, which holds the bidirectional overrides and the zero-width characters).
func validMetadataValue(v string) bool {
	return utf8.ValidString(v) && utf8.RuneCountInString(v) <= maxMetadataValue &&
		!strings.ContainsFunc(v, func(r rune) bool {
			return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == utf8.RuneError
		})
}
