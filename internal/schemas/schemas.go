// Package schemas holds the three JSON Schemas that describe ChitonScan's messages: the job a sender posts, the callback
// body ChitonScan sends, and the result of a direct scan. They are the design's own files (docs/schemas in the design
// repository), copied here byte for byte so that the conformance tests validate every message against them, and not against
// anything the code derived. TestSchemasAreTheDesigns compares them with the design's when a checkout is given.
package schemas

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

//go:embed job.schema.json callback.schema.json scan-result.schema.json
var files embed.FS

// Names of the schemas.
const (
	Job        = "job.schema.json"
	Callback   = "callback.schema.json"
	ScanResult = "scan-result.schema.json"
)

// File is the text of one of the schema files.
func File(name string) ([]byte, error) { return files.ReadFile(name) }

// Set is the compiled schemas.
type Set struct{ c *jsonschema.Compiler }

// Load compiles the three schemas, each under the address its $id gives, so that the scan result's reference to the
// callback's finding resolves.
func Load() (*Set, error) {
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	c.AssertFormat()
	for _, n := range []string{Job, Callback, ScanResult} {
		b, err := files.ReadFile(n)
		if err != nil {
			return nil, err
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", n, err)
		}
		if err := c.AddResource("https://chitonscan.io/schemas/"+n, doc); err != nil {
			return nil, fmt.Errorf("%s: %w", n, err)
		}
	}
	return &Set{c: c}, nil
}

// Validate checks a JSON message against a schema, and returns why it does not match.
func (s *Set) Validate(name string, message []byte) error {
	sch, err := s.c.Compile("https://chitonscan.io/schemas/" + name)
	if err != nil {
		return err
	}
	var v any
	if err := json.Unmarshal(message, &v); err != nil {
		return fmt.Errorf("not JSON: %w", err)
	}
	return sch.Validate(v)
}
