package config

import (
	"fmt"
	"io"

	"sigs.k8s.io/yaml"
)

// ApplyFile is the file chitond config apply reads: settings and storage locations, YAML or JSON.
type ApplyFile struct {
	Settings  map[string]any            `json:"settings"`
	Locations map[string]map[string]any `json:"storage_locations"` // credentials under the key "credentials"
}

// ParseApplyFile decodes the file strictly: an unknown top-level key is an error.
func ParseApplyFile(r io.Reader) (*ApplyFile, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("config: reading the file: %w", err)
	}
	var f ApplyFile
	if err := yaml.UnmarshalStrict(b, &f); err != nil {
		return nil, fmt.Errorf("config: decoding the file: %w", err)
	}
	return &f, nil
}
