package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
)

// The flows of a location.
const (
	FlowTag  = "tag"
	FlowMove = "move"
)

// Location is a storage location, decoded from its row's config column; its fields are defined by
// schemas/storage-location.schema.json.
type Location struct {
	Name     string   `json:"-"`               // the row's name
	User     string   `json:"user,omitempty"`  // the owner: a username, or
	Group    string   `json:"group,omitempty"` // a group id
	Flow     string   `json:"flow"`            // tag or move
	Store    *Storage `json:"store,omitempty"` // tag only: S3
	Clean    Setting  `json:"clean"`
	PUA      Setting  `json:"pua"`
	Infected Setting  `json:"infected"`
	Unsure   Setting  `json:"unsure"`
}

// Storage is where a location keeps uploads: an S3 address with the name of its credentials file, or a directory of a
// volume.
type Storage struct {
	URL         string `json:"url,omitempty"`         // S3, in s3.url's form
	Credentials string `json:"credentials,omitempty"` // S3: a file name in storage.credentials_dir
	Path        string `json:"path,omitempty"`        // volume: absolute
}

// Setting is what happens to an upload with one result: in JSON "keep", "delete" or a storage.
type Setting struct {
	Keep, Delete bool
	To           *Storage
}

const (
	settingKeep   = "keep"
	settingDelete = "delete"
)

// MarshalJSON writes the setting as it is read; one that is not given is null.
func (s Setting) MarshalJSON() ([]byte, error) {
	switch {
	case s.Keep:
		return json.Marshal(settingKeep)
	case s.Delete:
		return json.Marshal(settingDelete)
	}
	return json.Marshal(s.To)
}

// UnmarshalJSON reads "keep", "delete" or a storage, with no unknown field.
func (s *Setting) UnmarshalJSON(b []byte) error {
	*s = Setting{}
	var word string
	switch {
	case bytes.Equal(b, []byte("null")):
		return nil
	case json.Unmarshal(b, &word) == nil:
		switch word {
		case settingKeep:
			s.Keep = true
		case settingDelete:
			s.Delete = true
		default:
			return fmt.Errorf("a result is %q, %q or a storage", settingKeep, settingDelete)
		}
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	s.To = &Storage{}
	return dec.Decode(s.To)
}

// Setting is the location's setting for a result: clean, pua, infected or unsure.
func (l Location) Setting(result string) Setting {
	switch result {
	case "clean":
		return l.Clean
	case "pua":
		return l.PUA
	case "infected":
		return l.Infected
	}
	return l.Unsure
}

// DecodeLocation decodes a location's config column, with no unknown field, and fills its defaults: an infected upload
// is deleted, and a tag location keeps the rest.
func DecodeLocation(name string, b []byte) (Location, error) {
	var loc Location
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&loc); err != nil {
		return Location{}, fmt.Errorf("config: storage location %s: %w", name, err)
	}
	loc.Name = name
	unset := func(s Setting) bool { return !s.Keep && !s.Delete && s.To == nil }
	if unset(loc.Infected) {
		loc.Infected = Setting{Delete: true}
	}
	if loc.Flow == FlowTag {
		for _, s := range []*Setting{&loc.Clean, &loc.PUA, &loc.Unsure} {
			if unset(*s) {
				*s = Setting{Keep: true}
			}
		}
	}
	return loc, nil
}

// plainName is whether s names a file of a directory, and nothing outside it.
func plainName(s string) bool {
	return s != "" && s != "." && s != ".." && !strings.ContainsAny(s, "/\\\x00")
}

// locationRules applies the rules of the storage locations.
func locationRules(locations map[string]Location, dep *Deployment, add func(rule, format string, args ...any)) {
	for _, name := range slices.Sorted(maps.Keys(locations)) {
		loc := locations[name]
		broken := func(format string, args ...any) {
			add("location_type", "storage location %s: "+format, append([]any{name}, args...)...)
		}
		// storage checks one storage of the location.
		storage := func(field string, s Storage, volume bool) {
			switch {
			case s.URL != "" && s.Path == "":
				u, err := ParseS3URL(s.URL)
				if err != nil {
					broken("%s: url: %v", field, err)
					return
				}
				if !plainName(s.Credentials) {
					broken("%s: credentials is the name of a file in storage.credentials_dir", field)
				}
				w := dep.S3Target
				if strings.EqualFold(u.Host, w.Host) && u.port() == w.port() && u.Bucket == w.Bucket {
					add("location_not_working_bucket", "storage location %s: %s is on the working bucket", name, field)
				}
			case volume && s.URL == "" && filepath.IsAbs(s.Path) && s.Credentials == "":
			case volume:
				broken("%s: a storage is a url with credentials, or an absolute path", field)
			default:
				broken("%s: a storage is a url with credentials", field)
			}
		}
		if (loc.User == "") == (loc.Group == "") {
			broken("one owner, user or group")
		}
		results := []struct {
			field string
			s     Setting
		}{{"clean", loc.Clean}, {"pua", loc.PUA}, {"infected", loc.Infected}, {"unsure", loc.Unsure}}
		if loc.Clean.Delete {
			broken("clean is always kept")
		}
		switch loc.Flow {
		case FlowTag:
			if loc.Store == nil {
				broken("tag needs a store")
			} else {
				storage("store", *loc.Store, false)
			}
			for _, r := range results {
				if r.s.To != nil {
					broken("%s is keep or delete for tag", r.field)
				}
			}
		case FlowMove:
			if loc.Store != nil {
				broken("move has no store")
			}
			for _, r := range results {
				switch {
				case r.s.To != nil:
					storage(r.field, *r.s.To, true)
				case !r.s.Delete:
					broken("%s is a storage or delete for move", r.field)
				}
			}
		default:
			broken("flow must be tag or move")
		}
	}
}
