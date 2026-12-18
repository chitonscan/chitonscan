package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Snapshot is one consistent application configuration, built from one read of the database. It is never changed
// after it is built: a reload builds a new one.
type Snapshot struct {
	Settings         Settings
	Locations        map[string]Location // by name
	GroupMap         []GroupMapping      // web only
	BlocklistVersion int64               // worker and web
	Pending          []string            // restart settings whose stored value is not in use yet
	LoadedAt         time.Time
}

// Location is a storage location, decoded from its row's config column; its fields are defined by
// schemas/storage-location.schema.json.
type Location struct {
	Name         string   `json:"-"`      // the row's name
	Type         string   `json:"type"`   // s3 or volume
	URL          string   `json:"url"`    // s3: in s3.url's form
	Path         string   `json:"path"`   // volume: absolute
	Groups       []string `json:"groups"` // group ids
	Users        []string `json:"users"`  // usernames
	Deliver      bool     `json:"deliver"`
	Unsure       string   `json:"unsure"`   // a location name or "delete"
	Infected     string   `json:"infected"` // a location name or "delete"
	Reference    bool     `json:"reference"`
	Record       string   `json:"record"` // tag or move
	OutcomePaths *struct {
		Clean    string `json:"clean"`
		PUA      string `json:"pua"`
		Infected string `json:"infected"`
		Unsure   string `json:"unsure"`
	} `json:"outcome_paths"`

	S3          S3URL  `json:"-"` // URL, parsed
	Credentials []byte `json:"-"` // encrypted; nil for ingress and for a volume
}

// GroupMapping is one row of the OIDC group map.
type GroupMapping struct {
	ClaimValue string
	GroupID    string
	Permission string
}

// Raw is what the database returns.
type Raw struct {
	Settings         json.RawMessage        // one object: key → value; null or empty when there are no rows
	Locations        map[string]RawLocation // name → the config column and the encrypted credentials
	GroupMap         []GroupMapping
	BlocklistVersion int64
}

// RawLocation is one storage_locations row.
type RawLocation struct {
	Config      json.RawMessage
	Credentials []byte // encrypted; nil when not read or not set
}

// Violation is a broken application rule.
type Violation struct {
	Rule    string `json:"rule"`    // stable name, shown to the administrator and in /status
	Message string `json:"message"` // names the settings or locations involved, never secret values
}

// Build decodes raw and applies the application rules. An error means something did not decode; a violation means
// everything decoded but a rule is broken. Both keep the snapshot from being used.
func Build(raw Raw, dep *Deployment, log *slog.Logger) (*Snapshot, []Violation, error) {
	settings, err := decodeSettings(raw.Settings)
	if err != nil {
		return nil, nil, err
	}
	s := &Snapshot{
		Settings:         settings,
		Locations:        map[string]Location{},
		GroupMap:         raw.GroupMap,
		BlocklistVersion: raw.BlocklistVersion,
	}
	for name, rl := range raw.Locations {
		loc, err := decodeLocation(name, rl)
		if err != nil {
			return nil, nil, err
		}
		s.Locations[name] = loc
	}
	v := rules(s, dep)
	for _, x := range v {
		log.Debug("configuration rule broken", "rule", x.Rule, "message", x.Message)
	}
	return s, v, nil
}

// decodeSettings unmarshals the stored settings over the defaults. A key Settings does not have is ignored; a value
// that does not decode is an error naming its key.
func decodeSettings(raw json.RawMessage) (Settings, error) {
	s := Defaults()
	if len(bytes.TrimSpace(raw)) == 0 {
		return s, nil
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		// encoding/json does not name the key when a Size or Duration fails, so find it.
		var each map[string]json.RawMessage
		if json.Unmarshal(raw, &each) != nil {
			return Settings{}, errors.New("config: the settings are not a JSON object")
		}
		for _, key := range slices.Sorted(maps.Keys(each)) {
			one, _ := json.Marshal(map[string]json.RawMessage{key: each[key]})
			var probe Settings
			if err := json.Unmarshal(one, &probe); err != nil {
				return Settings{}, fmt.Errorf("config: setting %s: %w", key, err)
			}
		}
		return Settings{}, fmt.Errorf("config: the settings: %w", err)
	}
	return s, nil
}

func decodeLocation(name string, rl RawLocation) (Location, error) {
	var loc Location
	dec := json.NewDecoder(bytes.NewReader(rl.Config))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&loc); err != nil {
		return Location{}, fmt.Errorf("config: storage location %s: %w", name, err)
	}
	loc.Name = name
	loc.Credentials = rl.Credentials
	if loc.Unsure == "" {
		loc.Unsure = "delete"
	}
	if loc.Infected == "" {
		loc.Infected = "delete"
	}
	if loc.Record == "" {
		switch loc.Type {
		case "s3":
			loc.Record = "tag"
		case "volume":
			loc.Record = "move"
		}
	}
	return loc, nil
}

// rules applies the application rules.
func rules(s *Snapshot, dep *Deployment) []Violation {
	var v []Violation
	add := func(rule, format string, args ...any) {
		v = append(v, Violation{Rule: rule, Message: fmt.Sprintf(format, args...)})
	}
	st := s.Settings
	if dep.OIDC.Issuer == "" && !st.AuthLocalAccounts {
		add(
			"sign_in_available",
			"oidc.issuer is not set in the deployment and auth.local_accounts is off: no one can sign in",
		)
	}
	if st.AuthSessionIdle > st.AuthSessionTTL {
		add("session_idle", "auth.session_idle is longer than auth.session_ttl")
	}
	if st.AuditRetentionDays < 1 {
		add("audit_retention", "audit.retention_days is less than 1")
	}
	if time.Duration(st.ScanTimeout) > TaskTimeout {
		add("scan_timeout", "scan.timeout is longer than task_timeout (24h)")
	}
	if st.APISyncMax > st.ScanMaxTotalBytes {
		add("sync_max", "api.sync_max is larger than scan.max_total_bytes")
	}
	if st.ScanChunkOverlap >= st.ScanChunkSize || st.ScanChunkSize > st.ScanMaxFileBytes-st.ScanChunkOverlap {
		add(
			"chunking",
			"scan.chunk_overlap must be less than scan.chunk_size, and the two together at most scan.max_file_bytes",
		)
	}
	// Below a second is refused, since clamd reads 0 as no limit.
	if time.Duration(st.ScanEngineTimeout) < time.Second ||
		time.Duration(st.ScanEngineTimeout) >= time.Duration(st.ScanTimeout)-ClamdReplyMargin {
		add(
			"engine_timeout",
			"scan.engine_timeout must be at least 1s, and with 30s more it must be less than scan.timeout",
		)
	}
	if !slices.Contains([]string{ExecAllow, ExecFlag, ExecReject}, st.ScanExecPolicy) {
		add("exec_policy", "scan.exec_policy must be allow, flag or reject")
	}
	if st.ArchiveBombProbe > st.ArchiveSize {
		add("bomb_probe", "archive.bomb_probe is larger than archive.size")
	}

	for _, name := range slices.Sorted(maps.Keys(s.Locations)) {
		loc := s.Locations[name]
		switch loc.Type {
		case "s3":
			u, err := ParseS3URL(loc.URL)
			switch {
			case loc.URL == "" || loc.Path != "":
				add("location_type", "storage location %s: an s3 location needs url and has no path", name)
			case err != nil:
				add("location_type", "storage location %s: url: %v", name, err)
			default:
				loc.S3 = u
				s.Locations[name] = loc
				w := dep.S3Target
				if strings.EqualFold(u.Host, w.Host) && u.port() == w.port() && u.Bucket == w.Bucket {
					add("location_not_working_bucket", "storage location %s is on the working bucket", name)
				}
			}
		case "volume":
			if loc.Path == "" || !filepath.IsAbs(loc.Path) || loc.URL != "" {
				add("location_type", "storage location %s: a volume location needs an absolute path and has no url", name)
			}
		default:
			add("location_type", "storage location %s: type must be s3 or volume", name)
		}
		if loc.Type == "s3" || loc.Type == "volume" {
			if loc.Record != "tag" && loc.Record != "move" {
				add("location_type", "storage location %s: record must be tag or move", name)
			} else if loc.Record == "move" && loc.Type != "volume" {
				add("location_type", "storage location %s: record move is only for a volume location", name)
			} else if loc.Record == "move" && loc.OutcomePaths == nil {
				add("location_type", "storage location %s: record move needs outcome_paths clean, pua, infected and unsure", name)
			}
		}
		if op := loc.OutcomePaths; op != nil {
			for _, p := range []struct{ field, path string }{
				{"clean", op.Clean}, {"pua", op.PUA}, {"infected", op.Infected}, {"unsure", op.Unsure},
			} {
				if !validPath(p.path) {
					add(
						"location_type",
						"storage location %s: outcome_paths.%s must be a relative path with no empty or .. segment, "+
							"no control characters, at most 255 characters a segment and 1024 in all",
						name,
						p.field,
					)
				}
			}
		}
		if loc.Deliver {
			for _, target := range []struct{ field, name string }{{"unsure", loc.Unsure}, {"infected", loc.Infected}} {
				if target.name == "delete" {
					continue
				}
				if t, ok := s.Locations[target.name]; !ok || !t.Deliver {
					add(
						"location_targets",
						"storage location %s: %s names a location that does not exist or does not have deliver",
						name,
						target.field,
					)
				}
			}
		}
	}
	return v
}

// validPath applies the path rules of delivery: relative, no empty or .. segment, no control characters, at most 255
// characters a segment and 1,024 in all.
func validPath(p string) bool {
	if p == "" || utf8.RuneCountInString(p) > 1024 || strings.HasPrefix(p, "/") || !utf8.ValidString(p) {
		return false
	}
	for seg := range strings.SplitSeq(p, "/") {
		if seg == "" || seg == ".." || utf8.RuneCountInString(seg) > 255 || strings.ContainsFunc(seg, unicode.IsControl) {
			return false
		}
	}
	return true
}
