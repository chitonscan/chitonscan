package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"time"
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

// GroupMapping is one row of the OIDC group map.
type GroupMapping struct {
	ClaimValue string
	GroupID    string
	Permission string
}

// Raw is what the database returns.
type Raw struct {
	Settings         json.RawMessage            // one object: key → value; null or empty when there are no rows
	Locations        map[string]json.RawMessage // name → the config column
	GroupMap         []GroupMapping
	BlocklistVersion int64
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
	for name, cfg := range raw.Locations {
		loc, err := DecodeLocation(name, cfg)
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

	locationRules(s.Locations, dep, add)
	return v
}
