package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/chitonscan/chitonscan/internal/audit"
	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/db"
	"github.com/chitonscan/chitonscan/internal/identity"
	"github.com/chitonscan/chitonscan/internal/problem"
)

// blocklistMax is the most a blocklist upload may hold: about 120,000 hashes. The 1 MiB of a JSON request would hold
// about 10,000.
const blocklistMax = 8 << 20

var (
	blocklistName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	hashLine      = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func (s *Server) configRoutes(handle routeFunc) {
	handle("GET /ui/api/admin/settings", needAdmin, s.getSettings)
	handle("PATCH /ui/api/admin/settings", needAdmin, s.patchSettings)
	handle("GET /ui/api/admin/storage", needAdmin, s.listStorage)
	handle("PUT /ui/api/admin/storage/{name}", needAdmin, s.putStorage)
	handle("DELETE /ui/api/admin/storage/{name}", needAdmin, s.deleteStorage)
	handle("GET /ui/api/admin/blocklists", needAdmin, s.listBlocklists)
	handle("PUT /ui/api/admin/blocklists/{name}", needAdmin, s.putBlocklist)
	handle("DELETE /ui/api/admin/blocklists/{name}", needAdmin, s.deleteBlocklist)
	handle("GET /ui/api/admin/oidc-map", needEitherAdmin, s.getOIDCMap)
	handle("PUT /ui/api/admin/oidc-map", needEitherAdmin, s.putOIDCMap)
}

// entry is an audit row for the signed-in user.
func entry(r *http.Request, p identity.Principal, action, target string, detail any) audit.Entry {
	id := p.UserID
	return audit.Entry{ActorID: &id, ActorName: p.Name, Action: action, Target: target, Detail: detail,
		SourceIP: source(r)}
}

// change is one change to the application configuration, made as the system design says: in one transaction, under
// the configuration lock, the stored configuration is read and apply is run on it; the result is checked by
// config.Build, so that a change that breaks a rule writes nothing; then write stores it with its audit rows, and one
// notification goes out.
func (s *Server) change(r *http.Request, apply func(tx pgx.Tx, raw *config.Raw) error,
	write func(tx pgx.Tx, raw config.Raw) error) error {
	ctx := r.Context()
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", db.LockConfig); err != nil {
			return err
		}
		raw, err := db.ReadConfig(ctx, tx, config.RoleWeb)
		if err != nil {
			return err
		}
		if err := apply(tx, &raw); err != nil {
			return err
		}
		if _, broken, err := config.Build(raw, s.Deployment, s.Log); err != nil {
			return problem.Invalid([]problem.Violation{{Rule: "decode", Message: err.Error()}})
		} else if len(broken) > 0 {
			v := make([]problem.Violation, 0, len(broken))
			for _, b := range broken {
				v = append(v, problem.Violation{Rule: b.Rule, Message: b.Message})
			}
			return problem.Invalid(v)
		}
		if err := write(tx, raw); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "NOTIFY chitond_config")
		return err
	})
	var pe *problem.Error
	switch {
	case err == nil, errors.As(err, &pe):
		return err
	case errors.Is(err, identity.ErrForbidden), errors.Is(err, identity.ErrUnavailable):
		return fromIdentity(err)
	}
	return problem.Down(problem.DepDatabase, err)
}

// settingKeys is every key a setting can have, from the defaults.
func settingKeys() (map[string]json.RawMessage, error) {
	b, err := json.Marshal(config.Defaults())
	if err != nil {
		return nil, err
	}
	var m map[string]json.RawMessage
	return m, json.Unmarshal(b, &m)
}

func (s *Server) getSettings(w http.ResponseWriter, r *http.Request, _ identity.Principal) error {
	defaults, err := settingKeys()
	if err != nil {
		return err
	}
	// The stored values, not this pod's snapshot, which follows a change a moment later.
	rows, err := s.Pool.Query(r.Context(), "SELECT key, value FROM settings")
	if err != nil {
		return problem.Down(problem.DepDatabase, err)
	}
	type stored struct {
		Key   string
		Value json.RawMessage
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[stored])
	if err != nil {
		return problem.Down(problem.DepDatabase, err)
	}
	set := map[string]json.RawMessage{}
	for _, x := range list {
		set[x.Key] = x.Value
	}
	out := make([]Setting, 0, len(defaults))
	for _, k := range slices.Sorted(maps.Keys(defaults)) {
		v, isSet := set[k]
		if !isSet {
			v = defaults[k]
		}
		out = append(out, Setting{Key: k, Value: v, Default: defaults[k], Set: isSet})
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

func (s *Server) patchSettings(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	var in map[string]json.RawMessage
	if err := decode(w, r, &in); err != nil {
		return err
	}
	known, err := settingKeys()
	if err != nil {
		return err
	}
	for k := range in {
		if _, ok := known[k]; !ok {
			return problem.With(problem.Schema, "unknown setting "+k)
		}
	}
	var changed []string
	have := map[string]json.RawMessage{}
	err = s.change(r, func(_ pgx.Tx, raw *config.Raw) error {
		if err := json.Unmarshal(raw.Settings, &have); err != nil {
			return fmt.Errorf("the stored settings: %w", err)
		}
		now := maps.Clone(have)
		for _, k := range slices.Sorted(maps.Keys(in)) {
			v := in[k]
			cur, set := now[k]
			switch {
			case string(v) == "null" && !set:
				continue
			case string(v) == "null":
				delete(now, k)
			case set && sameJSON(cur, v):
				continue
			default:
				now[k] = v
			}
			changed = append(changed, k)
		}
		var err error
		raw.Settings, err = json.Marshal(now)
		return err
	}, func(tx pgx.Tx, raw config.Raw) error {
		ctx := r.Context()
		for _, k := range changed {
			v := in[k]
			var detail any
			if string(v) == "null" {
				if _, err := tx.Exec(ctx, "DELETE FROM settings WHERE key = $1", k); err != nil {
					return err
				}
				detail = map[string]any{"default": true}
			} else {
				if _, err := tx.Exec(ctx, `INSERT INTO settings (key, value, updated_by) VALUES ($1, $2, $3)
					ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now(), updated_by = EXCLUDED.updated_by`,
					k, []byte(v), p.UserID); err != nil {
					return err
				}
				detail = map[string]any{"value": v}
			}
			if err := audit.Write(ctx, tx, entry(r, p, audit.SettingSet, "setting:"+k, detail)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	noContent(w)
	return nil
}

// sameJSON reports whether two JSON texts hold the same value.
func sameJSON(a, b []byte) bool {
	canonical := func(raw []byte) []byte {
		var v any
		d := json.NewDecoder(bytes.NewReader(raw))
		d.UseNumber()
		if d.Decode(&v) != nil {
			return raw
		}
		out, err := json.Marshal(v) // keys sorted
		if err != nil {
			return raw
		}
		return out
	}
	return bytes.Equal(canonical(a), canonical(b))
}

func (s *Server) listStorage(w http.ResponseWriter, r *http.Request, _ identity.Principal) error {
	rows, err := s.Pool.Query(r.Context(),
		"SELECT name, config, credentials IS NOT NULL FROM storage_locations ORDER BY name")
	if err != nil {
		return problem.Down(problem.DepDatabase, err)
	}
	type row struct {
		Name   string
		Config json.RawMessage
		Has    bool
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[row])
	if err != nil {
		return problem.Down(problem.DepDatabase, err)
	}
	out := make([]StorageLocation, 0, len(list))
	for _, l := range list {
		var cfg map[string]any
		if err := json.Unmarshal(l.Config, &cfg); err != nil {
			return err
		}
		out = append(out, StorageLocation{Name: l.Name, Config: cfg, HasCredentials: l.Has})
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

func (s *Server) putStorage(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	name := r.PathValue("name")
	if !blocklistName.MatchString(name) {
		return problem.New(problem.BadName)
	}
	var in StoragePut
	if err := decode(w, r, &in); err != nil {
		return err
	}
	cfg, err := json.Marshal(in.Config)
	if err != nil {
		return problem.Wrap(problem.InvalidJSON, err)
	}
	var loc config.RawLocation
	credentialsGiven := in.Credentials != nil
	err = s.change(r, func(_ pgx.Tx, raw *config.Raw) error {
		loc = config.RawLocation{Config: cfg, Credentials: raw.Locations[name].Credentials}
		if credentialsGiven {
			plain, err := json.Marshal(*in.Credentials)
			if err != nil {
				return err
			}
			if loc.Credentials, err = s.Crypt.Encrypt(plain); err != nil {
				return err
			}
		}
		raw.Locations[name] = loc
		return nil
	}, func(tx pgx.Tx, _ config.Raw) error {
		ctx := r.Context()
		if _, err := tx.Exec(ctx, `INSERT INTO storage_locations (name, config, credentials) VALUES ($1, $2, $3)
			ON CONFLICT (name) DO UPDATE SET config = EXCLUDED.config, credentials = EXCLUDED.credentials,
			updated_at = now()`, name, loc.Config, loc.Credentials); err != nil {
			return err
		}
		// The configuration holds no secret; the credentials are a column of their own and are never in the row.
		return audit.Write(ctx, tx, entry(r, p, audit.StorageSet, "storage:"+name,
			map[string]any{"config": loc.Config, "credentialsChanged": credentialsGiven}))
	})
	if err != nil {
		return err
	}
	noContent(w)
	return nil
}

func (s *Server) deleteStorage(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	name := r.PathValue("name")
	err := s.change(r, func(_ pgx.Tx, raw *config.Raw) error {
		if _, ok := raw.Locations[name]; !ok {
			return problem.New(problem.NotFound)
		}
		delete(raw.Locations, name)
		return nil
	}, func(tx pgx.Tx, _ config.Raw) error {
		if _, err := tx.Exec(r.Context(), "DELETE FROM storage_locations WHERE name = $1", name); err != nil {
			return err
		}
		return audit.Write(r.Context(), tx, entry(r, p, audit.StorageRemove, "storage:"+name, nil))
	})
	if err != nil {
		return err
	}
	noContent(w)
	return nil
}

func (s *Server) listBlocklists(w http.ResponseWriter, r *http.Request, _ identity.Principal) error {
	rows, err := s.Pool.Query(r.Context(), "SELECT list, count(*) FROM hash_blocklist GROUP BY list ORDER BY list")
	if err != nil {
		return problem.Down(problem.DepDatabase, err)
	}
	type row struct {
		Name    string
		Entries int
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[row])
	if err != nil {
		return problem.Down(problem.DepDatabase, err)
	}
	out := make([]Blocklist, 0, len(list))
	for _, l := range list {
		out = append(out, Blocklist{Name: l.Name, Entries: l.Entries})
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

// parseBlocklist reads one SHA-256 per line, with an optional size after a space. A blank line is skipped; a line that
// is not a hash refuses the whole list, naming its number.
func parseBlocklist(b []byte) ([][]any, error) {
	seen := map[string]bool{}
	var rows [][]any
	for i, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		hash, size, hasSize := strings.Cut(line, " ")
		hash = strings.ToLower(hash)
		var n any
		if hasSize {
			v, err := strconv.ParseInt(strings.TrimSpace(size), 10, 64)
			if err != nil || v < 0 {
				return nil, problem.With(problem.Schema, "line "+strconv.Itoa(i+1)+": the size is not a number")
			}
			n = v
		}
		if !hashLine.MatchString(hash) {
			return nil, problem.With(problem.Schema, "line "+strconv.Itoa(i+1)+": not a SHA-256")
		}
		if seen[hash] {
			continue
		}
		seen[hash] = true
		rows = append(rows, []any{hash, n})
	}
	return rows, nil
}

func (s *Server) putBlocklist(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	name := r.PathValue("name")
	if !blocklistName.MatchString(name) {
		return problem.New(problem.BadName)
	}
	r.Body = http.MaxBytesReader(w, r.Body, blocklistMax)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return problem.New(problem.TooLarge)
		}
		return problem.Wrap(problem.InvalidJSON, err)
	}
	entries, err := parseBlocklist(body)
	if err != nil {
		return err
	}
	return s.writeBlocklist(w, r, p, name, entries, false)
}

func (s *Server) deleteBlocklist(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	return s.writeBlocklist(w, r, p, r.PathValue("name"), nil, true)
}

// writeBlocklist replaces a list, or removes it, bumps the version the scan profile holds, and says so.
func (s *Server) writeBlocklist(w http.ResponseWriter, r *http.Request, p identity.Principal, name string,
	entries [][]any, remove bool) error {
	ctx := r.Context()
	err := s.change(r, func(pgx.Tx, *config.Raw) error { return nil }, func(tx pgx.Tx, _ config.Raw) error {
		tag, err := tx.Exec(ctx, "DELETE FROM hash_blocklist WHERE list = $1", name)
		if err != nil {
			return err
		}
		if remove && tag.RowsAffected() == 0 {
			return problem.New(problem.NotFound)
		}
		rows := make([][]any, 0, len(entries))
		for _, e := range entries {
			rows = append(rows, []any{name, e[0], e[1]})
		}
		if _, err := tx.CopyFrom(ctx, pgx.Identifier{"hash_blocklist"}, []string{"list", "sha256", "size"},
			pgx.CopyFromRows(rows)); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE hash_blocklist_version SET version = version + 1"); err != nil {
			return err
		}
		return audit.Write(ctx, tx, entry(r, p, audit.BlocklistSet, "blocklist:"+name,
			map[string]any{"entries": len(entries), "removed": remove}))
	})
	if err != nil {
		return err
	}
	noContent(w)
	return nil
}

func (s *Server) getOIDCMap(w http.ResponseWriter, r *http.Request, _ identity.Principal) error {
	rows, err := s.Pool.Query(r.Context(),
		"SELECT claim_value, group_id::text, permission FROM oidc_group_map ORDER BY claim_value, group_id")
	if err != nil {
		return problem.Down(problem.DepDatabase, err)
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[config.GroupMapping])
	if err != nil {
		return problem.Down(problem.DepDatabase, err)
	}
	out := OIDCMap{Rows: make([]OIDCMapRow, 0, len(list))}
	for _, m := range list {
		out.Rows = append(out.Rows, OIDCMapRow{ClaimValue: m.ClaimValue, GroupId: m.GroupID, Permission: m.Permission})
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

// putOIDCMap replaces the group map. Each row is checked when it is saved (the group exists and is live, the level is
// one of permission_levels), and the provider's memberships the new map no longer gives are removed in the same
// transaction.
func (s *Server) putOIDCMap(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	var in OIDCMap
	if err := decode(w, r, &in); err != nil {
		return err
	}
	mapping := make([]config.GroupMapping, 0, len(in.Rows))
	seen := map[[2]string]bool{}
	for _, m := range in.Rows {
		k := [2]string{m.ClaimValue, m.GroupId}
		if m.ClaimValue == "" || len(m.ClaimValue) > 255 || seen[k] {
			return problem.With(problem.Schema, "a claim value is 1 to 255 characters, once for each group")
		}
		seen[k] = true
		mapping = append(mapping, config.GroupMapping{ClaimValue: m.ClaimValue, GroupID: m.GroupId, Permission: m.Permission})
	}
	ctx := r.Context()
	err := s.change(r, func(tx pgx.Tx, raw *config.Raw) error {
		for _, m := range mapping {
			var one int
			err := tx.QueryRow(ctx, `SELECT 1 FROM groups g, permission_levels l
				WHERE g.id::text = $1 AND g.deleted_at IS NULL AND l.name = $2`, m.GroupID, m.Permission).Scan(&one)
			if errors.Is(err, pgx.ErrNoRows) {
				return problem.With(problem.Schema, "the group of "+strconv.Quote(m.ClaimValue)+
					" does not exist, or its level is not one of the permission levels")
			} else if err != nil {
				return err
			}
		}
		raw.GroupMap = mapping
		return nil
	}, func(tx pgx.Tx, _ config.Raw) error {
		if _, err := tx.Exec(ctx, "DELETE FROM oidc_group_map"); err != nil {
			return err
		}
		for _, m := range mapping {
			if _, err := tx.Exec(ctx, "INSERT INTO oidc_group_map (claim_value, group_id, permission) VALUES ($1, $2, $3)",
				m.ClaimValue, m.GroupID, m.Permission); err != nil {
				return err
			}
		}
		err := audit.Write(ctx, tx, entry(r, p, audit.OIDCMapSet, "oidc_map", map[string]any{"rows": len(mapping)}))
		if err != nil {
			return err
		}
		_, err = s.Identity.RemoveUnmapped(ctx, tx, actor(r, p))
		return err
	})
	if err != nil {
		return err
	}
	noContent(w)
	return nil
}
