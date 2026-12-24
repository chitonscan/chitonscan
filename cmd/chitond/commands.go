package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/chitonscan/chitonscan/internal/audit"
	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/crypt"
	"github.com/chitonscan/chitonscan/internal/db"
	"github.com/chitonscan/chitonscan/internal/identity"
	"github.com/chitonscan/chitonscan/internal/queue"
)

// migrate is chitond migrate: every migration not yet applied.
func migrate(ctx context.Context, e env, args []string) error {
	if _, err := e.parse(flag.NewFlagSet("migrate", flag.ContinueOnError), args, "migrate", 0); err != nil {
		return err
	}
	if err := e.as(config.RoleMigrate, "migrate"); err != nil {
		return err
	}
	_, log, pool, err := e.open(ctx, false)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := db.Migrate(ctx, pool); err != nil {
		return err
	}
	rebuilt, err := db.RebuildInvalidIndexes(ctx, pool)
	if err != nil {
		return err
	}
	if len(rebuilt) > 0 {
		log.Info("rebuilt invalid indexes", "indexes", rebuilt)
	}
	log.Info("migrated")
	return nil
}

// configApply is chitond config apply.
func configApply(ctx context.Context, e env, args []string) error {
	fs := flag.NewFlagSet("config apply", flag.ContinueOnError)
	overwrite := fs.Bool("overwrite", false, "replace values that are already set")
	rest, err := e.parse(fs, args, "config apply FILE [--overwrite]", 1)
	if err != nil {
		return err
	}
	if err := e.as(config.RoleMigrate, "config apply"); err != nil {
		return err
	}
	f, err := os.Open(rest[0])
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	file, err := config.ParseApplyFile(f)
	if err != nil {
		return err
	}
	dep, log, pool, err := e.open(ctx, true)
	if err != nil {
		return err
	}
	defer pool.Close()
	n, err := apply(ctx, pool, dep, crypt.New(dep.Encryption.KeyFile), file, *overwrite, log)
	if err != nil {
		return err
	}
	log.Info("configuration applied", "changed", n)
	return nil
}

// apply merges file into the stored configuration, only what is unset unless overwrite, checks the result against the
// rules and writes what changed, with its audit rows, in one transaction. It returns how many settings and locations
// it wrote.
func apply(ctx context.Context, pool *pgxpool.Pool, dep *config.Deployment, keys *crypt.Crypt, file *config.ApplyFile,
	overwrite bool, log *slog.Logger) (int, error) {
	if len(file.Locations) > 0 && dep.S3.URL == "" {
		return 0, errors.New(
			"the file sets storage locations, which are checked against s3.url: the deployment file has none",
		)
	}
	// A setting that does not exist is a mistake in the file.
	defaults, err := json.Marshal(config.Defaults())
	if err != nil {
		return 0, err
	}
	var known map[string]json.RawMessage
	if err := json.Unmarshal(defaults, &known); err != nil {
		return 0, err
	}
	for key := range file.Settings {
		if _, ok := known[key]; !ok {
			return 0, fmt.Errorf("unknown setting %q", key)
		}
	}

	changed := 0
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", db.LockConfig); err != nil {
			return err
		}
		raw, err := db.ReadConfig(ctx, tx, config.RoleMigrate)
		if err != nil {
			return err
		}
		settings := map[string]json.RawMessage{}
		if err := json.Unmarshal(raw.Settings, &settings); err != nil {
			return fmt.Errorf("the stored settings: %w", err)
		}
		var setKeys, setNames []string
		for _, key := range slices.Sorted(maps.Keys(file.Settings)) {
			value, err := json.Marshal(file.Settings[key])
			if err != nil {
				return err
			}
			have, set := settings[key]
			if set && (!overwrite || sameJSON(have, value)) {
				continue
			}
			settings[key] = value
			setKeys = append(setKeys, key)
		}
		for _, name := range slices.Sorted(maps.Keys(file.Locations)) {
			have, set := raw.Locations[name]
			if set && !overwrite {
				continue
			}
			loc, same, err := location(file.Locations[name], have, keys)
			if err != nil {
				return fmt.Errorf("storage location %s: %w", name, err)
			}
			if set && same {
				continue
			}
			raw.Locations[name] = loc
			setNames = append(setNames, name)
		}

		if raw.Settings, err = json.Marshal(settings); err != nil {
			return err
		}
		_, broken, err := config.Build(raw, dep, log)
		if err != nil {
			return err
		}
		if len(broken) > 0 {
			var errs []error
			for _, v := range broken {
				errs = append(errs, fmt.Errorf("rule %s: %s", v.Rule, v.Message))
			}
			return errors.Join(errs...)
		}

		for _, key := range setKeys {
			if _, err := tx.Exec(ctx, `INSERT INTO settings (key, value) VALUES ($1, $2)
				ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now(), updated_by = NULL`,
				key, settings[key]); err != nil {
				return fmt.Errorf("writing setting %s: %w", key, err)
			}
			if err := audit.Write(ctx, tx, audit.Entry{ActorName: "system", Action: audit.SettingSet,
				Target: "setting:" + key, Detail: map[string]any{"value": settings[key]}}); err != nil {
				return err
			}
		}
		for _, name := range setNames {
			loc := raw.Locations[name]
			if _, err := tx.Exec(ctx, `INSERT INTO storage_locations (name, config, credentials) VALUES ($1, $2, $3)
				ON CONFLICT (name) DO UPDATE SET config = EXCLUDED.config, credentials = EXCLUDED.credentials, updated_at = now()`,
				name, loc.Config, loc.Credentials); err != nil {
				return fmt.Errorf("writing storage location %s: %w", name, err)
			}
			// The configuration holds no secret: the credentials are a column of their own.
			if err := audit.Write(ctx, tx, audit.Entry{ActorName: "system", Action: audit.StorageSet,
				Target: "storage:" + name, Detail: map[string]any{"config": loc.Config}}); err != nil {
				return err
			}
		}
		changed = len(setKeys) + len(setNames)
		_, err = tx.Exec(ctx, "NOTIFY chitond_config")
		return err
	})
	return changed, err
}

// location is a file's storage location as its row holds it, and whether that is what have already holds. Credentials
// the file does not give are kept.
func location(in map[string]any, have config.RawLocation, keys *crypt.Crypt) (config.RawLocation, bool, error) {
	fields := maps.Clone(in)
	credentials, given := fields["credentials"]
	delete(fields, "credentials")
	stored, err := json.Marshal(fields)
	if err != nil {
		return config.RawLocation{}, false, err
	}
	out := config.RawLocation{Config: stored, Credentials: have.Credentials}
	same := have.Config != nil && sameJSON(have.Config, stored)
	if !given {
		return out, same, nil
	}
	plain, err := json.Marshal(credentials)
	if err != nil {
		return config.RawLocation{}, false, err
	}
	if have.Credentials != nil {
		old, err := keys.Decrypt(have.Credentials)
		if err != nil {
			return config.RawLocation{}, false, err
		}
		if sameJSON(old, plain) {
			return out, same, nil
		}
	}
	if out.Credentials, err = keys.Encrypt(plain); err != nil {
		return config.RawLocation{}, false, err
	}
	return out, false, nil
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

// configGet is chitond config get: the configuration in the shape config apply reads, without credentials.
func configGet(ctx context.Context, e env, args []string) error {
	if _, err := e.parse(flag.NewFlagSet("config get", flag.ContinueOnError), args, "config get", 0); err != nil {
		return err
	}
	dep, log, pool, err := e.open(ctx, true)
	if err != nil {
		return err
	}
	defer pool.Close()
	raw, err := db.NewConfigSource(pool).Load(ctx, e.role)
	if err != nil {
		return err
	}
	snapshot, _, err := config.Build(raw, dep, log)
	if err != nil {
		return err
	}
	locations := map[string]json.RawMessage{}
	for name, l := range raw.Locations {
		locations[name] = l.Config
	}
	out := json.NewEncoder(e.stdout)
	out.SetIndent("", "  ")
	return out.Encode(struct {
		Settings  config.Settings            `json:"settings"`
		Locations map[string]json.RawMessage `json:"storage_locations"`
	}{snapshot.Settings, locations})
}

// rekey is chitond rekey.
func rekey(ctx context.Context, e env, args []string) error {
	if _, err := e.parse(flag.NewFlagSet("rekey", flag.ContinueOnError), args, "rekey", 0); err != nil {
		return err
	}
	if err := e.as(config.RoleMigrate, "rekey"); err != nil {
		return err
	}
	dep, _, pool, err := e.open(ctx, true)
	if err != nil {
		return err
	}
	defer pool.Close()
	changed, remaining, err := db.Rekey(ctx, pool, crypt.New(dep.Encryption.KeyFile))
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(e.stdout, "changed: %d\nremaining: %d\n", changed, remaining)
	return err
}

// adminReset is chitond admin reset: the way back in. The password is all that goes to standard output.
func adminReset(ctx context.Context, e env, args []string) error {
	if _, err := e.parse(flag.NewFlagSet("admin reset", flag.ContinueOnError), args, "admin reset", 0); err != nil {
		return err
	}
	if err := e.as(config.RoleWeb, "admin reset"); err != nil {
		return err
	}
	dep, log, pool, err := e.open(ctx, true)
	if err != nil {
		return err
	}
	defer pool.Close()
	vk, err := queue.NewValkey(dep)
	if err != nil {
		return err
	}
	defer func() { _ = vk.Close() }()
	ids := identity.New(identity.Deps{Pool: pool, Valkey: vk, Crypt: crypt.New(dep.Encryption.KeyFile),
		Role: e.role, Log: log})
	password, err := ids.AdminReset(ctx)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(e.stdout, password)
	return err
}
