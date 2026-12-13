package db

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/chitonscan/chitonscan/internal/config"
)

// ConfigSource reads a role's application configuration; it meets config.Source.
type ConfigSource struct{ pool *pgxpool.Pool }

// NewConfigSource returns a ConfigSource on pool.
func NewConfigSource(pool *pgxpool.Pool) ConfigSource { return ConfigSource{pool: pool} }

// Load reads what role may read, in one REPEATABLE READ READ ONLY transaction, so everything comes from one moment.
func (s ConfigSource) Load(ctx context.Context, role config.Role) (config.Raw, error) {
	var raw config.Raw
	err := pgx.BeginTxFunc(
		ctx,
		s.pool,
		pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly},
		func(tx pgx.Tx) (err error) {
			raw, err = ReadConfig(ctx, tx, role)
			return err
		},
	)
	if err != nil {
		return config.Raw{}, fmt.Errorf("db: loading the configuration: %w", err)
	}
	return raw, nil
}

// ReadConfig reads what role may read, in the caller's transaction.
func ReadConfig(ctx context.Context, tx pgx.Tx, role config.Role) (config.Raw, error) {
	var raw config.Raw
	err := func() error {
		var settings []byte
		if err := tx.QueryRow(ctx, "SELECT coalesce(jsonb_object_agg(key, value), '{}') FROM settings").
			Scan(&settings); err != nil {
			return fmt.Errorf("settings: %w", err)
		}
		raw.Settings = json.RawMessage(settings)

		q := "SELECT name, config, credentials FROM storage_locations"
		if role == config.RoleIngress {
			q = "SELECT name, config, NULL::bytea FROM storage_locations"
		}
		rows, err := tx.Query(ctx, q)
		if err != nil {
			return fmt.Errorf("storage_locations: %w", err)
		}
		raw.Locations = map[string]config.RawLocation{}
		var name string
		var loc config.RawLocation
		if _, err := pgx.ForEachRow(rows, []any{&name, &loc.Config, &loc.Credentials}, func() error {
			raw.Locations[name] = config.RawLocation{Config: loc.Config, Credentials: loc.Credentials}
			return nil
		}); err != nil {
			return fmt.Errorf("storage_locations: %w", err)
		}

		if role == config.RoleWorker || role == config.RoleWeb {
			if err := tx.QueryRow(ctx, "SELECT version FROM hash_blocklist_version").Scan(&raw.BlocklistVersion); err != nil {
				return fmt.Errorf("hash_blocklist_version: %w", err)
			}
		}
		if role == config.RoleWeb {
			rows, err := tx.Query(
				ctx,
				"SELECT claim_value, group_id::text, permission FROM oidc_group_map ORDER BY claim_value, group_id",
			)
			if err != nil {
				return fmt.Errorf("oidc_group_map: %w", err)
			}
			raw.GroupMap, err = pgx.CollectRows(rows, pgx.RowToStructByPos[config.GroupMapping])
			if err != nil {
				return fmt.Errorf("oidc_group_map: %w", err)
			}
		}
		return nil
	}()
	return raw, err
}

// ConfigNotifier reports chitond_config notifications; it meets config.Notifier. It keeps one connection of its own,
// made directly to PostgreSQL rather than from the pool.
type ConfigNotifier struct {
	urlFile string
	log     *slog.Logger
	conn    *pgx.Conn
}

// NewConfigNotifier returns a ConfigNotifier that connects with the connection string in urlFile.
func NewConfigNotifier(urlFile string, log *slog.Logger) *ConfigNotifier {
	return &ConfigNotifier{urlFile: urlFile, log: log}
}

const (
	backoffFirst = time.Second
	backoffMax   = 30 * time.Second
)

// Next returns when a notification arrives, or when the connection has just been (re)made, since notifications may
// have been missed while it was not listening. It returns an error only when ctx ends. It is called from one
// goroutine at a time.
func (n *ConfigNotifier) Next(ctx context.Context) error {
	if n.conn != nil {
		_, err := n.conn.WaitForNotification(ctx)
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		n.log.Warn("lost the connection listening for configuration changes; reconnecting", "err", err)
		n.close()
	}
	wait, logged := backoffFirst, false
	for {
		err := n.listen(ctx)
		if err == nil {
			if logged {
				n.log.Info("listening for configuration changes again")
			}
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !logged {
			n.log.Warn("cannot listen for configuration changes; retrying", "err", err)
			logged = true
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
		wait = min(2*wait, backoffMax)
	}
}

// listen connects and runs LISTEN chitond_config.
func (n *ConfigNotifier) listen(ctx context.Context) error {
	cc, err := connConfig(n.urlFile)
	if err != nil {
		return err
	}
	conn, err := pgx.ConnectConfig(ctx, cc)
	if err != nil {
		return fmt.Errorf("db: connecting: %w", err)
	}
	if _, err := conn.Exec(ctx, "LISTEN chitond_config"); err != nil {
		_ = conn.Close(context.WithoutCancel(ctx))
		return fmt.Errorf("db: LISTEN: %w", err)
	}
	n.conn = conn
	return nil
}

func (n *ConfigNotifier) close() {
	if n.conn != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = n.conn.Close(ctx)
		n.conn = nil
	}
}

// Close closes the listening connection.
func (n *ConfigNotifier) Close() { n.close() }
