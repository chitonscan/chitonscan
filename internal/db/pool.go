// Package db is the service's PostgreSQL: connections, migrations, loading and watching the configuration, advisory
// locks and re-encrypting stored credentials. Other modules write their own queries against the pool.
package db

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/chitonscan/chitonscan/internal/obs"
)

// Open returns a pool for the connection string in urlFile. Every new connection reads the file again, so a changed
// Secret applies to it.
func Open(ctx context.Context, urlFile string) (*pgxpool.Pool, error) {
	s, err := readURL(urlFile)
	if err != nil {
		return nil, err
	}
	cfg, err := pgxpool.ParseConfig(s)
	if err != nil {
		return nil, errBadURL
	}
	cfg.BeforeConnect = func(ctx context.Context, cc *pgx.ConnConfig) error {
		fresh, err := connConfig(urlFile)
		if err != nil {
			return err
		}
		cc.Host, cc.Port, cc.Database = fresh.Host, fresh.Port, fresh.Database
		cc.User, cc.Password = fresh.User, fresh.Password
		return nil
	}
	cfg.ConnConfig.Tracer = observe{}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("db: opening the pool: %w", err)
	}
	return pool, nil
}

// observe reports every connection and query to obs.Observe.
type observe struct{}

func (observe) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	return ctx
}

func (observe) TraceQueryEnd(_ context.Context, _ *pgx.Conn, d pgx.TraceQueryEndData) {
	obs.Observe("postgres", d.Err)
}

func (observe) TraceConnectStart(ctx context.Context, _ pgx.TraceConnectStartData) context.Context {
	return ctx
}

func (observe) TraceConnectEnd(_ context.Context, d pgx.TraceConnectEndData) {
	obs.Observe("postgres", d.Err)
}

// connConfig reads and parses the connection string in urlFile.
func connConfig(urlFile string) (*pgx.ConnConfig, error) {
	s, err := readURL(urlFile)
	if err != nil {
		return nil, err
	}
	cc, err := pgx.ParseConfig(s)
	if err != nil {
		return nil, errBadURL
	}
	return cc, nil
}

func readURL(urlFile string) (string, error) {
	b, err := os.ReadFile(urlFile) //nolint:gosec // database.url_file, from the deployment file
	if err != nil {
		return "", fmt.Errorf("db: reading database.url_file: %w", err)
	}
	return strings.TrimSpace(string(b)), nil
}

// errBadURL replaces pgx's parse error, which quotes the connection string with its password redacted only on a best
// effort basis.
var errBadURL = errors.New("db: the connection string in database.url_file does not parse")
