package db

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/chitonscan/chitonscan/internal/blocklist"
)

// ReadBlocklist reads the lists and their version in one REPEATABLE READ READ ONLY transaction, so that a version is
// never seen without its entries.
func ReadBlocklist(ctx context.Context, pool *pgxpool.Pool) (*blocklist.Set, error) {
	var version int64
	var entries []blocklist.Entry
	err := pgx.BeginTxFunc(
		ctx,
		pool,
		pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly},
		func(tx pgx.Tx) error {
			if err := tx.QueryRow(ctx, "SELECT version FROM hash_blocklist_version").Scan(&version); err != nil {
				return fmt.Errorf("hash_blocklist_version: %w", err)
			}
			rows, err := tx.Query(ctx, "SELECT list, sha256, coalesce(size, -1) FROM hash_blocklist")
			if err != nil {
				return fmt.Errorf("hash_blocklist: %w", err)
			}
			entries, err = pgx.CollectRows(rows, pgx.RowToStructByPos[blocklist.Entry])
			if err != nil {
				return fmt.Errorf("hash_blocklist: %w", err)
			}
			return nil
		},
	)
	if err != nil {
		return nil, fmt.Errorf("db: reading the blocklists: %w", err)
	}
	return blocklist.NewSet(version, entries), nil
}
