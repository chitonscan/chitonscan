package db

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Recrypter is what Rekey needs from crypt; *crypt.Crypt meets it.
type Recrypter interface {
	Current(stored []byte) (bool, error)
	Decrypt(stored []byte) ([]byte, error)
	Encrypt(plain []byte) ([]byte, error)
}

// encrypted lists each encrypted column with its table's key, cast to text so one loop serves every table.
var encrypted = []struct{ table, key, column string }{
	{"users", "id", "totp_secret"},
	{"oidc_grants", "user_id", "refresh"},
	{"api_tokens", "id", "callback_secret"},
	{"storage_locations", "name", "credentials"},
}

const rekeyBatch = 500

// Rekey encrypts again, with the newest key, every stored credential that is on an older one. Each update compares the
// old value, so a concurrent change is not overwritten. It returns how many values it changed and how many remain on
// an old key; running it again changes nothing. A value that cannot be decrypted stops it, naming the row.
func Rekey(ctx context.Context, pool *pgxpool.Pool, c Recrypter) (changed, remaining int, err error) {
	for _, col := range encrypted {
		n, err := rekeyColumn(ctx, pool, c, col.table, col.key, col.column)
		changed += n
		if err != nil {
			return changed, 0, err
		}
	}
	for _, col := range encrypted {
		n, err := countOld(ctx, pool, c, col.table, col.key, col.column)
		if err != nil {
			return changed, 0, err
		}
		remaining += n
	}
	return changed, remaining, nil
}

type storedValue struct {
	Key   string
	Value []byte
}

// batches calls fn for each batch of a column's non-NULL values, in key order.
func batches(ctx context.Context, pool *pgxpool.Pool, table, key, column string, fn func([]storedValue) error) error {
	q := fmt.Sprintf(
		"SELECT %[2]s::text, %[3]s FROM %[1]s WHERE %[3]s IS NOT NULL AND %[2]s::text > $1 ORDER BY %[2]s::text LIMIT %[4]d",
		table,
		key,
		column,
		rekeyBatch,
	)
	after := ""
	for {
		rows, err := pool.Query(ctx, q, after)
		if err != nil {
			return fmt.Errorf("db: rekey %s.%s: %w", table, column, err)
		}
		batch, err := pgx.CollectRows(rows, pgx.RowToStructByPos[storedValue])
		if err != nil {
			return fmt.Errorf("db: rekey %s.%s: %w", table, column, err)
		}
		if len(batch) == 0 {
			return nil
		}
		if err := fn(batch); err != nil {
			return err
		}
		after = batch[len(batch)-1].Key
	}
}

func rekeyColumn(ctx context.Context, pool *pgxpool.Pool, c Recrypter, table, key, column string) (int, error) {
	update := fmt.Sprintf("UPDATE %[1]s SET %[3]s = $1 WHERE %[2]s::text = $2 AND %[3]s = $3", table, key, column)
	changed := 0
	err := batches(ctx, pool, table, key, column, func(batch []storedValue) error {
		for _, v := range batch {
			current, err := c.Current(v.Value)
			if err != nil {
				return fmt.Errorf("db: rekey %s.%s, row %s: %w", table, column, v.Key, err)
			}
			if current {
				continue
			}
			plain, err := c.Decrypt(v.Value)
			if err != nil {
				return fmt.Errorf("db: rekey %s.%s, row %s: %w", table, column, v.Key, err)
			}
			fresh, err := c.Encrypt(plain)
			if err != nil {
				return fmt.Errorf("db: rekey %s.%s: %w", table, column, err)
			}
			tag, err := pool.Exec(ctx, update, fresh, v.Key, v.Value)
			if err != nil {
				return fmt.Errorf("db: rekey %s.%s, row %s: %w", table, column, v.Key, err)
			}
			changed += int(tag.RowsAffected()) // 0 when it changed meanwhile: the new value is someone else's
		}
		return nil
	})
	return changed, err
}

func countOld(ctx context.Context, pool *pgxpool.Pool, c Recrypter, table, key, column string) (int, error) {
	old := 0
	err := batches(ctx, pool, table, key, column, func(batch []storedValue) error {
		for _, v := range batch {
			current, err := c.Current(v.Value)
			if err != nil {
				return fmt.Errorf("db: rekey %s.%s, row %s: %w", table, column, v.Key, err)
			}
			if !current {
				old++
			}
		}
		return nil
	})
	return old, err
}
