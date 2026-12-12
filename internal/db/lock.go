package db

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// LockConfig is the advisory lock that every change to the application configuration is made under, so that two
// changes cannot pass the rules separately and break one together.
const LockConfig int64 = 0x636869746f6e0002

// TryLock takes the session-level advisory lock key on a connection of its own, if no other pod holds it.
// ok is false if another pod holds it. release unlocks and returns the connection.
func TryLock(ctx context.Context, pool *pgxpool.Pool, key int64) (release func(), ok bool, err error) {
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("db: lock %d: %w", key, err)
	}
	if err := conn.QueryRow(ctx, "SELECT pg_try_advisory_lock($1)", key).Scan(&ok); err != nil {
		conn.Release()
		return nil, false, fmt.Errorf("db: lock %d: %w", key, err)
	}
	if !ok {
		conn.Release()
		return nil, false, nil
	}
	return func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := conn.Exec(ctx, "SELECT pg_advisory_unlock($1)", key); err != nil {
			// Closing the session releases the lock with it.
			_ = conn.Conn().Close(ctx)
		}
		conn.Release()
	}, true, nil
}
