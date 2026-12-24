package db

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"syscall"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestUnavailable(t *testing.T) {
	refused := &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"refused", fmt.Errorf("x: %w", refused), true},
		{"bare refused", syscall.ECONNREFUSED, true},
		{"timeout", os.ErrDeadlineExceeded, true},
		{"connection failure class", &pgconn.PgError{Code: "08006"}, true},
		{"admin shutdown", &pgconn.PgError{Code: "57P01"}, true},
		{"unique violation", &pgconn.PgError{Code: "23505"}, false},
		{"permission denied", &pgconn.PgError{Code: "42501"}, false},
		{"no rows", errors.New("no rows in result set"), false},
		{"eof", io.EOF, false},
		{"cancelled", context.Canceled, false},
	}
	for _, c := range cases {
		if got := Unavailable(c.err); got != c.want {
			t.Errorf("%s: Unavailable = %v", c.name, got)
		}
	}
}

func TestNewestMigration(t *testing.T) {
	if got := newestMigration(); got != 10 {
		t.Errorf("newest migration %d, want 10", got)
	}
}
