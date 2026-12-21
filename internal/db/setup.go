package db

import (
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"

	"github.com/jackc/pgx/v5"
)

// scramIterations is the iteration count PostgreSQL uses by default (scram_iterations).
const scramIterations = 4096

// SetupRole is a login role of the deployment, and the password it logs in with.
type SetupRole struct{ Name, Password string }

// ScramVerifier is the SCRAM-SHA-256 verifier of password, in the form PostgreSQL stores and libpq's
// PQencryptPasswordConn makes: SCRAM-SHA-256$<iterations>:<salt>$<StoredKey>:<ServerKey>. PostgreSQL stores a password
// given in this form as it is, so the password itself need never reach it. The password must already be what SASLprep
// leaves unchanged, which printable ASCII is.
func ScramVerifier(password string, salt []byte, iterations int) (string, error) {
	salted, err := pbkdf2.Key(sha256.New, password, salt, iterations, sha256.Size)
	if err != nil {
		return "", err
	}
	mac := func(key []byte, msg string) []byte {
		h := hmac.New(sha256.New, key)
		h.Write([]byte(msg))
		return h.Sum(nil)
	}
	clientKey := mac(salted, "Client Key")
	stored := sha256.Sum256(clientKey)
	serverKey := mac(salted, "Server Key")
	b64 := base64.StdEncoding.EncodeToString
	return "SCRAM-SHA-256$" + strconv.Itoa(iterations) + ":" + b64(salt) + "$" + b64(stored[:]) + ":" + b64(serverKey), nil
}

// roleStatement is the statement for one role, which PostgreSQL formats: it quotes the name as an identifier and the
// verifier as a literal, so no SQL is assembled from either here.
const roleStatement = `SELECT format(CASE WHEN EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1::text)
	THEN 'ALTER ROLE %I LOGIN PASSWORD %L' ELSE 'CREATE ROLE %I LOGIN PASSWORD %L' END, $1::text, $2::text)`

// Setup connects with cfg, which holds an administrative user's credentials, and creates the login roles that are
// missing and sets the password of those that exist, then creates the database with owner as its owner or makes owner
// its owner. Each password is sent as a SCRAM-SHA-256 verifier, never as itself. It is idempotent. report is told what
// it did, in words that name no password.
func Setup(ctx context.Context, cfg *pgx.ConnConfig, roles []SetupRole, database, owner string,
	report func(string)) error {
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return fmt.Errorf("db: connecting as the administrator: %w", errors.Unwrap(err))
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	for _, r := range roles {
		salt := make([]byte, 16)
		if _, err := rand.Read(salt); err != nil {
			return err
		}
		verifier, err := ScramVerifier(r.Password, salt, scramIterations)
		if err != nil {
			return err
		}
		var exists bool
		err = conn.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1::text)", r.Name).Scan(&exists)
		if err != nil {
			return fmt.Errorf("db: looking for role %s: %w", r.Name, err)
		}
		var stmt string
		if err := conn.QueryRow(ctx, roleStatement, r.Name, verifier).Scan(&stmt); err != nil {
			return fmt.Errorf("db: formatting the statement for role %s: %w", r.Name, err)
		}
		if _, err := conn.Exec(ctx, stmt); err != nil {
			return fmt.Errorf("db: setting up role %s: %w", r.Name, err)
		}
		report(map[bool]string{false: "created role ", true: "updated role "}[exists] + r.Name)
	}
	var exists bool
	err = conn.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1::text)", database).Scan(&exists)
	if err != nil {
		return fmt.Errorf("db: looking for database %s: %w", database, err)
	}
	verb := "ALTER DATABASE %I OWNER TO %I"
	if !exists {
		verb = "CREATE DATABASE %I OWNER %I"
	}
	var stmt string
	err = conn.QueryRow(ctx, "SELECT format($3::text, $1::text, $2::text)", database, owner, verb).Scan(&stmt)
	if err != nil {
		return fmt.Errorf("db: formatting the statement for database %s: %w", database, err)
	}
	if _, err := conn.Exec(ctx, stmt); err != nil {
		return fmt.Errorf("db: setting up database %s: %w", database, err)
	}
	report(map[bool]string{false: "created database ", true: "updated database "}[exists] + database)
	return nil
}
