//go:build integration

package audit_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/chitonscan/chitonscan/internal/audit"
	"github.com/chitonscan/chitonscan/internal/db/dbtest"
)

const alice = "00000000-0000-0000-0000-0000000000a1"

func write(t *testing.T, pool *pgxpool.Pool, e audit.Entry) {
	t.Helper()
	if err := pgx.BeginFunc(t.Context(), pool, func(tx pgx.Tx) error { return audit.Write(t.Context(), tx, e) }); err != nil {
		t.Fatal(err)
	}
}

func count(t *testing.T, pool *pgxpool.Pool) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(t.Context(), "SELECT count(*) FROM audit_log").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestSameTransaction(t *testing.T) {
	web := dbtest.Open(t, "chitond_web", dbtest.Migrated(t))
	id := alice
	e := audit.Entry{ActorID: &id, ActorName: "alice", Action: audit.GroupCreate, Target: "group:g1"}

	// A change that rolls back, after its audit row was written, leaves no audit row.
	abandon := errors.New("abandon the change")
	err := pgx.BeginFunc(t.Context(), web, func(tx pgx.Tx) error {
		if _, err := tx.Exec(t.Context(), "INSERT INTO groups (id, name) VALUES ('00000000-0000-0000-0000-0000000000f1', 'g1')"); err != nil {
			return err
		}
		if err := audit.Write(t.Context(), tx, e); err != nil {
			return err
		}
		return abandon
	})
	if !errors.Is(err, abandon) {
		t.Fatalf("the change: %v", err)
	}
	if n := count(t, web); n != 0 {
		t.Errorf("%d audit rows after a rollback", n)
	}

	// One that commits leaves exactly one.
	err = pgx.BeginFunc(t.Context(), web, func(tx pgx.Tx) error {
		if _, err := tx.Exec(t.Context(), "INSERT INTO groups (id, name) VALUES ('00000000-0000-0000-0000-0000000000f1', 'g1')"); err != nil {
			return err
		}
		return audit.Write(t.Context(), tx, e)
	})
	if err != nil {
		t.Fatal(err)
	}
	if n := count(t, web); n != 1 {
		t.Errorf("%d audit rows after a commit", n)
	}
}

func TestList(t *testing.T) {
	web := dbtest.Open(t, "chitond_web", dbtest.Migrated(t))
	id := alice
	ip := netip.MustParseAddr("192.0.2.7")
	write(t, web, audit.Entry{ActorName: "system", Action: audit.UserBootstrap, Target: "user:admin"})
	for i := range 7 {
		write(t, web, audit.Entry{ActorID: &id, ActorName: "alice", Action: audit.SettingSet,
			Target: fmt.Sprintf("setting:s%d", i), Detail: map[string]string{"to": "1h"}, SourceIP: ip})
	}
	write(t, web, audit.Entry{ActorName: "oidc", Action: audit.MembershipSet, Target: "user:bob"})

	all, err := audit.List(t.Context(), web, audit.Query{})
	if err != nil || len(all) != 9 {
		t.Fatalf("List = %d rows, %v", len(all), err)
	}
	if !slices.IsSortedFunc(all, func(a, b audit.Row) int { return int(b.ID - a.ID) }) {
		t.Error("not newest first")
	}
	newest, oldest := all[0], all[8]
	if newest.Action != audit.MembershipSet || newest.ActorID != nil || newest.SourceIP.IsValid() || string(newest.Detail) != "{}" {
		t.Errorf("newest row %+v", newest)
	}
	if oldest.ActorName != "system" || oldest.Target != "user:admin" {
		t.Errorf("oldest row %+v", oldest)
	}
	var detail map[string]string
	r := all[1]
	if r.ActorID == nil || *r.ActorID != alice || r.SourceIP != ip || json.Unmarshal(r.Detail, &detail) != nil || detail["to"] != "1h" {
		t.Errorf("a full row %+v", r)
	}

	pick := func(q audit.Query) []string {
		t.Helper()
		rows, err := audit.List(t.Context(), web, q)
		if err != nil {
			t.Fatal(err)
		}
		var targets []string
		for _, r := range rows {
			targets = append(targets, r.Target)
		}
		return targets
	}
	for name, c := range map[string]struct {
		q    audit.Query
		want []string
	}{
		"actor":  {audit.Query{ActorName: "oidc"}, []string{"user:bob"}},
		"action": {audit.Query{Action: audit.UserBootstrap}, []string{"user:admin"}},
		"target": {audit.Query{Target: "setting:s3"}, []string{"setting:s3"}},
		"limit":  {audit.Query{Action: audit.SettingSet, Limit: 3}, []string{"setting:s6", "setting:s5", "setting:s4"}},
		"before": {audit.Query{Action: audit.SettingSet, Limit: 3, Before: all[3].ID}, []string{"setting:s3", "setting:s2", "setting:s1"}},
		"future": {audit.Query{From: time.Now().Add(time.Hour)}, nil},
		"past":   {audit.Query{To: time.Now().Add(-time.Hour)}, nil},
		"window": {audit.Query{From: time.Now().Add(-time.Hour), To: time.Now().Add(time.Hour), Target: "user:bob"}, []string{"user:bob"}},
	} {
		if got := pick(c.q); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

func TestPurge(t *testing.T) {
	name := dbtest.Migrated(t)
	web := dbtest.Open(t, "chitond_web", name)
	dbtest.AdminExec(t, name, `INSERT INTO audit_log (at, actor_name, action, target) VALUES
		(now() - interval '31 days', 'system', 'setting.set', 'old'),
		(now() - interval '29 days', 'system', 'setting.set', 'recent')`)
	if err := audit.Purge(t.Context(), web); err != nil {
		t.Fatal(err)
	}
	rows, err := audit.List(t.Context(), web, audit.Query{})
	if err != nil || len(rows) != 1 || rows[0].Target != "recent" {
		t.Errorf("after Purge: %+v, %v", rows, err)
	}
}
