package identity

import (
	"context"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/chitonscan/chitonscan/internal/audit"
)

// adminFlag is an administrator flag the provider may give. column is its column in users; the column of that name
// with _oidc says the provider gave it. groups are the values of the groups claim that give it: none when it is not
// configured, and then no claim can.
type adminFlag struct {
	column string
	groups []string
}

// adminFlags are both flags with what the deployment file configures. Only the file does: a setting in the console
// would let an administrator widen who becomes one.
func (s *Service) adminFlags() []adminFlag {
	admin, account := adminFlag{column: "is_admin"}, adminFlag{column: "is_account_admin"}
	if s.oidcOn() && s.dep.OIDC.GroupsClaim != "" {
		admin.groups, account.groups = s.dep.OIDC.AdminGroups, s.dep.OIDC.AccountAdminGroups
	}
	return []adminFlag{admin, account}
}

// applyAdminFlags gives the user each flag that one of their groups at the provider gives, and takes back each that the
// provider gave and no longer does. A flag set by hand stays as it is, whatever the groups. has is as for applyGroups:
// without an answer from the provider nothing changes. The updates name the state they change, so one that changes
// nothing locks no row and writes no audit row.
func (s *Service) applyAdminFlags(ctx context.Context, tx pgx.Tx, userID string, groups []string, has bool) error {
	if !has {
		return nil
	}
	for _, f := range s.adminFlags() {
		if !slices.ContainsFunc(groups, func(g string) bool { return slices.Contains(f.groups, g) }) {
			if err := takeFlag(ctx, tx, userID, f, ""); err != nil {
				return err
			}
			continue
		}
		tag, err := tx.Exec(ctx, `UPDATE users SET `+f.column+` = true, `+f.column+`_oidc = true
			WHERE id = $1 AND NOT `+f.column, userID)
		if err != nil {
			return unavailable(err)
		}
		if tag.RowsAffected() == 0 {
			continue
		}
		if err := auditFlag(ctx, tx, userID, f, true, ""); err != nil {
			return err
		}
	}
	return nil
}

// takeFlag takes the flag back from the user if the provider gave it.
func takeFlag(ctx context.Context, tx pgx.Tx, userID string, f adminFlag, reason string) error {
	tag, err := tx.Exec(ctx, `UPDATE users SET `+f.column+` = false, `+f.column+`_oidc = false
		WHERE id = $1 AND `+f.column+`_oidc`, userID)
	if err != nil || tag.RowsAffected() == 0 {
		return unavailable(err)
	}
	return auditFlag(ctx, tx, userID, f, false, reason)
}

func auditFlag(ctx context.Context, tx pgx.Tx, userID string, f adminFlag, to bool, reason string) error {
	detail := map[string]any{"flag": f.column, "from": !to, "to": to}
	if reason != "" {
		detail["reason"] = reason
	}
	return unavailable(audit.Write(ctx, tx, audit.Entry{ActorName: "oidc", Action: audit.UserRole,
		Target: "user:" + userID, Detail: detail}))
}

// takeUnconfigured takes back, from every user, a flag the provider gave that the deployment no longer lets it give.
// It does not wait for the provider: with OIDC or its groups claim turned off, no refresh would ever take it.
func (s *Service) takeUnconfigured(ctx context.Context) error {
	return classify(pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		for _, f := range s.adminFlags() {
			if len(f.groups) > 0 {
				continue
			}
			ids, err := idsOf(ctx, tx, `UPDATE users SET `+f.column+` = false, `+f.column+`_oidc = false
				WHERE `+f.column+`_oidc RETURNING id::text`)
			if err != nil {
				return err
			}
			for _, id := range ids {
				if err := auditFlag(ctx, tx, id, f, false, "not configured"); err != nil {
					return err
				}
			}
		}
		return nil
	}))
}
