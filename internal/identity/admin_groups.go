package identity

import (
	"context"

	"github.com/jackc/pgx/v5"

	"github.com/chitonscan/chitonscan/internal/audit"
)

// CreateGroup makes a group. A retired group's name is not free until the group is deleted.
func (s *Service) CreateGroup(ctx context.Context, by Actor, name string) (id string, err error) {
	if !validName(name) {
		if _, err := s.authorise(ctx, s.pool, by, needAccountAdmin); err != nil {
			return "", classify(err)
		}
		return "", ErrBadName
	}
	err = s.do(ctx, by, needAccountAdmin, func(tx pgx.Tx, w who) error {
		err := tx.QueryRow(ctx, `INSERT INTO groups (id, name) VALUES (gen_random_uuid(), $1) RETURNING id`, name).Scan(&id)
		if uniqueViolation(err) {
			return ErrExists
		}
		if err != nil {
			return err
		}
		return audit.Write(ctx, tx, w.entry(audit.GroupCreate, "group:"+id, map[string]any{"name": name}))
	})
	return id, err
}

// liveGroup locks a group that is not retired, for share: a retirement waits for the action in hand, and one already
// made is ErrNotFound.
func liveGroup(ctx context.Context, tx pgx.Tx, id string, forUpdate bool) (name string, mustAssign bool, err error) {
	lock := " FOR SHARE"
	if forUpdate {
		lock = " FOR UPDATE"
	}
	err = tx.QueryRow(ctx, `SELECT name, members_must_assign FROM groups WHERE id = $1 AND deleted_at IS NULL`+lock, id).
		Scan(&name, &mustAssign)
	if pgNoRows(err) {
		return "", false, ErrNotFound
	}
	return name, mustAssign, err
}

// SetMembersMustAssign sets whether the group's members must name a group when they submit. A change is a
// group.update naming the field; setting the value it has writes nothing.
func (s *Service) SetMembersMustAssign(ctx context.Context, by Actor, groupID string, v bool) error {
	return s.do(ctx, by, needAccountAdmin, func(tx pgx.Tx, w who) error {
		_, cur, err := liveGroup(ctx, tx, groupID, true)
		if err != nil {
			return err
		}
		if cur == v {
			return nil
		}
		if _, err := tx.Exec(ctx, `UPDATE groups SET members_must_assign = $2 WHERE id = $1`, groupID, v); err != nil {
			return err
		}
		return audit.Write(ctx, tx, w.entry(audit.GroupUpdate, "group:"+groupID,
			map[string]any{"field": "members_must_assign", "from": cur, "to": v}))
	})
}

// mappedClaims is the claim values of the OIDC group map that name the group.
func mappedClaims(ctx context.Context, tx pgx.Tx, groupID string) ([]string, error) {
	rows, err := tx.Query(ctx, `SELECT claim_value FROM oidc_group_map WHERE group_id = $1 ORDER BY claim_value`, groupID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// RetireGroup retires a group: its memberships end and its tokens are revoked, each with its own audit row, and it is
// deleted later by the retention task once its last scan record has expired. A group in the OIDC group map is refused,
// naming the mapping.
func (s *Service) RetireGroup(ctx context.Context, by Actor, groupID string) error {
	return s.do(ctx, by, needAccountAdmin, func(tx pgx.Tx, w who) error {
		name, _, err := liveGroup(ctx, tx, groupID, true)
		if err != nil {
			return err
		}
		claims, err := mappedClaims(ctx, tx, groupID)
		if err != nil {
			return err
		}
		if len(claims) > 0 {
			return &MappedError{Claims: claims}
		}
		if _, err := tx.Exec(ctx, `UPDATE groups SET deleted_at = $2 WHERE id = $1`, groupID, s.now()); err != nil {
			return err
		}
		if err := s.removeMemberships(ctx, tx, w, "group_id", groupID, "group retired"); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `UPDATE api_tokens SET revoked_at = $2 WHERE group_id = $1 AND revoked_at IS NULL
			RETURNING ident`, groupID, s.now())
		if err != nil {
			return err
		}
		idents, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		for _, ident := range idents {
			if err := audit.Write(ctx, tx, w.entry(audit.TokenRevoke, "token:"+ident,
				map[string]any{"reason": "group retired"})); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE users SET default_group_id = NULL
			WHERE default_group_id = $1`, groupID); err != nil {
			return err
		}
		return audit.Write(ctx, tx, w.entry(audit.GroupRetire, "group:"+groupID, map[string]any{"name": name}))
	})
}

// SetMembership gives the user a level in the group by hand. It is refused for a group in the OIDC group map, which the
// provider owns.
func (s *Service) SetMembership(ctx context.Context, by Actor, userID, groupID, permission string) error {
	return s.do(ctx, by, needAccountAdmin, func(tx pgx.Tx, w who) error {
		if _, _, err := liveGroup(ctx, tx, groupID, false); err != nil {
			return err
		}
		if err := shareUser(ctx, tx, userID); err != nil {
			return err
		}
		claims, err := mappedClaims(ctx, tx, groupID)
		if err != nil {
			return err
		}
		if len(claims) > 0 {
			return &MappedError{Claims: claims}
		}
		if rank, err := rankByName(ctx, tx, permission); err != nil {
			return err
		} else if rank == 0 {
			return ErrBadLevel
		}
		var was, source string
		err = tx.QueryRow(ctx, `SELECT permission, source FROM memberships WHERE user_id = $1 AND group_id = $2
			FOR UPDATE`, userID, groupID).Scan(&was, &source)
		if err != nil && !pgNoRows(err) {
			return err
		}
		if err == nil && was == permission && source == "local" {
			return nil
		}
		if _, err := tx.Exec(ctx, `INSERT INTO memberships (user_id, group_id, permission, source)
			VALUES ($1, $2, $3, 'local') ON CONFLICT (user_id, group_id)
			DO UPDATE SET permission = EXCLUDED.permission, source = 'local', synced_at = NULL`,
			userID, groupID, permission); err != nil {
			return err
		}
		detail := map[string]any{"group": groupID, "permission": permission}
		if was != "" {
			detail["was"] = map[string]string{"permission": was, "source": source}
		}
		return audit.Write(ctx, tx, w.entry(audit.MembershipSet, "user:"+userID, detail))
	})
}

// shareUser locks the user's row for share, so that a deletion waits for the action in hand.
func shareUser(ctx context.Context, tx pgx.Tx, id string) error {
	var one int
	err := tx.QueryRow(ctx, `SELECT 1 FROM users WHERE id = $1 FOR SHARE`, id).Scan(&one)
	if pgNoRows(err) {
		return ErrNotFound
	}
	return err
}

// RemoveMembership removes a membership that was made by hand. One the provider gave is refused. A local row in a
// mapped group may be removed.
func (s *Service) RemoveMembership(ctx context.Context, by Actor, userID, groupID string) error {
	return s.do(ctx, by, needAccountAdmin, func(tx pgx.Tx, w who) error {
		var permission, source string
		err := tx.QueryRow(ctx, `SELECT permission, source FROM memberships WHERE user_id = $1 AND group_id = $2
			FOR UPDATE`, userID, groupID).Scan(&permission, &source)
		switch {
		case pgNoRows(err):
			return ErrNotFound
		case err != nil:
			return err
		case source == "oidc":
			return ErrProviderOwned
		}
		if _, err := tx.Exec(ctx, `DELETE FROM memberships WHERE user_id = $1 AND group_id = $2`,
			userID, groupID); err != nil {
			return err
		}
		return audit.Write(ctx, tx, w.entry(audit.MembershipRemove, "user:"+userID,
			map[string]any{"group": groupID, "permission": permission}))
	})
}

// SetDefaultGroup sets the group the dashboard preselects for the user, which must be one they belong to; "" clears
// it. It is a preference and is not audited.
func (s *Service) SetDefaultGroup(ctx context.Context, by Actor, userID, groupID string) error {
	return s.do(ctx, by, needAccountAdmin, func(tx pgx.Tx, _ who) error {
		if _, _, err := lockUser(ctx, tx, userID); err != nil {
			return err
		}
		var group any
		if groupID != "" {
			var ok bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM memberships m JOIN groups g ON g.id = m.group_id
				WHERE m.user_id = $1 AND m.group_id = $2 AND g.deleted_at IS NULL)`, userID, groupID).Scan(&ok); err != nil {
				return err
			}
			if !ok {
				return ErrGroupForbidden
			}
			group = groupID
		}
		_, err := tx.Exec(ctx, `UPDATE users SET default_group_id = $2 WHERE id = $1`, userID, group)
		return err
	})
}
