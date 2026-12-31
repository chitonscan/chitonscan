package audit

import (
	"slices"
	"strings"
	"testing"
)

// designActions is the list in the system design's Audit log section (system/identity.md), in its order.
var designActions = []string{"token.create", "token.revoke", "user.create", "user.disable", "user.enable",
	"user.delete", "user.role", "membership.set", "membership.remove", "group.create", "group.update", "group.retire",
	"user.password_reset", "user.mfa_reset", "session.revoke_all", "user.bootstrap", "setting.set", "storage.set",
	"storage.remove", "oidc_map.set", "blocklist.set", "scan.cancel", "scan.release", "scan.discard",
	"scan.correct", "scan.delete"}

func TestActions(t *testing.T) {
	if !slices.Equal(Actions, designActions) {
		t.Errorf("Actions %v\nwant the system design's %v", Actions, designActions)
	}
}

func TestWriteRefuses(t *testing.T) {
	id := "00000000-0000-0000-0000-000000000001"
	for name, e := range map[string]Entry{
		"unknown action":        {ActorID: &id, ActorName: "alice", Action: "token.creat", Target: "token:x"},
		"no target":             {ActorID: &id, ActorName: "alice", Action: TokenCreate},
		"no actor, not system":  {ActorName: "alice", Action: TokenCreate, Target: "token:x"},
		"actor id without name": {ActorID: &id, Action: TokenCreate, Target: "token:x"},
		"detail not JSON":       {ActorName: "system", Action: UserBootstrap, Target: "user:x", Detail: make(chan int)},
	} {
		// Refused before the transaction is used, so none is needed.
		if err := Write(t.Context(), nil, e); err == nil || !strings.HasPrefix(err.Error(), "audit: ") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
