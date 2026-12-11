package records

import (
	"testing"
)

// These need no database: each call is refused before it reaches the pool.

func TestInsertNeedsReceivedAt(t *testing.T) {
	err := New(nil).Insert(t.Context(), &Scan{ID: "0198f2c5-0000-7000-8000-000000000001", Via: "api", Submitter: "x"})
	if err == nil {
		t.Error("Insert with no ReceivedAt succeeded")
	}
}

func TestListRefusals(t *testing.T) {
	s := New(nil)
	if _, err := s.List(t.Context(), ListQuery{UserID: "u"}); err == nil {
		t.Error("List with no Limit succeeded")
	}
	// A group that is not one of the caller's gives nothing, without asking the database.
	got, err := s.List(t.Context(), ListQuery{UserID: "u", GroupIDs: []string{"g1"}, Group: "g2", Limit: 10})
	if err != nil || len(got) != 0 {
		t.Errorf("List with a group the caller may not view: %v, %v", got, err)
	}
}

func TestSetCallbackStates(t *testing.T) {
	if err := New(nil).SetCallback(t.Context(), "0198f2c5-0000-7000-8000-000000000001", "delivred", nil); err == nil {
		t.Error("SetCallback accepted an unknown state")
	}
}
