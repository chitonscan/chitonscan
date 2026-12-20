package mdcompat

import (
	"slices"
	"testing"

	"github.com/chitonscan/chitonscan/internal/queue"
)

// Mapping: every native outcome and every native reason has a row of the table, and the table has no row for one that
// is not native.
func TestEveryOutcomeAndReasonHasARow(t *testing.T) {
	outs, reasons := map[string]bool{}, map[string]bool{}
	for k := range outcomes {
		outs[k.outcome] = true
		if k.reason != "" {
			reasons[k.reason] = true
		}
		if !slices.Contains(queue.Outcomes, k.outcome) {
			t.Errorf("the row %+v has an outcome that does not exist", k)
		}
		if k.reason != "" && !slices.Contains(queue.Reasons, k.reason) {
			t.Errorf("the row %+v has a reason that does not exist", k)
		}
	}
	for _, o := range queue.Outcomes {
		if !outs[o] {
			t.Errorf("outcome %s has no row", o)
		}
	}
	for _, r := range queue.Reasons {
		if !reasons[r] {
			t.Errorf("reason %s has no row", r)
		}
	}
}

// Every row says what the system design's table says, and a bomb is told by its limit.
func TestMapping(t *testing.T) {
	for _, tc := range []struct {
		outcome, reason, detail string
		caution                 bool
		code                    int
		text                    string
	}{
		{queue.OutcomeClean, "", "", false, 0, "No Threat Detected"},
		{queue.OutcomeClean, "", "", true, 2, "Suspicious"},
		{queue.OutcomeInfected, "", "", false, 1, "Infected"},
		{queue.OutcomePUA, "", "", false, 22, "Potentially Unwanted"},
		{queue.OutcomeFailed, queue.ReasonFetchFailed, "", false, 3, "Failed"},
		{queue.OutcomeFailed, queue.ReasonPartFailed, "", false, 3, "Failed"},
		{queue.OutcomeFailed, queue.ReasonFinishFailed, "", false, 3, "Failed"},
		{queue.OutcomeFailed, queue.ReasonTimeout, "", false, 3, "Failed"},
		{queue.OutcomeFailed, queue.ReasonQueueTimeout, "", false, 3, "Failed"},
		{queue.OutcomeFailed, queue.ReasonExpired, "", false, 3, "Failed"},
		{queue.OutcomeFailed, queue.ReasonPermissionRevoked, "", false, 3, "Failed"},
		{queue.OutcomeFailed, queue.ReasonLost, "", false, 3, "Failed"},
		{queue.OutcomeFailed, queue.ReasonCancelled, "", false, 19, "Cancelled"},
		{queue.OutcomeRejected, queue.ReasonBombLimit, "depth", false, 9, "Exceeded Archive Depth"},
		{queue.OutcomeRejected, queue.ReasonBombLimit, "size", false, 13, "Exceeded Archive Size"},
		{queue.OutcomeRejected, queue.ReasonBombLimit, "ratio", false, 13, "Exceeded Archive Size"},
		{queue.OutcomeRejected, queue.ReasonBombLimit, "entries", false, 14, "Exceeded Archive File Number"},
		{queue.OutcomeRejected, queue.ReasonBombLimit, "overlap", false, 24, "Extraction Failed"},
		{queue.OutcomeRejected, queue.ReasonBombLimit, "decoder", false, 24, "Extraction Failed"},
		{queue.OutcomeRejected, queue.ReasonBombLimit, "", false, 24, "Extraction Failed"},
		{queue.OutcomeRejected, queue.ReasonBombLimit, "something new", false, 24, "Extraction Failed"},
		{queue.OutcomeRejected, queue.ReasonUnopenable, "", false, 24, "Extraction Failed"},
		{queue.OutcomeRejected, queue.ReasonEncryptedNoPassword, "", false, 12, "Encrypted Archive"},
		{queue.OutcomeRejected, queue.ReasonEncryptedWrongPassword, "", false, 12, "Encrypted Archive"},
		{queue.OutcomeRejected, queue.ReasonPasswordTimeout, "", false, 12, "Encrypted Archive"},
		{queue.OutcomeRejected, queue.ReasonUnsupportedFormat, "", false, 23, "Unsupported File Type"},
		{queue.OutcomeRejected, queue.ReasonTooLarge, "", false, 10, "Not Scanned"},
		{queue.OutcomeRejected, queue.ReasonExecutableTooLarge, "", false, 10, "Not Scanned"},
		{queue.OutcomeRejected, queue.ReasonEngineLimit, "", false, 10, "Not Scanned"},
	} {
		got := resultOf(tc.outcome, tc.reason, tc.detail, tc.caution)
		if got.Code != tc.code || got.Text != tc.text {
			t.Errorf("%s %s %q caution=%v: %d %q, want %d %q", tc.outcome, tc.reason, tc.detail, tc.caution,
				got.Code, got.Text, tc.code, tc.text)
		}
	}
	// What no row covers is Failed, not a code of another meaning.
	if got := resultOf("surprise", "x", "", false); got != failed {
		t.Errorf("an outcome with no row is %v", got)
	}
}
