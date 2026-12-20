package mdcompat

import "github.com/chitonscan/chitonscan/internal/queue"

// A result is a MetaDefender result code with the text it is shown with.
type result struct {
	Code int
	Text string
}

// The result codes of MetaDefender Core's documentation that an outcome of ChitonScan maps to.
var (
	noThreat      = result{0, "No Threat Detected"}
	infected      = result{1, "Infected"}
	suspicious    = result{2, "Suspicious"}
	failed        = result{3, "Failed"}
	archiveDepth  = result{9, "Exceeded Archive Depth"}
	notScanned    = result{10, "Not Scanned"}
	encrypted     = result{12, "Encrypted Archive"}
	archiveSize   = result{13, "Exceeded Archive Size"}
	archiveFiles  = result{14, "Exceeded Archive File Number"}
	cancelled     = result{19, "Cancelled"}
	unwanted      = result{22, "Potentially Unwanted"}
	unsupported   = result{23, "Unsupported File Type"}
	extractFailed = result{24, "Extraction Failed"}
	inProgress    = result{255, "In Progress"}
)

// outcomeReason is what a scan ended as: its outcome, its reason, and, for a rejection that exceeds an archive limit,
// which limit.
type outcomeReason struct{ outcome, reason, detail string }

// outcomes is the one table of what each native outcome and reason is as a result code. A test fails if an outcome or
// a reason of queue has no row.
var outcomes = map[outcomeReason]result{
	{queue.OutcomeClean, "", ""}:    noThreat,
	{queue.OutcomeInfected, "", ""}: infected,
	{queue.OutcomePUA, "", ""}:      unwanted,

	{queue.OutcomeRejected, queue.ReasonBombLimit, "depth"}:         archiveDepth,
	{queue.OutcomeRejected, queue.ReasonBombLimit, "size"}:          archiveSize,
	{queue.OutcomeRejected, queue.ReasonBombLimit, "ratio"}:         archiveSize,
	{queue.OutcomeRejected, queue.ReasonBombLimit, "entries"}:       archiveFiles,
	{queue.OutcomeRejected, queue.ReasonBombLimit, "overlap"}:       extractFailed,
	{queue.OutcomeRejected, queue.ReasonBombLimit, "decoder"}:       extractFailed,
	{queue.OutcomeRejected, queue.ReasonBombLimit, ""}:              extractFailed, // a limit that is not named
	{queue.OutcomeRejected, queue.ReasonUnopenable, ""}:             extractFailed,
	{queue.OutcomeRejected, queue.ReasonEncryptedNoPassword, ""}:    encrypted,
	{queue.OutcomeRejected, queue.ReasonEncryptedWrongPassword, ""}: encrypted,
	{queue.OutcomeRejected, queue.ReasonPasswordTimeout, ""}:        encrypted,
	{queue.OutcomeRejected, queue.ReasonUnsupportedFormat, ""}:      unsupported,
	{queue.OutcomeRejected, queue.ReasonTooLarge, ""}:               notScanned,
	{queue.OutcomeRejected, queue.ReasonExecutableTooLarge, ""}:     notScanned,
	{queue.OutcomeRejected, queue.ReasonEngineLimit, ""}:            notScanned,

	{queue.OutcomeFailed, queue.ReasonFetchFailed, ""}:       failed,
	{queue.OutcomeFailed, queue.ReasonPartFailed, ""}:        failed,
	{queue.OutcomeFailed, queue.ReasonFinishFailed, ""}:      failed,
	{queue.OutcomeFailed, queue.ReasonTimeout, ""}:           failed,
	{queue.OutcomeFailed, queue.ReasonQueueTimeout, ""}:      failed,
	{queue.OutcomeFailed, queue.ReasonExpired, ""}:           failed,
	{queue.OutcomeFailed, queue.ReasonPermissionRevoked, ""}: failed,
	{queue.OutcomeFailed, queue.ReasonLost, ""}:              failed,
	{queue.OutcomeFailed, queue.ReasonCancelled, ""}:         cancelled,
}

// resultOf is the result code of a completed scan's outcome. A clean scan flagged caution is Suspicious. A pairing the
// table has no row for is Failed, which a test makes unreachable for every outcome and reason there is.
func resultOf(outcome, reason, detail string, caution bool) result {
	if outcome == queue.OutcomeClean && caution {
		return suspicious
	}
	if outcome == queue.OutcomeClean || outcome == queue.OutcomeInfected || outcome == queue.OutcomePUA {
		reason = ""
	}
	if r, ok := outcomes[outcomeReason{outcome, reason, detail}]; ok {
		return r
	}
	if r, ok := outcomes[outcomeReason{outcome, reason, ""}]; ok && reason != queue.ReasonBombLimit {
		return r
	}
	if outcome == queue.OutcomeRejected && reason == queue.ReasonBombLimit {
		return outcomes[outcomeReason{outcome, reason, ""}]
	}
	return failed
}
