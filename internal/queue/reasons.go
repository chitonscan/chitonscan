package queue

// The reason codes of a rejected or failed scan (system design: Scan outcomes). The API's schemas list the same, and a
// test fails if they differ.
const (
	ReasonBombLimit              = "bomb_limit"
	ReasonUnopenable             = "unopenable"
	ReasonUnsupportedFormat      = "unsupported_format"
	ReasonEncryptedNoPassword    = "encrypted_no_password"
	ReasonEncryptedWrongPassword = "encrypted_wrong_password"
	ReasonPasswordTimeout        = "password_timeout"
	ReasonTooLarge               = "too_large"
	ReasonExecutableTooLarge     = "executable_too_large"
	ReasonEngineLimit            = "engine_limit"
	ReasonFetchFailed            = "fetch_failed"
	ReasonPartFailed             = "part_failed"
	ReasonFinishFailed           = "finish_failed"
	ReasonTimeout                = "timeout"
	ReasonQueueTimeout           = "queue_timeout"
	ReasonExpired                = "expired"
	ReasonCancelled              = "cancelled"
	ReasonPermissionRevoked      = "permission_revoked"
	ReasonLost                   = "lost"
)

// Outcomes are every outcome, and Reasons every reason.
var (
	Outcomes = []string{OutcomeClean, OutcomeInfected, OutcomePUA, OutcomeRejected, OutcomeFailed}
	Reasons  = []string{
		ReasonBombLimit,
		ReasonUnopenable,
		ReasonUnsupportedFormat,
		ReasonEncryptedNoPassword,
		ReasonEncryptedWrongPassword,
		ReasonPasswordTimeout,
		ReasonTooLarge,
		ReasonExecutableTooLarge,
		ReasonEngineLimit,
		ReasonFetchFailed,
		ReasonPartFailed,
		ReasonFinishFailed,
		ReasonTimeout,
		ReasonQueueTimeout,
		ReasonExpired,
		ReasonCancelled,
		ReasonPermissionRevoked,
		ReasonLost,
	}
)
