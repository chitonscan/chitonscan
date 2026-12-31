// Package problem is the refusal every HTTP role answers with (system design: Request responses): the table of codes,
// and the one writer that frontdoor and web share. It imports no other module of the service.
package problem

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"time"
)

// The codes. The schemas and both OpenAPI files list the same, and tests fail if they differ.
//
//nolint:gosec // G101: these name what was wrong with a credential, and hold none
const (
	MissingCredentials     = "missing_credentials"
	InvalidCredentials     = "invalid_credentials"
	MFARequired            = "mfa_required"
	GroupForbidden         = "group_forbidden"
	PermissionInsufficient = "permission_insufficient"
	PasswordChangeRequired = "password_change_required"
	StorageNotOffered      = "storage_not_offered"
	CSRF                   = "csrf"
	InvalidJSON            = "invalid_json"
	Schema                 = "schema"
	BadAddress             = "bad_address"
	HostNotAllowed         = "host_not_allowed"
	BadExpiry              = "bad_expiry"
	Expired                = "expired"
	GroupRequired          = "group_required"
	StorageRequired        = "storage_required"
	NotFound               = "not_found"
	UploadTimeout          = "upload_timeout"
	TooLarge               = "too_large"
	UnsupportedMediaType   = "unsupported_media_type"
	AlreadyCompleted       = "already_completed"
	NotAwaitingPassword    = "not_awaiting_password"
	NotHeld                = "not_held"
	PlacementPending       = "placement_pending"
	NotCompleted           = "not_completed"
	NotPlaced              = "not_placed"
	TargetExists           = "target_exists"
	OwnerShare             = "owner_share"
	QueueFull              = "queue_full"
	Uploads                = "uploads"
	DependencyUnavailable  = "dependency_unavailable"
	InProgress             = "in_progress"
	Internal               = "internal_error"

	// The UI API's own.
	TooManyAttempts  = "too_many_attempts"
	InvalidConfig    = "invalid_config"
	BadName          = "bad_name"
	BadLevel         = "bad_level"
	BadPassword      = "bad_password"
	Exists           = "exists"
	Mapped           = "mapped"
	ProviderOwned    = "provider_owned"
	NotLocal         = "not_local"
	LocalAccountsOff = "local_accounts_off"
	MFAEnforced      = "mfa_enforced"
)

// category is what a code's status, type and title say of it.
type category struct {
	status      int
	slug, title string
}

func unauthorised(status int) category { return category{status, "unauthorised", "Unauthorised"} }
func invalid(status int) category      { return category{status, "invalid", "Invalid request"} }
func overCapacity(status int) category { return category{status, "over-capacity", "Over capacity"} }

var unavailable = category{http.StatusServiceUnavailable, "unavailable", "Unavailable"}

var codes = map[string]category{
	MissingCredentials:     unauthorised(http.StatusUnauthorized),
	InvalidCredentials:     unauthorised(http.StatusUnauthorized),
	MFARequired:            unauthorised(http.StatusUnauthorized),
	GroupForbidden:         unauthorised(http.StatusForbidden),
	PermissionInsufficient: unauthorised(http.StatusForbidden),
	PasswordChangeRequired: unauthorised(http.StatusForbidden),
	StorageNotOffered:      unauthorised(http.StatusForbidden),
	CSRF:                   unauthorised(http.StatusForbidden),
	InvalidJSON:            invalid(http.StatusBadRequest),
	Schema:                 invalid(http.StatusBadRequest),
	BadAddress:             invalid(http.StatusBadRequest),
	HostNotAllowed:         invalid(http.StatusBadRequest),
	BadExpiry:              invalid(http.StatusBadRequest),
	Expired:                invalid(http.StatusBadRequest),
	GroupRequired:          invalid(http.StatusBadRequest),
	StorageRequired:        invalid(http.StatusBadRequest),
	NotFound:               {http.StatusNotFound, "not-found", "Not found"},
	UploadTimeout:          invalid(http.StatusRequestTimeout),
	TooLarge:               invalid(http.StatusRequestEntityTooLarge),
	UnsupportedMediaType:   invalid(http.StatusUnsupportedMediaType),
	AlreadyCompleted:       invalid(http.StatusConflict),
	NotAwaitingPassword:    invalid(http.StatusConflict),
	NotHeld:                invalid(http.StatusConflict),
	PlacementPending:       invalid(http.StatusConflict),
	NotCompleted:           invalid(http.StatusConflict),
	NotPlaced:              invalid(http.StatusConflict),
	TargetExists:           invalid(http.StatusConflict),
	OwnerShare:             overCapacity(http.StatusTooManyRequests),
	QueueFull:              overCapacity(http.StatusServiceUnavailable),
	Uploads:                overCapacity(http.StatusServiceUnavailable),
	DependencyUnavailable:  unavailable,
	InProgress:             unavailable,
	Internal:               {http.StatusInternalServerError, "internal", "Internal error"},
	TooManyAttempts:        unauthorised(http.StatusTooManyRequests),
	InvalidConfig:          invalid(http.StatusUnprocessableEntity),
	BadName:                invalid(http.StatusBadRequest),
	BadLevel:               invalid(http.StatusBadRequest),
	BadPassword:            invalid(http.StatusBadRequest),
	Exists:                 invalid(http.StatusConflict),
	Mapped:                 invalid(http.StatusConflict),
	ProviderOwned:          invalid(http.StatusConflict),
	NotLocal:               invalid(http.StatusConflict),
	LocalAccountsOff:       invalid(http.StatusConflict),
	MFAEnforced:            invalid(http.StatusConflict),
}

// Codes lists every code, sorted.
func Codes() []string {
	var out []string
	for c := range codes {
		out = append(out, c)
	}
	slices.Sort(out)
	return out
}

// Status is the HTTP status of a code, or 0 for one that does not exist.
func Status(code string) int { return codes[code].status }

// The dependencies a dependency_unavailable problem names.
const (
	DepS3       = "s3"
	DepDatabase = "database"
	DepValkey   = "valkey"
)

// Violation is a broken rule of a configuration change.
type Violation struct {
	Rule    string `json:"rule"`
	Message string `json:"message"`
}

// Error is a request's refusal. Err, which is logged and never sent, is why.
type Error struct {
	Code       string
	Detail     string
	Violations []Violation
	Err        error
}

func (p *Error) Error() string {
	if p.Err != nil {
		return p.Code + ": " + p.Err.Error()
	}
	return p.Code
}

func (p *Error) Unwrap() error { return p.Err }

// New is a refusal with a code.
func New(code string) error { return &Error{Code: code} }

// With is a refusal with a code and what it names.
func With(code, detail string) error { return &Error{Code: code, Detail: detail} }

// Wrap is a refusal whose cause is logged and not sent.
func Wrap(code string, err error) error { return &Error{Code: code, Err: err} }

// Down is a dependency that failed.
func Down(dependency string, err error) error {
	return &Error{Code: DependencyUnavailable, Detail: dependency, Err: err}
}

// Invalid is invalid_config with the rules it breaks.
func Invalid(v []Violation) error { return &Error{Code: InvalidConfig, Violations: v} }

// body is the body of a refusal (schemas/problem.schema.json).
type body struct {
	Type       string      `json:"type"`
	Title      string      `json:"title"`
	Status     int         `json:"status"`
	Code       string      `json:"code"`
	Detail     string      `json:"detail,omitempty"`
	Violations []Violation `json:"violations,omitempty"`
	RetryAfter int         `json:"retryAfter,omitempty"`
}

// Classified is what an error is as a refusal: the one place that decides its code, status and Retry-After, so that
// every dialect that writes a refusal agrees on them.
type Classified struct {
	Code, Detail string
	Status       int
	// Retry is whether the refusal may work later, and RetryAfter, in seconds, when to try.
	Retry      bool
	RetryAfter int
	Violations []Violation

	slug, title string
}

// Classify says what err is as a refusal: its own problem, or internal_error for an error that is not one. A refusal
// that may work later carries retryAfter.
func Classify(err error, retryAfter time.Duration) Classified {
	var p *Error
	if !errors.As(err, &p) {
		p = &Error{Code: Internal, Err: err}
	}
	c, ok := codes[p.Code]
	if !ok {
		p = &Error{Code: Internal, Err: err}
		c = codes[Internal]
	}
	out := Classified{Code: p.Code, Detail: p.Detail, Status: c.status, slug: c.slug, title: c.title}
	if p.Code == InvalidConfig {
		out.Violations = p.Violations
	}
	// What is over capacity or unavailable may work later, and so may a sign-in once its window passes.
	if c.slug == "over-capacity" || c.slug == unavailable.slug || p.Code == TooManyAttempts {
		out.Retry, out.RetryAfter = true, int(retryAfter.Seconds())
	}
	return out
}

// Write answers with err's problem, or internal_error for an error that is not one. It returns the code.
func Write(w http.ResponseWriter, err error, retryAfter time.Duration) string {
	c := Classify(err, retryAfter)
	b := body{Type: "https://chitonscan.io/problems/" + c.slug, Title: c.title, Status: c.Status, Code: c.Code,
		Detail: c.Detail, Violations: c.Violations, RetryAfter: c.RetryAfter}
	if c.Retry {
		w.Header().Set("Retry-After", strconv.Itoa(c.RetryAfter))
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(c.Status)
	_ = json.NewEncoder(w).Encode(b)
	return c.Code
}
