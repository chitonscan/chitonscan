package frontdoor

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/chitonscan/chitonscan/internal/config"
)

// The problem codes of the system design's table. The API's schema lists the same, and a test fails if they differ.
//
//nolint:gosec // G101: these name what was wrong with a credential, and hold none
const (
	codeMissingCredentials     = "missing_credentials"
	codeInvalidCredentials     = "invalid_credentials"
	codeMFARequired            = "mfa_required"
	codeGroupForbidden         = "group_forbidden"
	codePermissionInsufficient = "permission_insufficient"
	codePasswordChangeRequired = "password_change_required"
	codeStorageNotOffered      = "storage_not_offered"
	codeCSRF                   = "csrf"
	codeInvalidJSON            = "invalid_json"
	codeSchema                 = "schema"
	codeBadAddress             = "bad_address"
	codeHostNotAllowed         = "host_not_allowed"
	codeBadExpiry              = "bad_expiry"
	codeExpired                = "expired"
	codeGroupRequired          = "group_required"
	codeStorageRequired        = "storage_required"
	codeStorageNotAllowed      = "storage_not_allowed"
	codeNotFound               = "not_found"
	codeUploadTimeout          = "upload_timeout"
	codeTooLarge               = "too_large"
	codeUnsupportedMediaType   = "unsupported_media_type"
	codeAlreadyCompleted       = "already_completed"
	codeNotAwaitingPassword    = "not_awaiting_password"
	codeStorageCapability      = "storage_capability"
	codeOwnerShare             = "owner_share"
	codeQueueFull              = "queue_full"
	codeUploads                = "uploads"
	codeDependencyUnavailable  = "dependency_unavailable"
	codeInProgress             = "in_progress"
	codeInternal               = "internal_error"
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
	codeMissingCredentials:     unauthorised(http.StatusUnauthorized),
	codeInvalidCredentials:     unauthorised(http.StatusUnauthorized),
	codeMFARequired:            unauthorised(http.StatusUnauthorized),
	codeGroupForbidden:         unauthorised(http.StatusForbidden),
	codePermissionInsufficient: unauthorised(http.StatusForbidden),
	codePasswordChangeRequired: unauthorised(http.StatusForbidden),
	codeStorageNotOffered:      unauthorised(http.StatusForbidden),
	codeCSRF:                   unauthorised(http.StatusForbidden),
	codeInvalidJSON:            invalid(http.StatusBadRequest),
	codeSchema:                 invalid(http.StatusBadRequest),
	codeBadAddress:             invalid(http.StatusBadRequest),
	codeHostNotAllowed:         invalid(http.StatusBadRequest),
	codeBadExpiry:              invalid(http.StatusBadRequest),
	codeExpired:                invalid(http.StatusBadRequest),
	codeGroupRequired:          invalid(http.StatusBadRequest),
	codeStorageRequired:        invalid(http.StatusBadRequest),
	codeStorageNotAllowed:      invalid(http.StatusBadRequest),
	codeNotFound:               {http.StatusNotFound, "not-found", "Not found"},
	codeUploadTimeout:          invalid(http.StatusRequestTimeout),
	codeTooLarge:               invalid(http.StatusRequestEntityTooLarge),
	codeUnsupportedMediaType:   invalid(http.StatusUnsupportedMediaType),
	codeAlreadyCompleted:       invalid(http.StatusConflict),
	codeNotAwaitingPassword:    invalid(http.StatusConflict),
	codeStorageCapability:      invalid(http.StatusUnprocessableEntity),
	codeOwnerShare:             overCapacity(http.StatusTooManyRequests),
	codeQueueFull:              overCapacity(http.StatusServiceUnavailable),
	codeUploads:                overCapacity(http.StatusServiceUnavailable),
	codeDependencyUnavailable:  unavailable,
	codeInProgress:             unavailable,
	codeInternal:               {http.StatusInternalServerError, "internal", "Internal error"},
}

// The dependencies a dependency_unavailable problem names.
const (
	depS3       = "s3"
	depDatabase = "database"
	depValkey   = "valkey"
)

// problem is a request's refusal. err, which is logged and never sent, is why.
type problem struct {
	code, detail string
	err          error
}

func (p *problem) Error() string {
	if p.err != nil {
		return p.code + ": " + p.err.Error()
	}
	return p.code
}

func (p *problem) Unwrap() error { return p.err }

func refuse(code string) error { return &problem{code: code} }

func refuseWith(code, detail string) error { return &problem{code: code, detail: detail} }

// down is a dependency that failed.
func down(dependency string, err error) error {
	return &problem{code: codeDependencyUnavailable, detail: dependency, err: err}
}

// problemBody is the body of a refusal (schemas/problem.schema.json).
type problemBody struct {
	Type       string `json:"type"`
	Title      string `json:"title"`
	Status     int    `json:"status"`
	Code       string `json:"code"`
	Detail     string `json:"detail,omitempty"`
	RetryAfter int    `json:"retryAfter,omitempty"`
}

// writeProblem answers with err's problem, or internal_error for an error that is not one. It returns the code.
func writeProblem(w http.ResponseWriter, err error) string {
	var p *problem
	if !errors.As(err, &p) {
		p = &problem{code: codeInternal, err: err}
	}
	c := codes[p.code]
	body := problemBody{
		Type: "https://chitonscan.io/problems/" + c.slug, Title: c.title, Status: c.status, Code: p.code, Detail: p.detail,
	}
	// What is over capacity or unavailable may work later.
	if c.slug == "over-capacity" || c.slug == unavailable.slug {
		body.RetryAfter = int(config.RetryAfter.Seconds())
		w.Header().Set("Retry-After", strconv.Itoa(body.RetryAfter))
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(c.status)
	_ = json.NewEncoder(w).Encode(body)
	return p.code
}
