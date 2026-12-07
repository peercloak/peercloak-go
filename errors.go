package peercloak

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
)

// ErrRedirectRefused is the error, inside the returned error, when the API answers a
// request from one of the SDK's own HTTP clients with a redirect. The SDK follows no
// redirect: the API does not send one, and following it could hand a credential to
// another host. Test for it with errors.Is.
var ErrRedirectRefused = errors.New("peercloak: the server answered with a redirect, which the SDK does not follow")

// refuseRedirects is the CheckRedirect of the SDK's own HTTP clients: the general client
// from NewClient, the one ExchangeEnrollmentToken uses when given none, and the
// deprecated NewClientCredentials. Go keeps the Authorization header across a redirect
// to the same host name on another port or over plain http, and a 307 or 308 re-sends
// the body, which may hold a workload token or a secret. An error, rather than
// http.ErrUseLastResponse, says what happened: with ErrUseLastResponse the caller would
// get a 3xx answer as an APIError with no problem document to explain it.
func refuseRedirects(req *http.Request, _ []*http.Request) error {
	return fmt.Errorf("%w (to %s)", ErrRedirectRefused, req.URL.Host)
}

// APIError represents an error response from the PeerCloak API.
// It follows RFC 7807 Problem Details format.
type APIError struct {
	Type      string `json:"type"`
	Title     string `json:"title"`
	Status    int    `json:"status"`
	Detail    string `json:"detail"`
	Instance  string `json:"instance,omitempty"`
	RequestID string `json:"request_id,omitempty"`

	// Reason is set on a plan refusal (status 402): why the organization's plan refused
	// the request. Empty otherwise.
	Reason PlanReason `json:"reason,omitempty"`
	// Limit and Current are the plan limit and the use counted against it, on a plan
	// refusal about a number. Nil otherwise.
	Limit   *int `json:"limit,omitempty"`
	Current *int `json:"current,omitempty"`

	// Refusal is set when the API refused a service principal (status 403): why its
	// access token does not allow the request. Empty otherwise, and always empty for a
	// member. The problem document carries it in the same "reason" member as a plan
	// refusal's Reason; the status tells them apart.
	Refusal RefusalReason `json:"-"`
	// Scope is the scope the request needs, on a RefusalReasonInsufficientScope refusal.
	Scope string `json:"scope,omitempty"`

	// SwitchRefusal is set when UpdateAPIAccessSettings refused to turn a switch on
	// (status 401 or 403): platform_stop, operator_off, mfa_enrollment_required or
	// fresh_auth_required. Match it with errors.Is against ErrAPISwitchPlatformStop,
	// ErrAPISwitchOperatorOff, ErrMFAEnrollmentRequired or ErrFreshAuthRequired.
	SwitchRefusal string `json:"-"`
	// MaxAge is how recent, in seconds, the sign-in must be on a fresh_auth_required
	// refusal. Zero otherwise.
	MaxAge int `json:"max_age,omitempty"`
}

// RefusalReason says why the API refused a service principal's request. The controller
// answers such a request with 403 Forbidden.
type RefusalReason string

// The reasons a service principal refusal can carry.
const (
	// RefusalReasonMembersOnly: the operation is open only to members, never to a service
	// principal, such as managing service principals and their credentials.
	RefusalReasonMembersOnly RefusalReason = "members_only"
	// RefusalReasonInsufficientScope: the token's scopes do not include the one the
	// operation needs, named in APIError.Scope.
	RefusalReasonInsufficientScope RefusalReason = "insufficient_scope"
	// RefusalReasonNetworkRestricted: the operation reaches a network the token is not
	// granted, or lists the whole organization when the token is limited to networks.
	RefusalReasonNetworkRestricted RefusalReason = "network_restricted"
	// RefusalReasonTagNotAssignable: the request sets a node tag the token may not set.
	RefusalReasonTagNotAssignable RefusalReason = "tag_not_assignable"
	// RefusalReasonSourceNotAllowed: the request came from an address outside the
	// credential's source ranges.
	RefusalReasonSourceNotAllowed RefusalReason = "source_not_allowed"
	// RefusalReasonRegularEnrollmentNotAllowed: the request would create or credential a
	// regular (non-ephemeral) node, which the principal is not allowed to do.
	RefusalReasonRegularEnrollmentNotAllowed RefusalReason = "regular_enrollment_not_allowed"
)

// PlanReason says why the organization's plan refused a request. The controller answers
// such a request with 402 Payment Required; permission and suspension refusals are 403.
type PlanReason string

// The reasons a plan refusal can carry.
const (
	// PlanReasonNodeLimit: the organization holds as many nodes as its plan allows.
	PlanReasonNodeLimit PlanReason = "node_limit"
	// PlanReasonNetworkLimit: the organization holds as many networks as its plan allows.
	PlanReasonNetworkLimit PlanReason = "network_limit"
	// PlanReasonMemberLimit: the organization has as many members as its plan allows.
	PlanReasonMemberLimit PlanReason = "member_limit"
	// PlanReasonOrgLimit: the caller already owns as many free organizations as allowed.
	PlanReasonOrgLimit PlanReason = "org_limit"
	// PlanReasonPlanFeature: the feature is not on the organization's plan.
	PlanReasonPlanFeature PlanReason = "plan_feature"
	// PlanReasonRelayAllowance: the shared relay allowance for the period is used up.
	PlanReasonRelayAllowance PlanReason = "relay_allowance"
	// PlanReasonOverLimit: after a downgrade the organization holds more than its plan
	// allows, so nothing more can be created until it is back within its limits.
	PlanReasonOverLimit PlanReason = "over_limit"
	// PlanReasonLocked: the organization stayed over its limits past the grace period.
	PlanReasonLocked PlanReason = "locked"
)

func (e *APIError) Error() string {
	if e.Detail != "" {
		return fmt.Sprintf("peercloak: %s (status %d): %s", e.Title, e.Status, e.Detail)
	}
	return fmt.Sprintf("peercloak: %s (status %d)", e.Title, e.Status)
}

// IsNotFound returns true if the error is a 404 Not Found.
func (e *APIError) IsNotFound() bool {
	return e.Status == 404
}

// IsConflict returns true if the error is a 409 Conflict.
func (e *APIError) IsConflict() bool {
	return e.Status == 409
}

// IsRateLimited returns true if the error is a 429 Too Many Requests.
func (e *APIError) IsRateLimited() bool {
	return e.Status == 429
}

// IsUnauthorized returns true if the error is a 401 Unauthorized.
func (e *APIError) IsUnauthorized() bool {
	return e.Status == 401
}

// IsForbidden returns true if the error is a 403 Forbidden.
func (e *APIError) IsForbidden() bool {
	return e.Status == 403
}

// IsServiceRefusal returns true if the error refuses a service principal: Refusal says
// why. Asking a member to change the principal's grant, or calling from an allowed
// address, is the remedy; retrying is not.
func (e *APIError) IsServiceRefusal() bool {
	return e.Status == 403 && e.Refusal != ""
}

// IsPlanRefusal returns true if the error is a 402: the organization's plan refused the
// request. Reason says why. Upgrading the plan, or removing something, is the remedy;
// retrying is not.
func (e *APIError) IsPlanRefusal() bool {
	return e.Status == 402
}

// IsServerError returns true if the error is a 5xx server error.
func (e *APIError) IsServerError() bool {
	return e.Status >= 500
}

// IsRetryable returns true if the request should be retried.
func (e *APIError) IsRetryable() bool {
	return e.Status == 429 || e.Status >= 500
}

// parseAPIError creates an APIError from a response.
func parseAPIError(statusCode int, body []byte) *APIError {
	var apiErr APIError
	if err := json.Unmarshal(body, &apiErr); err != nil {
		// If body isn't JSON, create a generic error
		return &APIError{
			Status: statusCode,
			Title:  fmt.Sprintf("HTTP %d", statusCode),
			Detail: string(body),
		}
	}
	if apiErr.Status == 0 {
		apiErr.Status = statusCode
	}
	// One "reason" member serves both kinds of refusal: it is a plan reason on a 402
	// and a service principal refusal on a 403, and neither on any other status.
	if r, ok := switchRefusals[string(apiErr.Reason)]; ok && r.status == apiErr.Status {
		apiErr.SwitchRefusal = string(apiErr.Reason)
		apiErr.Reason = ""
		return &apiErr
	}
	switch apiErr.Status {
	case 402:
	case 403:
		apiErr.Refusal = RefusalReason(apiErr.Reason)
		apiErr.Reason = ""
	default:
		apiErr.Reason = ""
	}
	return &apiErr
}

// AsPlanRefusal returns the APIError that err is or wraps when it is a plan refusal.
func AsPlanRefusal(err error) (*APIError, bool) {
	if apiErr, ok := IsAPIError(err); ok && apiErr.IsPlanRefusal() {
		return apiErr, true
	}
	return nil, false
}

// AsServiceRefusal returns the APIError that err is or wraps when it refuses a service
// principal.
func AsServiceRefusal(err error) (*APIError, bool) {
	if apiErr, ok := IsAPIError(err); ok && apiErr.IsServiceRefusal() {
		return apiErr, true
	}
	return nil, false
}

// IsAPIError returns the APIError that err is or wraps. A request that failed on every
// retry returns a wrapped one.
func IsAPIError(err error) (*APIError, bool) {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr, true
	}
	return nil, false
}
