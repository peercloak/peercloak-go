package peercloak

import (
	"context"
	"errors"
)

// The organization's API switches (api-access, owner switches). An owner turns each of
// three switches on and off: service principals (api_access), API keys (api_keys) and
// API federation (api_federation). PeerCloak can stop a switch for every organization
// (platform_stop) or for one (operator_off); the owner cannot undo either. Turning a
// switch on needs a sign-in within the last 15 minutes that used multi-factor
// authentication; turning one off needs neither. Service principals cannot call these
// operations: they are refused with RefusalReasonMembersOnly.

// The keys of APIAccessSettings.Switches and MeOrganization.APISwitches.
const (
	APISwitchAccess     = "api_access"
	APISwitchKeys       = "api_keys"
	APISwitchFederation = "api_federation"
)

// APISwitchReason says why a switch is off.
type APISwitchReason string

// The reasons a switch can be off.
const (
	// APISwitchReasonPlatformStop: PeerCloak turned the switch off for every organization.
	APISwitchReasonPlatformStop APISwitchReason = "platform_stop"
	// APISwitchReasonOperatorOff: support turned the switch off for this organization.
	APISwitchReasonOperatorOff APISwitchReason = "operator_off"
	// APISwitchReasonOwnerOff: the owner has not turned it on.
	APISwitchReasonOwnerOff APISwitchReason = "owner_off"
	// APISwitchReasonAccessOff: api_keys or api_federation is on, but api_access is off.
	APISwitchReasonAccessOff APISwitchReason = "access_off"
)

// APISwitch is one switch as it applies to the organization.
type APISwitch struct {
	// Enabled is the owner's setting.
	Enabled bool `json:"enabled"`
	// Effective reports that the switch is on.
	Effective bool `json:"effective"`
	// Reason says why it is off; empty when it is on.
	Reason APISwitchReason `json:"reason,omitempty"`
	// OwnerCanChange is false when PeerCloak has stopped the switch, so turning it on
	// would be refused.
	OwnerCanChange bool `json:"owner_can_change"`
}

// APIAccessSettings is the organization's owner settings of the API switches.
type APIAccessSettings struct {
	ServicePrincipalsEnabled bool `json:"service_principals_enabled"`
	APIKeysAllowed           bool `json:"api_keys_allowed"`
	APIFederationEnabled     bool `json:"api_federation_enabled"`
	// Switches is each switch as it applies, keyed APISwitchAccess, APISwitchKeys and
	// APISwitchFederation. Read-only.
	Switches map[string]APISwitch `json:"switches,omitempty"`
}

// UpdateAPIAccessSettingsRequest changes the owner settings. A nil field is unchanged.
type UpdateAPIAccessSettingsRequest struct {
	ServicePrincipalsEnabled *bool `json:"service_principals_enabled,omitempty"`
	APIKeysAllowed           *bool `json:"api_keys_allowed,omitempty"`
	APIFederationEnabled     *bool `json:"api_federation_enabled,omitempty"`
}

// GetAPIAccessSettings returns the organization's API switch settings and how each
// switch applies.
func (c *Client) GetAPIAccessSettings(ctx context.Context) (*APIAccessSettings, error) {
	var resp APIAccessSettings
	if err := c.do(ctx, "GET", "/api/v1/org/api-access", nil, nil, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// UpdateAPIAccessSettings changes the owner settings and returns them as they now
// apply. A refusal to turn a switch on matches one of ErrAPISwitchPlatformStop,
// ErrAPISwitchOperatorOff, ErrMFAEnrollmentRequired or ErrFreshAuthRequired with
// errors.Is.
func (c *Client) UpdateAPIAccessSettings(ctx context.Context, req *UpdateAPIAccessSettingsRequest) (*APIAccessSettings, error) {
	var resp APIAccessSettings
	if err := c.do(ctx, "PUT", "/api/v1/org/api-access", nil, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// Refusals of UpdateAPIAccessSettings. Test for them with errors.Is; the *APIError
// (IsAPIError) holds the detail.
var (
	// ErrAPISwitchPlatformStop: PeerCloak turned the switch off for every organization
	// (403).
	ErrAPISwitchPlatformStop = errors.New("peercloak: the switch is turned off by PeerCloak for all organizations")
	// ErrAPISwitchOperatorOff: support turned the switch off for this organization (403).
	ErrAPISwitchOperatorOff = errors.New("peercloak: the switch is turned off for the organization by support")
	// ErrMFAEnrollmentRequired: the caller's sign-in did not use multi-factor
	// authentication; enrol it and sign in again (403).
	ErrMFAEnrollmentRequired = errors.New("peercloak: turning this on needs a sign-in with multi-factor authentication")
	// ErrFreshAuthRequired: the caller's sign-in is older than APIError.MaxAge seconds;
	// sign in again (401).
	ErrFreshAuthRequired = errors.New("peercloak: turning this on needs a recent sign-in")
)

// switchRefusals maps a refusal reason of the settings route to its sentinel and status.
var switchRefusals = map[string]struct {
	err    error
	status int
}{
	string(APISwitchReasonPlatformStop): {ErrAPISwitchPlatformStop, 403},
	string(APISwitchReasonOperatorOff):  {ErrAPISwitchOperatorOff, 403},
	"mfa_enrollment_required":           {ErrMFAEnrollmentRequired, 403},
	"fresh_auth_required":               {ErrFreshAuthRequired, 401},
}

// Is lets errors.Is match a settings refusal against its sentinel.
func (e *APIError) Is(target error) bool {
	r, ok := switchRefusals[e.SwitchRefusal]
	return ok && r.err == target && r.status == e.Status
}

// MeOrganization is the active organization in GetMe's answer, with the fields an API
// client needs.
type MeOrganization struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Plan   string `json:"plan"`
	Status string `json:"status"`
	// Features are the switches as they apply, keyed by flag name. For the API
	// switches (APISwitchAccess, APISwitchKeys, APISwitchFederation) the value is the
	// effective state, whether the switch is on after every layer, not whether the
	// platform permits it; APISwitches gives the layers and why one is off.
	Features map[string]bool `json:"features"`
	// APISwitches is each API switch, keyed APISwitchAccess, APISwitchKeys and
	// APISwitchFederation.
	APISwitches map[string]APISwitch `json:"api_switches,omitempty"`
}

// Me is the signed-in member and their active organization. Organization is nil for a
// member with no organization yet.
type Me struct {
	User struct {
		ID    string `json:"id"`
		Email string `json:"email"`
		Name  string `json:"name"`
	} `json:"user"`
	Organization *MeOrganization `json:"organization,omitempty"`
	MFAUsed      bool            `json:"mfa_used"`
}

// GetMe returns the signed-in member and their active organization, including the API
// switches.
func (c *Client) GetMe(ctx context.Context) (*Me, error) {
	var resp Me
	if err := c.do(ctx, "GET", "/api/v1/me", nil, nil, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}
