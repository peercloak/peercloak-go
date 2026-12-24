package peercloak

import (
	"context"
	"fmt"
	"net/url"
)

// Service principals, their API keys and their federated credentials are managed by a
// member who may manage credentials (an owner or an admin). Every operation here is
// refused to a service principal with RefusalReasonMembersOnly: a principal cannot
// create or widen a credential, its own or another's.

// ServicePrincipalGrant is what a principal may do: its scopes, the networks it may
// reach and the node tags it may set.
type ServicePrincipalGrant struct {
	// Scopes to grant. A write scope does not include the matching read scope.
	Scopes []string `json:"scopes,omitempty"`
	// AllNetworks grants every network of the organization, present and future.
	// Otherwise only NetworkIDs.
	AllNetworks bool     `json:"all_networks,omitempty"`
	NetworkIDs  []string `json:"network_ids,omitempty"`
	// AnyTag lets the principal set any node tag. Sensitive.
	AnyTag bool `json:"any_tag,omitempty"`
	// AssignableTags are the node tags it may set: key (any value) or key=value.
	AssignableTags []string `json:"assignable_tags,omitempty"`
	// AllowRegularEnrollment lets it create and credential regular (non-ephemeral)
	// nodes. Sensitive.
	AllowRegularEnrollment bool `json:"allow_regular_enrollment,omitempty"`
}

// ServicePrincipal is an identity for automation in the organization.
type ServicePrincipal struct {
	ID                     string   `json:"id"`
	Name                   string   `json:"name"`
	Description            string   `json:"description"`
	Status                 string   `json:"status"` // active or disabled
	Scopes                 []string `json:"scopes"`
	AllNetworks            bool     `json:"all_networks"`
	NetworkIDs             []string `json:"network_ids"`
	AnyTag                 bool     `json:"any_tag"`
	AssignableTags         []string `json:"assignable_tags"`
	AllowRegularEnrollment bool     `json:"allow_regular_enrollment"`
	CreatedBy              string   `json:"created_by"`
	// CreatorIsAdmin is false once the member who created it left or lost the right to
	// manage credentials.
	CreatorIsAdmin bool    `json:"creator_is_admin"`
	CreatedAt      string  `json:"created_at"`
	UpdatedAt      string  `json:"updated_at"`
	LastUsedAt     *string `json:"last_used_at,omitempty"`
	LastUsedIP     *string `json:"last_used_ip,omitempty"`
	// LiveTokens counts its access tokens that are neither expired nor revoked.
	LiveTokens  int                          `json:"live_tokens"`
	Credentials []ServicePrincipalCredential `json:"credentials"`
}

// ServicePrincipalCredential summarizes one of a principal's credentials.
type ServicePrincipalCredential struct {
	ID             string  `json:"id"`
	Kind           string  `json:"kind"` // key or federated
	Name           string  `json:"name"`
	Status         string  `json:"status"` // active, disabled or revoked
	ExpiresAt      *string `json:"expires_at,omitempty"`
	LastUsedAt     *string `json:"last_used_at,omitempty"`
	CreatorIsAdmin bool    `json:"creator_is_admin"`
}

// CreateServicePrincipalRequest creates a principal. Each sensitive grant (a sensitive
// scope, any_tag or allow_regular_enrollment) must be named in AcknowledgeSensitive;
// PreviewServicePrincipal lists them.
type CreateServicePrincipalRequest struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	ServicePrincipalGrant
	AcknowledgeSensitive []string `json:"acknowledge_sensitive,omitempty"`
}

// UpdateServicePrincipalRequest changes a principal. Nil leaves a field as it is; a list
// that is set replaces the stored one. Status "disabled" disables it and "active"
// enables it again. Sensitive grants the change adds must be named in
// AcknowledgeSensitive.
type UpdateServicePrincipalRequest struct {
	Name                   *string   `json:"name,omitempty"`
	Description            *string   `json:"description,omitempty"`
	Status                 *string   `json:"status,omitempty"`
	Scopes                 *[]string `json:"scopes,omitempty"`
	AllNetworks            *bool     `json:"all_networks,omitempty"`
	NetworkIDs             *[]string `json:"network_ids,omitempty"`
	AnyTag                 *bool     `json:"any_tag,omitempty"`
	AssignableTags         *[]string `json:"assignable_tags,omitempty"`
	AllowRegularEnrollment *bool     `json:"allow_regular_enrollment,omitempty"`
	AcknowledgeSensitive   []string  `json:"acknowledge_sensitive,omitempty"`
}

// PreviewServicePrincipalRequest is a grant to preview: a new principal's, or, with
// PrincipalID, the whole grant an existing principal would have after a change.
type PreviewServicePrincipalRequest struct {
	PrincipalID string `json:"principal_id,omitempty"`
	ServicePrincipalGrant
}

// ServicePrincipalPreview is what a grant would allow.
type ServicePrincipalPreview struct {
	// Operations are the API operations the principal could call, by operation ID.
	Operations  []string `json:"operations"`
	AllNetworks bool     `json:"all_networks"`
	Networks    []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"networks"`
	AnyTag                 bool     `json:"any_tag"`
	AssignableTags         []string `json:"assignable_tags"`
	AllowRegularEnrollment bool     `json:"allow_regular_enrollment"`
	// AcknowledgementNeeded are the sensitive grants a create or update with this grant
	// must name in AcknowledgeSensitive.
	AcknowledgementNeeded []string `json:"acknowledgement_needed"`
}

// PrincipalRetired is the answer to disabling or deleting a principal: what it created,
// which stays in force until a member removes it, and the unconsumed enrolment tokens it
// minted, which were revoked.
type PrincipalRetired struct {
	Created struct {
		Webhooks []struct {
			ID         string   `json:"id"`
			NetworkID  *string  `json:"network_id,omitempty"`
			EventTypes []string `json:"event_types"`
			CreatedAt  string   `json:"created_at"`
		} `json:"webhooks"`
		Shares []struct {
			ID                string `json:"id"`
			OwnerNetworkID    string `json:"owner_network_id"`
			ResourceNodeID    string `json:"resource_node_id"`
			ConsumerNetworkID string `json:"consumer_network_id"`
			CreatedAt         string `json:"created_at"`
		} `json:"shares"`
		WorkloadIssuers []struct {
			ID        string `json:"id"`
			Name      string `json:"name"`
			IssuerURL string `json:"issuer_url"`
			Kind      string `json:"kind"`
			CreatedAt string `json:"created_at"`
		} `json:"workload_issuers"`
		TrustRules []struct {
			ID        string `json:"id"`
			Name      string `json:"name"`
			IssuerID  string `json:"issuer_id"`
			NetworkID string `json:"network_id"`
			Enabled   bool   `json:"enabled"`
			CreatedAt string `json:"created_at"`
		} `json:"trust_rules"`
	} `json:"created"`
	Revoked struct {
		RegistrationTokens    int `json:"registration_tokens"`
		RelayEnrollmentTokens int `json:"relay_enrollment_tokens"`
	} `json:"revoked"`
}

const servicePrincipalsPath = "/api/v1/service-principals"

func principalPath(id string) string { return servicePrincipalsPath + "/" + seg(id) }

// ListServicePrincipals lists the organization's principals, by name.
func (c *Client) ListServicePrincipals(ctx context.Context) ([]*ServicePrincipal, error) {
	out, err := dataCall[[]*ServicePrincipal](c, ctx, "GET", servicePrincipalsPath, nil)
	if err != nil {
		return nil, err
	}
	return *out, nil
}

// GetServicePrincipal returns one principal.
func (c *Client) GetServicePrincipal(ctx context.Context, id string) (*ServicePrincipal, error) {
	return dataCall[ServicePrincipal](c, ctx, "GET", principalPath(id), nil)
}

// CreateServicePrincipal creates a principal. A grant the member could not give is an
// *APIError with status 403, and an unacknowledged sensitive grant one with status 422.
func (c *Client) CreateServicePrincipal(ctx context.Context, req *CreateServicePrincipalRequest) (*ServicePrincipal, error) {
	return dataCall[ServicePrincipal](c, ctx, "POST", servicePrincipalsPath, req)
}

// UpdateServicePrincipal changes, disables or enables a principal. When the change
// disabled it, the second result says what the principal created and what was revoked;
// otherwise it is nil.
func (c *Client) UpdateServicePrincipal(ctx context.Context, id string, req *UpdateServicePrincipalRequest) (*ServicePrincipal, *PrincipalRetired, error) {
	var resp struct {
		Data    ServicePrincipal  `json:"data"`
		Retired *PrincipalRetired `json:"retired"`
	}
	if err := c.do(ctx, "PATCH", principalPath(id), nil, req, &resp); err != nil {
		return nil, nil, err
	}
	return &resp.Data, resp.Retired, nil
}

// DeleteServicePrincipal deletes a principal with its credentials and access tokens.
func (c *Client) DeleteServicePrincipal(ctx context.Context, id string) (*PrincipalRetired, error) {
	var out PrincipalRetired
	if err := c.do(ctx, "DELETE", principalPath(id), nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// PreviewServicePrincipal checks a grant without saving it and returns what it would
// allow.
func (c *Client) PreviewServicePrincipal(ctx context.Context, req *PreviewServicePrincipalRequest) (*ServicePrincipalPreview, error) {
	var out ServicePrincipalPreview
	if err := c.do(ctx, "POST", servicePrincipalsPath+"/preview", nil, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ---- API keys ----

// APIKey is a principal's API key. Its secret is never part of it.
type APIKey struct {
	// ID is the key's client ID at the token endpoint.
	ID          string `json:"id"`
	PrincipalID string `json:"principal_id"`
	Name        string `json:"name"`
	Status      string `json:"status"` // active, disabled or revoked
	// Expired is true past ExpiresAt, whatever Status says.
	Expired   bool   `json:"expired"`
	ExpiresAt string `json:"expires_at"`
	// Scopes, NetworkIDs and AssignableTags narrow the principal's grant; nil means the
	// principal's.
	Scopes         []string `json:"scopes"`
	NetworkIDs     []string `json:"network_ids"`
	AssignableTags []string `json:"assignable_tags"`
	// SourceCIDRs are the address ranges the key and its tokens are accepted from; empty
	// for anywhere.
	SourceCIDRs     []string `json:"source_cidrs"`
	MaxTokenSeconds int      `json:"max_token_seconds"`
	CreatedBy       string   `json:"created_by"`
	CreatorIsAdmin  bool     `json:"creator_is_admin"`
	CreatedAt       string   `json:"created_at"`
	LastUsedAt      *string  `json:"last_used_at,omitempty"`
	LastUsedIP      *string  `json:"last_used_ip,omitempty"`
	LiveTokens      int      `json:"live_tokens"`
}

// CreateAPIKeyRequest creates a key. Nothing about a key can be changed afterwards, and
// nothing extends it: rotate by creating another. A nil narrowing list means the
// principal's; a set one, even empty, narrows to it.
type CreateAPIKeyRequest struct {
	Name string `json:"name"`
	// ExpiresInDays is 1 to 90; nil means 30.
	ExpiresInDays  *int      `json:"expires_in_days,omitempty"`
	Scopes         *[]string `json:"scopes,omitempty"`
	NetworkIDs     *[]string `json:"network_ids,omitempty"`
	AssignableTags *[]string `json:"assignable_tags,omitempty"`
	// SourceCIDRs are IPv4 or IPv6 CIDR blocks, at most 20; none means anywhere.
	SourceCIDRs []string `json:"source_cidrs,omitempty"`
	// MaxTokenSeconds is 300 to 3600; nil means 3600.
	MaxTokenSeconds *int `json:"max_token_seconds,omitempty"`
}

// CreatedAPIKey is a new key with its secret. The secret is shown only here: pass
// ClientID and ClientSecret to NewAPIKey.
type CreatedAPIKey struct {
	Key          APIKey   `json:"data"`
	ClientID     string   `json:"client_id"`
	ClientSecret string   `json:"client_secret"`
	Warnings     []string `json:"warnings"`
}

// APIKeyStatusChange is a key after it was disabled, enabled or revoked, with the
// number of its live access tokens that the change revoked.
type APIKeyStatusChange struct {
	Key           APIKey `json:"data"`
	RevokedTokens int    `json:"revoked_tokens"`
}

func apiKeysPath(principalID string) string { return principalPath(principalID) + "/keys" }

// ListAPIKeys lists a principal's keys, revoked and expired ones included.
func (c *Client) ListAPIKeys(ctx context.Context, principalID string) ([]*APIKey, error) {
	out, err := dataCall[[]*APIKey](c, ctx, "GET", apiKeysPath(principalID), nil)
	if err != nil {
		return nil, err
	}
	return *out, nil
}

// CreateAPIKey creates a key for a principal. Store ClientSecret at once: it cannot be
// read again.
func (c *Client) CreateAPIKey(ctx context.Context, principalID string, req *CreateAPIKeyRequest) (*CreatedAPIKey, error) {
	var out CreatedAPIKey
	if err := c.do(ctx, "POST", apiKeysPath(principalID), nil, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) apiKeyStatus(ctx context.Context, principalID, keyID, action string) (*APIKeyStatusChange, error) {
	var out APIKeyStatusChange
	if err := c.do(ctx, "POST", fmt.Sprintf("%s/%s/%s", apiKeysPath(principalID), seg(keyID), action), nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DisableAPIKey disables a key and revokes its live access tokens. Enabling it again
// restores none of them.
func (c *Client) DisableAPIKey(ctx context.Context, principalID, keyID string) (*APIKeyStatusChange, error) {
	return c.apiKeyStatus(ctx, principalID, keyID, "disable")
}

// EnableAPIKey enables a disabled key that has not expired.
func (c *Client) EnableAPIKey(ctx context.Context, principalID, keyID string) (*APIKeyStatusChange, error) {
	return c.apiKeyStatus(ctx, principalID, keyID, "enable")
}

// RevokeAPIKey revokes a key for good, with its live access tokens.
func (c *Client) RevokeAPIKey(ctx context.Context, principalID, keyID string) (*APIKeyStatusChange, error) {
	return c.apiKeyStatus(ctx, principalID, keyID, "revoke")
}

// ---- Access tokens ----

// AccessToken is a live access token of a principal: neither expired nor revoked. It
// never contains the token or its hash.
type AccessToken struct {
	ID             string `json:"id"`
	CredentialID   string `json:"credential_id"`
	CredentialKind string `json:"credential_kind"` // key or federated
	CredentialName string `json:"credential_name"`
	IssuedAt       string `json:"issued_at"`
	ExpiresAt      string `json:"expires_at"`
	// RequestedScopes are the scopes the token request asked for; nil when it sent none.
	RequestedScopes []string `json:"requested_scopes"`
	SourceIP        *string  `json:"source_ip"`
	// Issuer and Subject are the workload token's, for a token a federated credential
	// obtained; empty otherwise.
	Issuer  string `json:"issuer,omitempty"`
	Subject string `json:"subject,omitempty"`
}

// accessTokensPageSize is the largest page the list returns.
const accessTokensPageSize = 2000

// ListAccessTokens lists a principal's live access tokens, newest first, reading every
// page. A non-empty credentialID limits the list to that credential of the principal.
func (c *Client) ListAccessTokens(ctx context.Context, principalID, credentialID string) ([]*AccessToken, error) {
	out := []*AccessToken{}
	cursor := ""
	for {
		q := url.Values{"limit": {fmt.Sprint(accessTokensPageSize)}}
		if credentialID != "" {
			q.Set("credential_id", credentialID)
		}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		var page struct {
			Data []*AccessToken `json:"data"`
			Meta CursorMeta     `json:"meta"`
		}
		if err := c.do(ctx, "GET", principalPath(principalID)+"/tokens", q, nil, &page); err != nil {
			return nil, err
		}
		out = append(out, page.Data...)
		if !page.Meta.HasMore || page.Meta.NextCursor == "" || page.Meta.NextCursor == cursor {
			return out, nil
		}
		cursor = page.Meta.NextCursor
	}
}

// RevokeAccessToken revokes one of the organization's access tokens by ID. It returns
// false when the token had already expired or been revoked, which changes nothing. A
// token that is not the organization's is an *APIError with status 404.
func (c *Client) RevokeAccessToken(ctx context.Context, tokenID string) (bool, error) {
	var out struct {
		Revoked bool `json:"revoked"`
	}
	if err := c.do(ctx, "DELETE", "/api/v1/access-tokens/"+seg(tokenID), nil, nil, &out); err != nil {
		return false, err
	}
	return out.Revoked, nil
}

// RevokeAccessTokens revokes every live access token of a principal, or of one of its
// credentials when credentialID is not empty, and returns how many. The principal and
// its credentials stay enabled and can obtain new tokens: disable them to stop that.
func (c *Client) RevokeAccessTokens(ctx context.Context, principalID, credentialID string) (int, error) {
	var body any
	if credentialID != "" {
		body = map[string]string{"credential_id": credentialID}
	}
	var out struct {
		RevokedTokens int `json:"revoked_tokens"`
	}
	if err := c.do(ctx, "POST", principalPath(principalID)+"/tokens/revoke", nil, body, &out); err != nil {
		return 0, err
	}
	return out.RevokedTokens, nil
}

// ---- Federated credentials ----

// FederatedCredential lets a workload exchange a token from one of the organization's
// workload issuers for an access token of the principal, with NewWorkloadIdentity.
type FederatedCredential struct {
	ID          string `json:"id"`
	PrincipalID string `json:"principal_id"`
	Name        string `json:"name"`
	Status      string `json:"status"` // active or disabled
	// Audience is what the workload must request its token for: peercloak-api-<id>.
	Audience               string           `json:"audience"`
	IssuerID               string           `json:"issuer_id"`
	Subject                *string          `json:"subject,omitempty"`
	SubjectMatch           string           `json:"subject_match"`
	Conditions             []TrustCondition `json:"conditions"`
	AllowPullRequestEvents bool             `json:"allow_pull_request_events"`
	MaxTokenAgeSeconds     int              `json:"max_token_age_seconds"`
	// SingleUse: a workload token obtains at most one access token. A token file that
	// several exchanges read then works only once per token.
	SingleUse bool `json:"single_use"`
	// Scopes, NetworkIDs and AssignableTags narrow the principal's grant; nil means the
	// principal's.
	Scopes          []string `json:"scopes"`
	NetworkIDs      []string `json:"network_ids"`
	AssignableTags  []string `json:"assignable_tags"`
	SourceCIDRs     []string `json:"source_cidrs"`
	MaxTokenSeconds int      `json:"max_token_seconds"`
	CreatedBy       string   `json:"created_by"`
	CreatorIsAdmin  bool     `json:"creator_is_admin"`
	CreatedAt       string   `json:"created_at"`
	LastUsedAt      *string  `json:"last_used_at,omitempty"`
	LastUsedIP      *string  `json:"last_used_ip,omitempty"`
	LiveTokens      int      `json:"live_tokens"`
	// Warnings come with a created or changed credential: ways it may accept more than
	// meant.
	Warnings []Warning `json:"warnings,omitempty"`
}

// FederatedCredentialFields are what a credential accepts and narrows. Nil is the
// default on creation and leaves a field as it is on a change; a list that is set
// replaces the stored one.
type FederatedCredentialFields struct {
	// Subject is the sub claim. It may be left out when an exact condition on
	// repository_id, project_id or terraform_workspace_id stands in. On a change, an
	// empty string removes it.
	Subject *string `json:"subject,omitempty"`
	// SubjectMatch is exact (the default) or glob.
	SubjectMatch           *string           `json:"subject_match,omitempty"`
	Conditions             *[]TrustCondition `json:"conditions,omitempty"`
	AllowPullRequestEvents *bool             `json:"allow_pull_request_events,omitempty"`
	MaxTokenAgeSeconds     *int              `json:"max_token_age_seconds,omitempty"`
	SingleUse              *bool             `json:"single_use,omitempty"`
	Scopes                 *[]string         `json:"scopes,omitempty"`
	NetworkIDs             *[]string         `json:"network_ids,omitempty"`
	AssignableTags         *[]string         `json:"assignable_tags,omitempty"`
	SourceCIDRs            *[]string         `json:"source_cidrs,omitempty"`
	MaxTokenSeconds        *int              `json:"max_token_seconds,omitempty"`
}

// CreateFederatedCredentialRequest creates a credential trusting one of the
// organization's workload issuers.
type CreateFederatedCredentialRequest struct {
	Name     string `json:"name"`
	IssuerID string `json:"issuer_id"`
	FederatedCredentialFields
}

// UpdateFederatedCredentialRequest changes a credential.
type UpdateFederatedCredentialRequest struct {
	Name     *string `json:"name,omitempty"`
	IssuerID *string `json:"issuer_id,omitempty"`
	FederatedCredentialFields
}

// FederatedCredentialStatusChange is a credential after it was disabled or enabled, with
// the number of its live access tokens that the change revoked.
type FederatedCredentialStatusChange struct {
	Credential    FederatedCredential `json:"data"`
	RevokedTokens int                 `json:"revoked_tokens"`
}

// WorkloadTokenCheck is one check of a workload token.
type WorkloadTokenCheck struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail,omitempty"`
}

// FederatedCredentialTestResult is each check a workload token passed or failed under a
// credential. The exchange also checks the credential's status, its source ranges and,
// with single_use, whether the token was used.
type FederatedCredentialTestResult struct {
	Accepted bool                 `json:"accepted"`
	Reason   string               `json:"reason,omitempty"`
	Checks   []WorkloadTokenCheck `json:"checks"`
	Hint     string               `json:"hint,omitempty"`
}

func federatedCredentialsPath(principalID string) string {
	return principalPath(principalID) + "/federated-credentials"
}

func federatedCredentialPath(principalID, credentialID string) string {
	return federatedCredentialsPath(principalID) + "/" + seg(credentialID)
}

// ListFederatedCredentials lists a principal's federated credentials.
func (c *Client) ListFederatedCredentials(ctx context.Context, principalID string) ([]*FederatedCredential, error) {
	out, err := dataCall[[]*FederatedCredential](c, ctx, "GET", federatedCredentialsPath(principalID), nil)
	if err != nil {
		return nil, err
	}
	return *out, nil
}

// GetFederatedCredential returns one federated credential.
func (c *Client) GetFederatedCredential(ctx context.Context, principalID, credentialID string) (*FederatedCredential, error) {
	return dataCall[FederatedCredential](c, ctx, "GET", federatedCredentialPath(principalID, credentialID), nil)
}

// CreateFederatedCredential creates a federated credential. One too broad to be safe is
// an *APIError with status 422 saying why.
func (c *Client) CreateFederatedCredential(ctx context.Context, principalID string, req *CreateFederatedCredentialRequest) (*FederatedCredential, error) {
	return dataCall[FederatedCredential](c, ctx, "POST", federatedCredentialsPath(principalID), req)
}

// UpdateFederatedCredential changes a federated credential. Its audience never changes.
func (c *Client) UpdateFederatedCredential(ctx context.Context, principalID, credentialID string, req *UpdateFederatedCredentialRequest) (*FederatedCredential, error) {
	return dataCall[FederatedCredential](c, ctx, "PATCH", federatedCredentialPath(principalID, credentialID), req)
}

// DeleteFederatedCredential deletes a federated credential with its access tokens.
func (c *Client) DeleteFederatedCredential(ctx context.Context, principalID, credentialID string) error {
	return c.do(ctx, "DELETE", federatedCredentialPath(principalID, credentialID), nil, nil, nil)
}

func (c *Client) federatedCredentialStatus(ctx context.Context, principalID, credentialID, action string) (*FederatedCredentialStatusChange, error) {
	var out FederatedCredentialStatusChange
	if err := c.do(ctx, "POST", federatedCredentialPath(principalID, credentialID)+"/"+action, nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DisableFederatedCredential disables a federated credential and revokes its live access
// tokens.
func (c *Client) DisableFederatedCredential(ctx context.Context, principalID, credentialID string) (*FederatedCredentialStatusChange, error) {
	return c.federatedCredentialStatus(ctx, principalID, credentialID, "disable")
}

// EnableFederatedCredential enables a disabled federated credential.
func (c *Client) EnableFederatedCredential(ctx context.Context, principalID, credentialID string) (*FederatedCredentialStatusChange, error) {
	return c.federatedCredentialStatus(ctx, principalID, credentialID, "enable")
}

// TestFederatedCredential checks a workload token against a federated credential and
// reports each check. It issues nothing and does not use the token up.
func (c *Client) TestFederatedCredential(ctx context.Context, principalID, credentialID, workloadToken string) (*FederatedCredentialTestResult, error) {
	return dataCall[FederatedCredentialTestResult](c, ctx, "POST", federatedCredentialPath(principalID, credentialID)+"/test",
		map[string]string{"token": workloadToken})
}

// ---- The presented access token ----

// AccessTokenInfo describes the access token a service principal presented. It never
// contains the token.
type AccessTokenInfo struct {
	OrganizationID         string   `json:"organization_id"`
	PrincipalID            string   `json:"principal_id"`
	CredentialID           string   `json:"credential_id"`
	CredentialKind         string   `json:"credential_kind"` // key or federated
	TokenID                string   `json:"token_id"`
	ExpiresAt              string   `json:"expires_at"`
	Scopes                 []string `json:"scopes"`
	AllNetworks            bool     `json:"all_networks"`
	NetworkIDs             []string `json:"network_ids"`
	AnyTag                 bool     `json:"any_tag"`
	AssignableTags         []string `json:"assignable_tags"`
	AllowRegularEnrollment bool     `json:"allow_regular_enrollment"`
	FederatedIssuer        string   `json:"federated_issuer,omitempty"`
	FederatedSubject       string   `json:"federated_subject,omitempty"`
}

// GetAccessTokenInfo describes the caller's own access token: its principal, credential,
// effective grant and expiry. A member's session has no access token and gets an
// *APIError with status 404.
func (c *Client) GetAccessTokenInfo(ctx context.Context) (*AccessTokenInfo, error) {
	var out AccessTokenInfo
	if err := c.do(ctx, "GET", "/api/v1/access-token", nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
