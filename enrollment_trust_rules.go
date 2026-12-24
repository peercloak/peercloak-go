package peercloak

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// An enrolment trust rule lets workloads whose token from an issuer satisfies it
// exchange that token for one ephemeral registration token for the rule's network, with
// the rule's tags. The workload requests its token with the rule's Audience.

// TrustCondition requires a claim to have one of Values. Claim is a path of object
// keys, one per segment, never split on dots. Match is exact (the default) or glob,
// where "*" matches any run of characters.
type TrustCondition struct {
	Claim  []string `json:"claim"`
	Values []string `json:"values"`
	Match  string   `json:"match,omitempty"`
}

// TrustRule is an enrolment trust rule.
type TrustRule struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	IssuerID  string `json:"issuer_id"`
	NetworkID string `json:"network_id"`
	// Audience is what the workload must request its token for.
	Audience               string            `json:"audience"`
	Subject                *string           `json:"subject,omitempty"`
	SubjectMatch           string            `json:"subject_match"`
	Conditions             []TrustCondition  `json:"conditions"`
	NodeMetadata           map[string]string `json:"node_metadata,omitempty"`
	AllowPullRequestEvents bool              `json:"allow_pull_request_events"`
	MaxEnrollmentsPerHour  int               `json:"max_enrollments_per_hour"`
	MaxTokenAgeSeconds     int               `json:"max_token_age_seconds"`
	Enabled                bool              `json:"enabled"`
	CreatedBy              string            `json:"created_by"`
	CreatorIsMember        bool              `json:"creator_is_member"`
	CreatedAt              string            `json:"created_at"`
	UpdatedAt              string            `json:"updated_at"`
	LastAcceptedAt         *string           `json:"last_accepted_at,omitempty"`
	LastRefusedAt          *string           `json:"last_refused_at,omitempty"`
	LastRefusedReason      *string           `json:"last_refused_reason,omitempty"`
	// Warnings come with a created or changed rule: ways it may accept more than meant.
	Warnings []Warning `json:"warnings,omitempty"`
}

// TrustRuleFields are a rule's changeable fields. Nil leaves a field as it is. An empty,
// non-nil NodeMetadata is sent, so an update with map[string]string{} removes every tag.
type TrustRuleFields struct {
	Name                   *string           `json:"name,omitempty"`
	Subject                *string           `json:"subject,omitempty"`
	SubjectMatch           *string           `json:"subject_match,omitempty"`
	Conditions             *[]TrustCondition `json:"conditions,omitempty"`
	NodeMetadata           map[string]string `json:"node_metadata,omitempty"`
	AllowPullRequestEvents *bool             `json:"allow_pull_request_events,omitempty"`
	MaxEnrollmentsPerHour  *int              `json:"max_enrollments_per_hour,omitempty"`
	MaxTokenAgeSeconds     *int              `json:"max_token_age_seconds,omitempty"`
	Enabled                *bool             `json:"enabled,omitempty"`
}

// CreateTrustRuleRequest creates a rule. The issuer and the network are fixed.
type CreateTrustRuleRequest struct {
	IssuerID  string `json:"issuer_id"`
	NetworkID string `json:"network_id"`
	TrustRuleFields
}

// trustRuleFieldsJSON is TrustRuleFields without its MarshalJSON method.
type trustRuleFieldsJSON TrustRuleFields

// nodeMetadataJSON is what a request sends as node_metadata: nil leaves it out, and an
// empty map, which omitempty would drop, is sent as {}.
func nodeMetadataJSON(m map[string]string) *map[string]string {
	if m == nil {
		return nil
	}
	return &m
}

// MarshalJSON sends NodeMetadata whenever it is not nil, empty included.
func (f TrustRuleFields) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		trustRuleFieldsJSON
		NodeMetadata *map[string]string `json:"node_metadata,omitempty"`
	}{trustRuleFieldsJSON(f), nodeMetadataJSON(f.NodeMetadata)})
}

// MarshalJSON sends the issuer, the network and the fields; without it the embedded
// fields' MarshalJSON would leave the issuer and the network out.
func (r CreateTrustRuleRequest) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		IssuerID  string `json:"issuer_id"`
		NetworkID string `json:"network_id"`
		trustRuleFieldsJSON
		NodeMetadata *map[string]string `json:"node_metadata,omitempty"`
	}{r.IssuerID, r.NetworkID, trustRuleFieldsJSON(r.TrustRuleFields), nodeMetadataJSON(r.NodeMetadata)})
}

// TrustRuleTestResult is each check a token passed or failed under a rule.
type TrustRuleTestResult struct {
	Accepted bool   `json:"accepted"`
	Reason   string `json:"reason,omitempty"`
	Checks   []struct {
		Name   string `json:"name"`
		Passed bool   `json:"passed"`
		Detail string `json:"detail,omitempty"`
	} `json:"checks"`
	Hint string `json:"hint,omitempty"`
}

const trustRulesPath = "/api/v1/enrollment-trust-rules"

func dataCall[T any](c *Client, ctx context.Context, method, path string, body any) (*T, error) {
	var resp struct {
		Data T `json:"data"`
	}
	if err := c.do(ctx, method, path, nil, body, &resp); err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// ListTrustRules lists the organization's rules.
func (c *Client) ListTrustRules(ctx context.Context) ([]*TrustRule, error) {
	out, err := dataCall[[]*TrustRule](c, ctx, "GET", trustRulesPath, nil)
	if err != nil {
		return nil, err
	}
	return *out, nil
}

// GetTrustRule returns one rule.
func (c *Client) GetTrustRule(ctx context.Context, id string) (*TrustRule, error) {
	return dataCall[TrustRule](c, ctx, "GET", trustRulesPath+"/"+seg(id), nil)
}

// CreateTrustRule creates a rule. A rule too broad to be safe is an *APIError with
// status 422 saying why.
func (c *Client) CreateTrustRule(ctx context.Context, req *CreateTrustRuleRequest) (*TrustRule, error) {
	return dataCall[TrustRule](c, ctx, "POST", trustRulesPath, req)
}

// UpdateTrustRule changes, enables or disables a rule. Disabling it deletes the
// registration tokens it minted that were not used yet.
func (c *Client) UpdateTrustRule(ctx context.Context, id string, req *TrustRuleFields) (*TrustRule, error) {
	return dataCall[TrustRule](c, ctx, "PATCH", trustRulesPath+"/"+seg(id), req)
}

// DeleteTrustRule deletes a rule. Nodes it enrolled are not removed: find them with
// ListNodesOptions.EnrolledBy "workload:<rule id>".
func (c *Client) DeleteTrustRule(ctx context.Context, id string) error {
	return c.do(ctx, "DELETE", trustRulesPath+"/"+seg(id), nil, nil, nil)
}

// TestTrustRule checks a workload token against a rule and reports each check. It mints
// nothing and does not use the token up.
func (c *Client) TestTrustRule(ctx context.Context, id, workloadToken string) (*TrustRuleTestResult, error) {
	return dataCall[TrustRuleTestResult](c, ctx, "POST", fmt.Sprintf("%s/%s/test", trustRulesPath, seg(id)),
		map[string]string{"token": workloadToken})
}

// ExchangedToken is a registration token an exchange minted: single use, ephemeral and
// short-lived; ExpiresAt says when it expires. Pass Token to `peercloak up --auth-key-file`.
type ExchangedToken struct {
	Token            string `json:"token"`
	ExpiresAt        string `json:"expires_at"`
	NetworkID        string `json:"network_id"`
	Ephemeral        bool   `json:"ephemeral"`
	ReapAfterSeconds int    `json:"reap_after_seconds"`
}

// ExchangeEnrollmentToken exchanges a workload's identity token for an ephemeral
// registration token under a trust rule. It is a package function because the exchange
// takes no API credential: the workload token is the authority. baseURL is the
// PeerCloak API URL; httpClient may be nil, and the SDK's client then follows no
// redirect (ErrRedirectRefused); a client passed in keeps its own redirect policy. A
// refusal is an *APIError with status 401 whatever the reason; 429 means the rule's
// rate limit, and 503 a fault worth retrying.
func ExchangeEnrollmentToken(ctx context.Context, httpClient *http.Client, baseURL, ruleID, workloadToken string) (*ExchangedToken, error) {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second, CheckRedirect: refuseRedirects}
	}
	u, err := url.Parse(strings.TrimRight(baseURL, "/") + "/api/v1/enroll/oidc")
	if err != nil {
		return nil, fmt.Errorf("parse URL: %w", err)
	}
	if err := requireSecureURL(u); err != nil {
		return nil, err
	}
	body, err := json.Marshal(map[string]string{"rule_id": ruleID, "token": workloadToken})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()
	raw, err := readLimited(resp.Body, maxResponseBytes)
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, parseAPIError(resp.StatusCode, raw)
	}
	var out ExchangedToken
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return &out, nil
}
