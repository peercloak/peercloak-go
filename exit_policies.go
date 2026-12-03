package peercloak

import (
	"context"
	"encoding/json"
	"fmt"
)

// ExitPolicies returns an ExitPoliciesService for the given network.
func (c *Client) ExitPolicies(networkID string) *ExitPoliciesService {
	return &ExitPoliciesService{client: c, networkID: networkID}
}

// ExitPoliciesService manages a network's exit policies: which exit nodes its clients
// use, in what order, and what happens when none of them works.
//
// Enforcement is by the PeerCloak app on each device. It cannot stop a modified or
// third-party WireGuard client.
type ExitPoliciesService struct {
	client    *Client
	networkID string
}

// ExitPolicyScope selects the clients a policy governs: Kind "network", or "tag" with
// Value "key" or "key=value".
type ExitPolicyScope struct {
	Kind  string `json:"kind"`
	Value string `json:"value,omitempty"`
}

// ExitNotify says who is told about a policy's incidents. Nil fields take their
// defaults.
type ExitNotify struct {
	Webhook *bool `json:"webhook,omitempty"`
	// Email is "off", "owners_admins" or a list of member addresses; see EmailKeyword
	// and EmailAddresses.
	Email  json.RawMessage `json:"email,omitempty"`
	Banner *bool           `json:"banner,omitempty"`
	Events *[]string       `json:"events,omitempty"`
}

// EmailKeyword is the Email value "off" or "owners_admins".
func EmailKeyword(keyword string) json.RawMessage {
	b, _ := json.Marshal(keyword)
	return b
}

// EmailAddresses is an Email value listing addresses of organization members.
func EmailAddresses(addresses ...string) json.RawMessage {
	if addresses == nil {
		addresses = []string{}
	}
	b, _ := json.Marshal(addresses)
	return b
}

// ExitPolicyFields are the settable fields of a policy beyond its name, scope and mode.
// A nil field takes its default on create and keeps its stored value on update.
type ExitPolicyFields struct {
	// Exits are exit node IDs in order: the primary, then the backups.
	Exits                *[]string   `json:"exits,omitempty"`
	UsersMayOverride     *bool       `json:"users_may_override,omitempty"`
	LANCIDRs             *[]string   `json:"lan_cidrs,omitempty"`
	FailClosed           *bool       `json:"fail_closed,omitempty"`
	Strict               *bool       `json:"strict,omitempty"`
	FailbackAfterSeconds *int        `json:"failback_after_seconds,omitempty"`
	AllowRulePriority    *int        `json:"allow_rule_priority,omitempty"`
	DebounceSeconds      *int        `json:"debounce_seconds,omitempty"`
	IncidentMinClients   *int        `json:"incident_min_clients,omitempty"`
	ManageAllowRule      *bool       `json:"manage_allow_rule,omitempty"`
	Notify               *ExitNotify `json:"notify,omitempty"`
	// CreateBaselineAllow is required when the network has no access rules and the
	// write would add the first: true also creates a rule that keeps all traffic
	// allowed, false denies what no rule allows.
	CreateBaselineAllow *bool `json:"create_baseline_allow,omitempty"`
}

// CreateExitPolicyRequest describes a new policy. Mode is "optional", "default" or
// "required".
type CreateExitPolicyRequest struct {
	Name  string          `json:"name"`
	Scope ExitPolicyScope `json:"scope"`
	Mode  string          `json:"mode"`
	ExitPolicyFields
}

// UpdateExitPolicyRequest changes the fields it sets.
type UpdateExitPolicyRequest struct {
	Name  *string          `json:"name,omitempty"`
	Scope *ExitPolicyScope `json:"scope,omitempty"`
	Mode  *string          `json:"mode,omitempty"`
	ExitPolicyFields
}

// PreviewExitPolicyRequest checks a policy without saving it. With PolicyID set it is
// checked as a replacement of that policy.
type PreviewExitPolicyRequest struct {
	PolicyID string `json:"policy_id,omitempty"`
	CreateExitPolicyRequest
}

// ExitPolicy is a stored policy.
type ExitPolicy struct {
	ID                   string          `json:"id"`
	NetworkID            string          `json:"network_id"`
	Name                 string          `json:"name"`
	Scope                ExitPolicyScope `json:"scope"`
	Mode                 string          `json:"mode"`
	UsersMayOverride     bool            `json:"users_may_override"`
	Exits                []string        `json:"exits"`
	LANCIDRs             []string        `json:"lan_cidrs"`
	FailClosed           bool            `json:"fail_closed"`
	Strict               bool            `json:"strict"`
	FailbackAfterSeconds int             `json:"failback_after_seconds"`
	AllowRulePriority    int             `json:"allow_rule_priority"`
	DebounceSeconds      int             `json:"debounce_seconds"`
	IncidentMinClients   int             `json:"incident_min_clients"`
	ManageAllowRule      bool            `json:"manage_allow_rule"`
	Notify               ExitNotify      `json:"notify"`
	Version              int64           `json:"version"`
	CreatedBy            string          `json:"created_by"`
	CreatedAt            string          `json:"created_at"`
	UpdatedAt            string          `json:"updated_at"`
	EffectiveState       ExitPolicyState `json:"effective_state"`
	// Warnings is what will keep the policy from doing what it says.
	Warnings []string `json:"warnings"`
}

// ExitPolicyState is how a policy stands now: its exits, in the policy's order, and
// its open incidents.
type ExitPolicyState struct {
	Exits     []ExitPolicyExitState `json:"exits"`
	Incidents []ExitIncident        `json:"incidents"`
}

// ExitPolicyExitState is one exit of a policy.
type ExitPolicyExitState struct {
	NodeID    string `json:"node_id"`
	Name      string `json:"name"`
	Status    string `json:"status"`
	ExitState string `json:"exit_state"`
	// Available is whether the exit can be used; each client also checks that it can
	// reach it. UnavailableReason says why not, for example "exit_offline".
	Available         bool   `json:"available"`
	UnavailableReason string `json:"unavailable_reason,omitempty"`
	// ActiveClients counts online devices that last reported using this exit under
	// the policy.
	ActiveClients int `json:"active_clients"`
}

// ExitPolicyPreview is what saving a policy would mean.
type ExitPolicyPreview struct {
	CoveredNodes []ExitPolicyNode `json:"covered_nodes"`
	// ManagedRules are the access rules the policy would own. A new one has no ID.
	ManagedRules []Policy `json:"managed_rules"`
	Warnings     []string `json:"warnings"`
}

// ExitPolicyNode names a node.
type ExitPolicyNode struct {
	NodeID string `json:"node_id"`
	Name   string `json:"name"`
}

func (s *ExitPoliciesService) path() string {
	return fmt.Sprintf("/api/v1/networks/%s/exit-policies", seg(s.networkID))
}

func (s *ExitPoliciesService) policy(ctx context.Context, method, path string, body any) (*ExitPolicy, error) {
	var resp struct {
		Data ExitPolicy `json:"data"`
	}
	if err := s.client.do(ctx, method, path, nil, body, &resp); err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Create creates a policy.
func (s *ExitPoliciesService) Create(ctx context.Context, req *CreateExitPolicyRequest) (*ExitPolicy, error) {
	return s.policy(ctx, "POST", s.path(), req)
}

// List returns the network's policies, oldest first.
func (s *ExitPoliciesService) List(ctx context.Context) ([]*ExitPolicy, error) {
	var resp struct {
		Data []*ExitPolicy `json:"data"`
	}
	if err := s.client.do(ctx, "GET", s.path(), nil, nil, &resp); err != nil {
		return nil, err
	}
	return resp.Data, nil
}

// Get returns one policy.
func (s *ExitPoliciesService) Get(ctx context.Context, policyID string) (*ExitPolicy, error) {
	return s.policy(ctx, "GET", s.path()+"/"+seg(policyID), nil)
}

// Update changes a policy.
func (s *ExitPoliciesService) Update(ctx context.Context, policyID string, req *UpdateExitPolicyRequest) (*ExitPolicy, error) {
	return s.policy(ctx, "PATCH", s.path()+"/"+seg(policyID), req)
}

// Delete removes a policy and returns it as it last was, with any warnings about what
// its removal changes.
func (s *ExitPoliciesService) Delete(ctx context.Context, policyID string) (*ExitPolicy, error) {
	return s.policy(ctx, "DELETE", s.path()+"/"+seg(policyID), nil)
}

// Preview validates a policy and returns what saving it would mean. Nothing is written.
func (s *ExitPoliciesService) Preview(ctx context.Context, req *PreviewExitPolicyRequest) (*ExitPolicyPreview, error) {
	var resp struct {
		Data ExitPolicyPreview `json:"data"`
	}
	if err := s.client.do(ctx, "POST", s.path()+"/preview", nil, req, &resp); err != nil {
		return nil, err
	}
	return &resp.Data, nil
}
