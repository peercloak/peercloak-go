package peercloak

import (
	"context"
	"fmt"
)

// VisibilityRules returns a VisibilityRulesService for the given network.
func (c *Client) VisibilityRules(networkID string) *VisibilityRulesService {
	return &VisibilityRulesService{client: c, networkID: networkID}
}

// VisibilityRulesService provides operations on node visibility rules within a
// network. Visibility rules decide which pairs of nodes may be tunneled together —
// a coarser, earlier gate than ACL policy, which decides what traffic an
// already-tunneled pair may exchange. See PoliciesService for the latter.
type VisibilityRulesService struct {
	client    *Client
	networkID string
}

// Create creates a new visibility rule.
func (s *VisibilityRulesService) Create(ctx context.Context, req *CreateVisibilityRuleRequest) (*VisibilityRule, error) {
	var resp struct {
		Data VisibilityRule `json:"data"`
	}
	path := fmt.Sprintf("/api/v1/networks/%s/visibility-rules", seg(s.networkID))
	if err := s.client.do(ctx, "POST", path, nil, req, &resp); err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// List returns all visibility rules for the network, ordered by priority.
//
// The controller does not paginate this endpoint (visibility rule counts per
// network are expected to stay small, like ACL policies). It still reports a total
// via CursorMeta.Total so a caller can distinguish "no rules" from "rules exist but
// none fit a filter" without a second request.
func (s *VisibilityRulesService) List(ctx context.Context) ([]*VisibilityRule, *CursorMeta, error) {
	var resp struct {
		Data []VisibilityRule `json:"data"`
		Meta CursorMeta       `json:"meta"`
	}
	path := fmt.Sprintf("/api/v1/networks/%s/visibility-rules", seg(s.networkID))
	if err := s.client.do(ctx, "GET", path, nil, nil, &resp); err != nil {
		return nil, nil, err
	}

	rules := make([]*VisibilityRule, len(resp.Data))
	for i := range resp.Data {
		rules[i] = &resp.Data[i]
	}
	return rules, &resp.Meta, nil
}

// Update modifies an existing visibility rule.
func (s *VisibilityRulesService) Update(ctx context.Context, ruleID string, req *UpdateVisibilityRuleRequest) (*VisibilityRule, error) {
	var resp struct {
		Data VisibilityRule `json:"data"`
	}
	path := fmt.Sprintf("/api/v1/networks/%s/visibility-rules/%s", seg(s.networkID), seg(ruleID))
	if err := s.client.do(ctx, "PUT", path, nil, req, &resp); err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Delete removes a visibility rule.
func (s *VisibilityRulesService) Delete(ctx context.Context, ruleID string) error {
	path := fmt.Sprintf("/api/v1/networks/%s/visibility-rules/%s", seg(s.networkID), seg(ruleID))
	return s.client.do(ctx, "DELETE", path, nil, nil, nil)
}
