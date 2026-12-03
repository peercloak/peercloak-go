package peercloak

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
)

// Policies returns a PoliciesService for the given network.
func (c *Client) Policies(networkID string) *PoliciesService {
	return &PoliciesService{client: c, networkID: networkID}
}

// PoliciesService provides operations on ACL policies within a network.
type PoliciesService struct {
	client    *Client
	networkID string
}

// Create creates a new policy.
func (s *PoliciesService) Create(ctx context.Context, req *CreatePolicyRequest) (*Policy, error) {
	var resp struct {
		Data Policy `json:"data"`
	}
	path := fmt.Sprintf("/api/v1/networks/%s/policies", seg(s.networkID))
	if err := s.client.do(ctx, "POST", path, nil, req, &resp); err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Get retrieves a policy by ID.
func (s *PoliciesService) Get(ctx context.Context, policyID string) (*Policy, error) {
	var resp struct {
		Data Policy `json:"data"`
	}
	path := fmt.Sprintf("/api/v1/networks/%s/policies/%s", seg(s.networkID), seg(policyID))
	if err := s.client.do(ctx, "GET", path, nil, nil, &resp); err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// List returns all policies for the network.
func (s *PoliciesService) List(ctx context.Context, opts *ListOptions) ([]*Policy, *CursorMeta, error) {
	query := url.Values{}
	if opts != nil {
		if opts.Cursor != "" {
			query.Set("cursor", opts.Cursor)
		}
		if opts.Limit > 0 {
			query.Set("limit", strconv.Itoa(opts.Limit))
		}
		if opts.Sort != "" {
			query.Set("sort", opts.Sort)
		}
	}

	var resp struct {
		Data []Policy   `json:"data"`
		Meta CursorMeta `json:"meta"`
	}
	path := fmt.Sprintf("/api/v1/networks/%s/policies", seg(s.networkID))
	if err := s.client.do(ctx, "GET", path, query, nil, &resp); err != nil {
		return nil, nil, err
	}

	policies := make([]*Policy, len(resp.Data))
	for i := range resp.Data {
		policies[i] = &resp.Data[i]
	}
	return policies, &resp.Meta, nil
}

// Update modifies an existing policy.
func (s *PoliciesService) Update(ctx context.Context, policyID string, req *UpdatePolicyRequest) (*Policy, error) {
	var resp struct {
		Data Policy `json:"data"`
	}
	path := fmt.Sprintf("/api/v1/networks/%s/policies/%s", seg(s.networkID), seg(policyID))
	if err := s.client.do(ctx, "PUT", path, nil, req, &resp); err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Delete removes a policy.
func (s *PoliciesService) Delete(ctx context.Context, policyID string) error {
	path := fmt.Sprintf("/api/v1/networks/%s/policies/%s", seg(s.networkID), seg(policyID))
	return s.client.do(ctx, "DELETE", path, nil, nil, nil)
}
