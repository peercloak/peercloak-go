package peercloak

import (
	"context"
	"encoding/json"
	"fmt"
)

// A workload issuer is an identity provider whose signed tokens an organization's trust
// rules accept: a CI platform (GitHub Actions, GitLab CI, HCP Terraform), a Kubernetes
// cluster, or another OIDC issuer. Its URL, kind and key source are fixed when it is
// created.

// WorkloadIssuer is a registered issuer.
type WorkloadIssuer struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	IssuerURL string `json:"issuer_url"`
	// Kind is github_actions, gitlab, hcp_terraform, kubernetes or generic.
	Kind string `json:"kind"`
	// KeySource is discovery (keys fetched from the issuer) or static (uploaded).
	KeySource string `json:"key_source"`
	// KeyIDs are the usable keys of an uploaded key set.
	KeyIDs    []string `json:"key_ids,omitempty"`
	CreatedBy string   `json:"created_by"`
	CreatedAt string   `json:"created_at"`
	UpdatedAt string   `json:"updated_at"`
}

// CreateWorkloadIssuerRequest registers an issuer. StaticJWKS is the issuer's public
// JSON Web Key Set, required for KeySource static and refused for discovery.
type CreateWorkloadIssuerRequest struct {
	Name       string          `json:"name"`
	IssuerURL  string          `json:"issuer_url"`
	Kind       string          `json:"kind"`
	KeySource  string          `json:"key_source"`
	StaticJWKS json.RawMessage `json:"static_jwks,omitempty"`
}

// UpdateWorkloadIssuerRequest renames an issuer or replaces an uploaded key set.
type UpdateWorkloadIssuerRequest struct {
	Name       *string         `json:"name,omitempty"`
	StaticJWKS json.RawMessage `json:"static_jwks,omitempty"`
}

const workloadIssuersPath = "/api/v1/workload-issuers"

// ListWorkloadIssuers lists the organization's issuers.
func (c *Client) ListWorkloadIssuers(ctx context.Context) ([]*WorkloadIssuer, error) {
	var resp struct {
		Data []*WorkloadIssuer `json:"data"`
	}
	if err := c.do(ctx, "GET", workloadIssuersPath, nil, nil, &resp); err != nil {
		return nil, err
	}
	return resp.Data, nil
}

// GetWorkloadIssuer returns one issuer.
func (c *Client) GetWorkloadIssuer(ctx context.Context, id string) (*WorkloadIssuer, error) {
	var resp struct {
		Data WorkloadIssuer `json:"data"`
	}
	if err := c.do(ctx, "GET", fmt.Sprintf("%s/%s", workloadIssuersPath, seg(id)), nil, nil, &resp); err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// CreateWorkloadIssuer registers an issuer. A discovery issuer's keys are fetched when it
// is saved; a failure is an *APIError with status 422 saying why.
func (c *Client) CreateWorkloadIssuer(ctx context.Context, req *CreateWorkloadIssuerRequest) (*WorkloadIssuer, error) {
	var resp struct {
		Data WorkloadIssuer `json:"data"`
	}
	if err := c.do(ctx, "POST", workloadIssuersPath, nil, req, &resp); err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// UpdateWorkloadIssuer renames an issuer or replaces its uploaded key set.
func (c *Client) UpdateWorkloadIssuer(ctx context.Context, id string, req *UpdateWorkloadIssuerRequest) (*WorkloadIssuer, error) {
	var resp struct {
		Data WorkloadIssuer `json:"data"`
	}
	if err := c.do(ctx, "PATCH", fmt.Sprintf("%s/%s", workloadIssuersPath, seg(id)), nil, req, &resp); err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// DeleteWorkloadIssuer deletes an issuer no rule uses; one in use is an *APIError with
// status 409.
func (c *Client) DeleteWorkloadIssuer(ctx context.Context, id string) error {
	return c.do(ctx, "DELETE", fmt.Sprintf("%s/%s", workloadIssuersPath, seg(id)), nil, nil, nil)
}
