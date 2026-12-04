package peercloak

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
)

// Nodes returns a NodesService for the given network.
func (c *Client) Nodes(networkID string) *NodesService {
	return &NodesService{client: c, networkID: networkID}
}

// NodesService provides operations on nodes within a network.
type NodesService struct {
	client    *Client
	networkID string
}

// Create registers a new node in the network.
func (s *NodesService) Create(ctx context.Context, req *CreateNodeRequest) (*Node, error) {
	var resp struct {
		Data Node `json:"data"`
	}
	path := fmt.Sprintf("/api/v1/networks/%s/nodes", seg(s.networkID))
	if err := s.client.do(ctx, "POST", path, nil, req, &resp); err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// SetExitNode turns a node's exit node role on or off and stores its settings. It
// needs the node-management permission.
func (s *NodesService) SetExitNode(ctx context.Context, nodeID string, req *SetExitNodeRequest) (*ExitNodeResult, error) {
	var resp struct {
		Data ExitNodeResult `json:"data"`
	}
	path := fmt.Sprintf("/api/v1/networks/%s/nodes/%s", seg(s.networkID), seg(nodeID))
	if err := s.client.do(ctx, "PATCH", path, nil, req, &resp); err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Get retrieves a node by ID.
func (s *NodesService) Get(ctx context.Context, nodeID string) (*Node, error) {
	var resp struct {
		Data Node `json:"data"`
	}
	path := fmt.Sprintf("/api/v1/networks/%s/nodes/%s", seg(s.networkID), seg(nodeID))
	if err := s.client.do(ctx, "GET", path, nil, nil, &resp); err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// List returns a paginated list of nodes.
func (s *NodesService) List(ctx context.Context, opts *ListNodesOptions) ([]*Node, *CursorMeta, error) {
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
		if opts.Status != "" {
			query.Set("filter[status]", opts.Status)
		}
		if opts.Tag != "" {
			query.Set("filter[tag]", opts.Tag)
		}
		if opts.RegistrationTokenID != "" {
			query.Set("registration_token_id", opts.RegistrationTokenID)
		}
		if opts.EnrolledBy != "" {
			query.Set("enrolled_by", opts.EnrolledBy)
		}
	}

	var resp struct {
		Data []Node     `json:"data"`
		Meta CursorMeta `json:"meta"`
	}
	path := fmt.Sprintf("/api/v1/networks/%s/nodes", seg(s.networkID))
	if err := s.client.do(ctx, "GET", path, query, nil, &resp); err != nil {
		return nil, nil, err
	}

	nodes := make([]*Node, len(resp.Data))
	for i := range resp.Data {
		nodes[i] = &resp.Data[i]
	}
	return nodes, &resp.Meta, nil
}

// Delete removes a node.
func (s *NodesService) Delete(ctx context.Context, nodeID string) error {
	path := fmt.Sprintf("/api/v1/networks/%s/nodes/%s", seg(s.networkID), seg(nodeID))
	return s.client.do(ctx, "DELETE", path, nil, nil, nil)
}

// UpdateMetadata replaces a node's tag map. Enrolled nodes start with no tags; this is how an operator assigns
// them after the fact, e.g. to make a node eligible as a topology hub.
func (s *NodesService) UpdateMetadata(ctx context.Context, nodeID string, metadata map[string]string) (*Node, error) {
	var resp struct {
		Data Node `json:"data"`
	}
	path := fmt.Sprintf("/api/v1/networks/%s/nodes/%s/metadata", seg(s.networkID), seg(nodeID))
	req := UpdateNodeMetadataRequest{Metadata: metadata}
	if err := s.client.do(ctx, "PUT", path, nil, req, &resp); err != nil {
		return nil, err
	}
	return &resp.Data, nil
}
