package peercloak

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
)

// Tunnels returns a TunnelsService for the given network.
func (c *Client) Tunnels(networkID string) *TunnelsService {
	return &TunnelsService{client: c, networkID: networkID}
}

// TunnelsService provides operations on tunnels within a network.
type TunnelsService struct {
	client    *Client
	networkID string
}

// Create creates a tunnel between two nodes.
func (s *TunnelsService) Create(ctx context.Context, req *CreateTunnelRequest) (*Tunnel, error) {
	var resp struct {
		Data Tunnel `json:"data"`
	}
	path := fmt.Sprintf("/api/v1/networks/%s/tunnels", seg(s.networkID))
	if err := s.client.do(ctx, "POST", path, nil, req, &resp); err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Get retrieves a tunnel by ID.
func (s *TunnelsService) Get(ctx context.Context, tunnelID string) (*Tunnel, error) {
	var resp struct {
		Data Tunnel `json:"data"`
	}
	path := fmt.Sprintf("/api/v1/networks/%s/tunnels/%s", seg(s.networkID), seg(tunnelID))
	if err := s.client.do(ctx, "GET", path, nil, nil, &resp); err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// List returns a paginated list of tunnels.
func (s *TunnelsService) List(ctx context.Context, opts *ListOptions) ([]*Tunnel, *CursorMeta, error) {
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
		Data []Tunnel   `json:"data"`
		Meta CursorMeta `json:"meta"`
	}
	path := fmt.Sprintf("/api/v1/networks/%s/tunnels", seg(s.networkID))
	if err := s.client.do(ctx, "GET", path, query, nil, &resp); err != nil {
		return nil, nil, err
	}

	tunnels := make([]*Tunnel, len(resp.Data))
	for i := range resp.Data {
		tunnels[i] = &resp.Data[i]
	}
	return tunnels, &resp.Meta, nil
}

// Delete removes a tunnel.
func (s *TunnelsService) Delete(ctx context.Context, tunnelID string) error {
	path := fmt.Sprintf("/api/v1/networks/%s/tunnels/%s", seg(s.networkID), seg(tunnelID))
	return s.client.do(ctx, "DELETE", path, nil, nil, nil)
}
