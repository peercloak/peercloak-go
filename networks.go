package peercloak

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
)

// Networks returns a NetworksService for interacting with networks.
func (c *Client) Networks() *NetworksService {
	return &NetworksService{client: c}
}

// NetworksService provides operations on networks.
type NetworksService struct {
	client *Client
}

// Create creates a new network.
func (s *NetworksService) Create(ctx context.Context, req *CreateNetworkRequest) (*Network, error) {
	var resp struct {
		Data Network `json:"data"`
	}
	if err := s.client.do(ctx, "POST", "/api/v1/networks", nil, req, &resp); err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Get retrieves a network by ID.
func (s *NetworksService) Get(ctx context.Context, id string) (*Network, error) {
	var resp struct {
		Data Network `json:"data"`
	}
	if err := s.client.do(ctx, "GET", fmt.Sprintf("/api/v1/networks/%s", seg(id)), nil, nil, &resp); err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// List returns a paginated list of networks.
func (s *NetworksService) List(ctx context.Context, opts *ListOptions) ([]*Network, *CursorMeta, error) {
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
		Data []Network  `json:"data"`
		Meta CursorMeta `json:"meta"`
	}
	if err := s.client.do(ctx, "GET", "/api/v1/networks", query, nil, &resp); err != nil {
		return nil, nil, err
	}

	networks := make([]*Network, len(resp.Data))
	for i := range resp.Data {
		networks[i] = &resp.Data[i]
	}
	return networks, &resp.Meta, nil
}

// Delete deletes a network by ID.
func (s *NetworksService) Delete(ctx context.Context, id string) error {
	return s.client.do(ctx, "DELETE", fmt.Sprintf("/api/v1/networks/%s", seg(id)), nil, nil, nil)
}

// ApplyDesiredState applies the desired state to a network atomically.
func (s *NetworksService) ApplyDesiredState(ctx context.Context, networkID string, state *DesiredState) (*DesiredStateDiff, error) {
	var resp struct {
		Data DesiredStateDiff `json:"data"`
	}
	if err := s.client.do(ctx, "PUT", fmt.Sprintf("/api/v1/networks/%s/desired-state", seg(networkID)), nil, state, &resp); err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// ListAll returns an iterator over all networks, fetching them a page at a time.
func (s *NetworksService) ListAll(ctx context.Context, sort string) *NetworkIterator {
	return &NetworkIterator{
		fetch: func(cursor string) ([]*Network, *CursorMeta, error) {
			return s.List(ctx, &ListOptions{Cursor: cursor, Limit: 100, Sort: sort})
		},
	}
}

// NetworkIterator pages through networks; ListAll returns one. Call Next until it
// returns nil, nil.
type NetworkIterator struct {
	fetch  func(cursor string) ([]*Network, *CursorMeta, error)
	cursor string
	done   bool
	buf    []*Network
	bufIdx int
}

// Next returns the next network in the iteration.
// Returns nil, nil when iteration is complete.
func (it *NetworkIterator) Next() (*Network, error) {
	if it.bufIdx < len(it.buf) {
		n := it.buf[it.bufIdx]
		it.bufIdx++
		return n, nil
	}

	if it.done {
		return nil, nil
	}

	networks, meta, err := it.fetch(it.cursor)
	if err != nil {
		return nil, err
	}

	if len(networks) == 0 || !meta.HasMore {
		it.done = true
		if len(networks) == 0 {
			return nil, nil
		}
	}

	it.buf = networks
	it.bufIdx = 1
	it.cursor = meta.NextCursor

	return networks[0], nil
}
