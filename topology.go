package peercloak

import (
	"context"
	"fmt"
)

// Topology returns a TopologyService for the given network's connectivity
// template.
func (c *Client) Topology(networkID string) *TopologyService {
	return &TopologyService{client: c, networkID: networkID}
}

// TopologyService provides operations on a network's connectivity template:
// which pairs of nodes the controller automatically tunnels (mesh,
// hub-and-spoke, or manual). Visibility rules (VisibilityRulesService) remain
// the separate, earlier gate on which pairs are even permitted; a topology
// decides which permitted pairs it bothers to connect.
type TopologyService struct {
	client    *Client
	networkID string
}

// Get retrieves the network's current topology.
func (s *TopologyService) Get(ctx context.Context) (*Topology, error) {
	var resp struct {
		Data Topology `json:"data"`
	}
	path := fmt.Sprintf("/api/v1/networks/%s/topology", seg(s.networkID))
	if err := s.client.do(ctx, "GET", path, nil, nil, &resp); err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Set changes the network's topology. Pass DryRun: true to compute and
// return the plan without applying it — the recommended first call, since
// applying a plan that removes tunnels requires AllowRemovals: true in a
// follow-up request naming the same ExpectedVersion.
//
// ExpectedVersion must match the topology's current version (0 for a
// network that has never left manual mode), so a stale caller cannot
// silently overwrite a topology that changed since it last read it.
func (s *TopologyService) Set(ctx context.Context, req *SetTopologyRequest, dryRun bool) (*SetTopologyResult, error) {
	var resp struct {
		Data SetTopologyResult `json:"data"`
	}
	path := fmt.Sprintf("/api/v1/networks/%s/topology", seg(s.networkID))
	if dryRun {
		path += "?dry_run=true"
	}
	if err := s.client.do(ctx, "PUT", path, nil, req, &resp); err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// DeleteExclusion removes a node pair from the exclusion list, making it
// eligible for automatic connection again on the network's next reconcile.
func (s *TopologyService) DeleteExclusion(ctx context.Context, exclusionID string) error {
	path := fmt.Sprintf("/api/v1/networks/%s/topology/exclusions/%s", seg(s.networkID), seg(exclusionID))
	return s.client.do(ctx, "DELETE", path, nil, nil, nil)
}
