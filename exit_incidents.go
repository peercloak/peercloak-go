package peercloak

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
)

// ExitIncident is a condition of an exit policy or a relay that is open until its cause
// is gone.
type ExitIncident struct {
	ID        string `json:"id"`
	NetworkID string `json:"network_id"`
	// Kind is exit.failover, exit.unreachable, exit.policy_cannot_hold or relay.down.
	Kind string `json:"kind"`
	// Status is open or resolved.
	Status     string `json:"status"`
	PolicyID   string `json:"policy_id,omitempty"`
	PolicyName string `json:"policy_name,omitempty"`
	RelayID    string `json:"relay_id,omitempty"`
	RelayName  string `json:"relay_name,omitempty"`
	// Reason is a code such as "exit_offline".
	Reason   string `json:"reason,omitempty"`
	Affected int    `json:"affected"`
	// ClientReasons is the number of affected devices for each reason code, such as
	// "exit_offline".
	ClientReasons map[string]int `json:"client_reasons,omitempty"`
	// Pending is set while nobody has been notified yet, and Banner when the dashboard
	// shows the incident.
	Pending        bool   `json:"pending"`
	Banner         bool   `json:"banner"`
	OpenedAt       string `json:"opened_at"`
	NotifiedAt     string `json:"notified_at,omitempty"`
	AcknowledgedAt string `json:"acknowledged_at,omitempty"`
	ResolvedAt     string `json:"resolved_at,omitempty"`
}

// ExitIncidentListOptions selects a page of incidents.
type ExitIncidentListOptions struct {
	// Status is "open", "resolved", or empty for both.
	Status string
	Cursor string
	// Limit is at most 100; zero takes the server's default.
	Limit int
}

// ExitIncidents returns the service for a network's exit and relay incidents.
func (c *Client) ExitIncidents(networkID string) *ExitIncidentsService {
	return &ExitIncidentsService{client: c, networkID: networkID}
}

// ExitIncidentsService reads and acknowledges a network's incidents.
type ExitIncidentsService struct {
	client    *Client
	networkID string
}

func (s *ExitIncidentsService) path() string {
	return fmt.Sprintf("/api/v1/networks/%s/exit-incidents", seg(s.networkID))
}

// List returns one page of incidents, newest first, and where the next one starts.
func (s *ExitIncidentsService) List(ctx context.Context, opts *ExitIncidentListOptions) ([]ExitIncident, CursorMeta, error) {
	query := url.Values{}
	if opts != nil {
		if opts.Status != "" {
			query.Set("status", opts.Status)
		}
		if opts.Cursor != "" {
			query.Set("cursor", opts.Cursor)
		}
		if opts.Limit > 0 {
			query.Set("limit", strconv.Itoa(opts.Limit))
		}
	}
	var resp struct {
		Data []ExitIncident `json:"data"`
		Meta CursorMeta     `json:"meta"`
	}
	if err := s.client.do(ctx, "GET", s.path(), query, nil, &resp); err != nil {
		return nil, CursorMeta{}, err
	}
	return resp.Data, resp.Meta, nil
}

// Acknowledge marks an incident as seen. It stays open until its cause is gone.
func (s *ExitIncidentsService) Acknowledge(ctx context.Context, incidentID string) (*ExitIncident, error) {
	var resp struct {
		Data ExitIncident `json:"data"`
	}
	path := s.path() + "/" + seg(incidentID) + "/acknowledge"
	if err := s.client.do(ctx, "POST", path, nil, nil, &resp); err != nil {
		return nil, err
	}
	return &resp.Data, nil
}
