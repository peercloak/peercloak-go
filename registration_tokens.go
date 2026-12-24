package peercloak

import (
	"context"
	"fmt"
)

// A registration token lets a device join a network as one node (peercloak up
// --auth-key-file). An ephemeral token's node is removed automatically after it has been
// offline for a while, which suits CI runners and autoscaled workloads. A reusable
// ephemeral token adds a node at each use until it expires, is revoked or reaches its use
// limit.

// CreateRegistrationTokenRequest describes the token to mint.
type CreateRegistrationTokenRequest struct {
	// TTLSeconds is how long the token can enrol a node. Zero sends 3600 (one hour).
	// At most 86400, or 30 days for a reusable token.
	TTLSeconds int
	// Ephemeral makes the node ephemeral. Refused with 403 while the organization's
	// ephemeral nodes feature is off.
	Ephemeral bool
	// Metadata is the tags the node starts with. Needs permission to manage nodes.
	Metadata map[string]string
	// Reusable lets the token register a node at each use. Ephemeral tokens only.
	Reusable bool
	// MaxUses limits a reusable token's uses (1 to 10,000); nil is no limit.
	MaxUses *int
}

// Warning is advice returned with a successful response.
type Warning struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// RegistrationToken is a minted or listed registration token.
type RegistrationToken struct {
	ID        string `json:"id"`
	NetworkID string `json:"network_id"`
	// Token is the value a device presents to join. It is returned only when the token
	// is created; keep it secret.
	Token     string `json:"token,omitempty"`
	NodeID    string `json:"node_id,omitempty"`
	ExpiresAt string `json:"expires_at"`
	CreatedAt string `json:"created_at"`
	Ephemeral bool   `json:"ephemeral"`
	// Metadata is the tags the created node starts with.
	Metadata map[string]string `json:"metadata,omitempty"`
	// ReapAfterSeconds, on a created ephemeral token, is how long its node may stay
	// offline before it is removed.
	ReapAfterSeconds int  `json:"reap_after_seconds,omitempty"`
	Reusable         bool `json:"reusable"`
	MaxUses          *int `json:"max_uses,omitempty"`
	Uses             int  `json:"uses"`
	// Warnings come with a created token, such as manual_topology: the network has no
	// mesh or hub-and-spoke template, so the node gets no tunnels until some are added.
	Warnings []Warning `json:"warnings,omitempty"`
}

// defaultRegistrationTokenTTL is sent when the request leaves TTLSeconds at zero: the
// API refuses ttl_seconds below 60.
const defaultRegistrationTokenTTL = 3600

// CreateRegistrationToken mints a registration token for a network.
func (c *Client) CreateRegistrationToken(ctx context.Context, networkID string, req *CreateRegistrationTokenRequest) (*RegistrationToken, error) {
	if req == nil {
		req = &CreateRegistrationTokenRequest{}
	}
	ttl := req.TTLSeconds
	if ttl == 0 {
		ttl = defaultRegistrationTokenTTL
	}
	body := struct {
		TTLSeconds int               `json:"ttl_seconds"`
		Ephemeral  bool              `json:"ephemeral,omitempty"`
		Metadata   map[string]string `json:"metadata,omitempty"`
		Reusable   bool              `json:"reusable,omitempty"`
		MaxUses    *int              `json:"max_uses,omitempty"`
	}{ttl, req.Ephemeral, req.Metadata, req.Reusable, req.MaxUses}
	var resp struct {
		Data RegistrationToken `json:"data"`
	}
	path := fmt.Sprintf("/api/v1/networks/%s/registration-tokens", seg(networkID))
	if err := c.do(ctx, "POST", path, nil, body, &resp); err != nil {
		return nil, err
	}
	return &resp.Data, nil
}
