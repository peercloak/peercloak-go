package peercloak

import (
	"context"
	"fmt"
)

// A customer relay is a TURN relay, an exit node host, or both, that runs on an instance
// in the customer's own cloud account. A relay belongs to one network, or to the
// organization, in which case it serves every network of it.
//
// Registering a relay does not start an instance. It returns a single-use enrollment
// token that the instance needs on its first boot.

// Relay is a customer-deployed relay.
type Relay struct {
	ID string `json:"id"`
	// NetworkID is empty for an organization relay.
	NetworkID string `json:"network_id"`
	// Scope is network or organization.
	Scope  string `json:"scope"`
	Name   string `json:"name"`
	Region string `json:"region"`
	// Mode is relay, exit or both.
	Mode string `json:"mode"`
	// Status is pending, online or offline. StatusDetail says why a relay is offline.
	Status       string `json:"status"`
	StatusDetail string `json:"status_detail,omitempty"`
	PublicIP     string `json:"public_ip,omitempty"`
	RelayVersion string `json:"relay_version,omitempty"`
	// KeyGeneration is 0 until the relay first enrolls.
	KeyGeneration int `json:"key_generation"`
	// NodeID is the exit node of a relay of mode exit or both.
	NodeID     string `json:"node_id,omitempty"`
	EnrolledAt string `json:"enrolled_at,omitempty"`
	LastSeen   string `json:"last_seen,omitempty"`
	CreatedAt  string `json:"created_at"`
	// Inherited marks an organization relay listed under a network. It cannot be
	// changed through that network: use the organization calls.
	Inherited bool `json:"inherited,omitempty"`

	// Enrollment, ImageInfo and Warnings are set only on the relay that CreateRelay
	// and CreateOrgRelay return. Enrollment holds a secret.
	Enrollment *RelayEnrollment `json:"enrollment,omitempty"`
	// ImageInfo is nil when no relay image is published for the relay's region.
	ImageInfo *RelayImageInfo `json:"image_info,omitempty"`
	// Warnings says why ImageInfo is missing, and names conditions that will stop the
	// relay's exit node from carrying traffic.
	Warnings []string `json:"warnings,omitempty"`
}

// RelayEnrollment is a single-use enrollment token. The API does not return it again;
// NewRelayEnrollmentToken and NewOrgRelayEnrollmentToken issue a new one.
type RelayEnrollment struct {
	Token     string `json:"token"`
	ExpiresAt string `json:"expires_at"`
}

// RelayImageInfo names the newest published relay image in a relay's region.
type RelayImageInfo struct {
	// Version is the release of the relay image, and ClientVersion the PeerCloak
	// client release on it.
	Version       string `json:"version"`
	ClientVersion string `json:"client_version"`
	Region        string `json:"region"`
	// Images has one image per processor architecture. They are shared with named AWS
	// accounts only.
	Images []RelayImage `json:"images"`
}

// RelayImage is the image for one processor architecture, amd64 or arm64.
type RelayImage struct {
	Arch  string `json:"arch"`
	AMIID string `json:"ami_id"`
	// InstanceType is a suggestion.
	InstanceType string `json:"instance_type"`
}

// CreateRelayRequest describes a new relay.
type CreateRelayRequest struct {
	// Name is 1 to 48 letters, digits, dots, underscores or hyphens, starting with a
	// letter or digit, and unique among the relays of the same scope.
	Name string `json:"name"`
	// Region is the AWS region the instance runs in, for example us-east-1.
	Region string `json:"region"`
	// Mode is relay, exit or both. An organization relay takes relay only.
	Mode string `json:"mode"`
	// ExpectedPublicIP is the only public IPv4 address the relay may enroll from.
	// Setting it makes the token useless elsewhere.
	ExpectedPublicIP string `json:"expected_public_ip,omitempty"`
	// EnrollmentTTLSeconds is how long the token is valid, 60 to 86400. Zero takes the
	// server's default of one hour.
	EnrollmentTTLSeconds int `json:"enrollment_ttl_seconds,omitempty"`
	// ExitSettings configures the exit node of a relay of mode exit or both.
	ExitSettings *RelayExitSettings `json:"exit_settings,omitempty"`
}

// RelayExitSettings are the settings a relay's exit node is given when it registers. A
// nil field takes its default.
type RelayExitSettings struct {
	NATMasquerade *bool `json:"nat_masquerade,omitempty"`
	// DNSRouting sends the DNS queries of devices using the exit node through it.
	DNSRouting *bool `json:"dns_routing,omitempty"`
	// DNSResolvers are the IPv4 resolvers they use through it, at most 4.
	DNSResolvers *[]string `json:"dns_resolvers,omitempty"`
}

// RelayEnrollmentTokenRequest sets how long a new enrollment token is valid.
type RelayEnrollmentTokenRequest struct {
	// EnrollmentTTLSeconds is 60 to 86400. Zero takes the server's default of one hour.
	EnrollmentTTLSeconds int `json:"enrollment_ttl_seconds,omitempty"`
}

const orgRelaysPath = "/api/v1/relays"

func networkRelaysPath(networkID string) string {
	return fmt.Sprintf("/api/v1/networks/%s/relays", seg(networkID))
}

// CreateRelay registers a relay of one network. The returned relay carries the
// enrollment token. If the call fails without a 4xx answer, the relay may exist: look
// for it by name, and issue a new token for it with NewRelayEnrollmentToken.
func (c *Client) CreateRelay(ctx context.Context, networkID string, req *CreateRelayRequest) (*Relay, error) {
	return c.relay(ctx, "POST", networkRelaysPath(networkID), req)
}

// ListRelays returns the relays that serve a network: its own, then the organization's,
// marked Inherited.
func (c *Client) ListRelays(ctx context.Context, networkID string) ([]*Relay, error) {
	return c.relays(ctx, networkRelaysPath(networkID))
}

// GetRelay returns one of a network's own relays. An inherited relay is not found here.
func (c *Client) GetRelay(ctx context.Context, networkID, relayID string) (*Relay, error) {
	return c.relay(ctx, "GET", networkRelaysPath(networkID)+"/"+seg(relayID), nil)
}

// DeleteRelay removes a network's relay and, if it hosts an exit node, that node. It
// does not stop the instance: credentials already issued can open new connections on it
// for at most 1 hour, and connections already open can continue for at most 24 hours.
func (c *Client) DeleteRelay(ctx context.Context, networkID, relayID string) error {
	return c.do(ctx, "DELETE", networkRelaysPath(networkID)+"/"+seg(relayID), nil, nil, nil)
}

// NewRelayEnrollmentToken issues a new enrollment token for a network's relay, to
// replace its instance or rotate its keys. An earlier unused token stops working. The
// relay keeps its keys until the new token is used. A nil req takes the defaults.
func (c *Client) NewRelayEnrollmentToken(
	ctx context.Context, networkID, relayID string, req *RelayEnrollmentTokenRequest,
) (*RelayEnrollment, error) {
	return c.relayToken(ctx, networkRelaysPath(networkID)+"/"+seg(relayID), req)
}

// CreateOrgRelay registers a relay that serves every network of the organization. Its
// mode must be relay.
func (c *Client) CreateOrgRelay(ctx context.Context, req *CreateRelayRequest) (*Relay, error) {
	return c.relay(ctx, "POST", orgRelaysPath, req)
}

// ListOrgRelays returns the organization's own relays, not those of single networks.
func (c *Client) ListOrgRelays(ctx context.Context) ([]*Relay, error) {
	return c.relays(ctx, orgRelaysPath)
}

// GetOrgRelay returns one organization relay.
func (c *Client) GetOrgRelay(ctx context.Context, relayID string) (*Relay, error) {
	return c.relay(ctx, "GET", orgRelaysPath+"/"+seg(relayID), nil)
}

// DeleteOrgRelay removes an organization relay. As for DeleteRelay, it does not stop
// the instance.
func (c *Client) DeleteOrgRelay(ctx context.Context, relayID string) error {
	return c.do(ctx, "DELETE", orgRelaysPath+"/"+seg(relayID), nil, nil, nil)
}

// NewOrgRelayEnrollmentToken is NewRelayEnrollmentToken for an organization relay.
func (c *Client) NewOrgRelayEnrollmentToken(
	ctx context.Context, relayID string, req *RelayEnrollmentTokenRequest,
) (*RelayEnrollment, error) {
	return c.relayToken(ctx, orgRelaysPath+"/"+seg(relayID), req)
}

func (c *Client) relay(ctx context.Context, method, path string, body any) (*Relay, error) {
	var resp struct {
		Data Relay `json:"data"`
	}
	if err := c.do(ctx, method, path, nil, body, &resp); err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

func (c *Client) relays(ctx context.Context, path string) ([]*Relay, error) {
	var resp struct {
		Data []*Relay `json:"data"`
	}
	if err := c.do(ctx, "GET", path, nil, nil, &resp); err != nil {
		return nil, err
	}
	return resp.Data, nil
}

func (c *Client) relayToken(ctx context.Context, relayPath string, req *RelayEnrollmentTokenRequest) (*RelayEnrollment, error) {
	// The endpoint requires a body, even an empty object.
	if req == nil {
		req = &RelayEnrollmentTokenRequest{}
	}
	var resp struct {
		Data RelayEnrollment `json:"data"`
	}
	if err := c.do(ctx, "POST", relayPath+"/enrollment-tokens", nil, req, &resp); err != nil {
		return nil, err
	}
	return &resp.Data, nil
}
