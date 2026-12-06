package peercloak

import "encoding/json"

// --- Common types ---

// CursorMeta contains pagination metadata from list responses.
type CursorMeta struct {
	HasMore    bool   `json:"has_more"`
	NextCursor string `json:"next_cursor,omitempty"`
	Total      int    `json:"total,omitempty"`
}

// ListOptions configures pagination and filtering for list requests.
type ListOptions struct {
	Cursor string
	Limit  int
	Sort   string
}

// --- Network types ---

// Network represents a PeerCloak network.
type Network struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	OrgID     string `json:"org_id"`
	IPv4CIDR  string `json:"ipv4_cidr"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
}

// CreateNetworkRequest is the input for creating a network.
type CreateNetworkRequest struct {
	Name string `json:"name"`
	CIDR string `json:"cidr,omitempty"`
}

// --- Node types ---

// Node represents a machine enrolled in a network.
type Node struct {
	ID           string            `json:"id"`
	NetworkID    string            `json:"network_id"`
	Name         string            `json:"name"`
	PublicKey    string            `json:"public_key"`
	OverlayIP    string            `json:"overlay_ip"`
	OwnerID      string            `json:"owner_id"`
	Status       string            `json:"status"`
	ExitNode     bool              `json:"exit_node"`
	Metadata     map[string]string `json:"metadata,omitempty"`
	AgentVersion *string           `json:"agent_version,omitempty"`
	// ExitServer is the node's exit settings and its agent's report; nil for a node
	// that is not an exit node.
	ExitServer *NodeExitServer `json:"exit_server,omitempty"`
	// ExitClient is the node's last report about the exit it uses; nil until it
	// sends one.
	ExitClient *NodeExitClient `json:"exit_client,omitempty"`
	// PolicyEnforcement is whether the node's agent enforces its access policy; nil
	// until the agent reports. A node that does not enforce it is still a peer.
	PolicyEnforcement *NodePolicyEnforcement `json:"policy_enforcement,omitempty"`
	CreatedAt         string                 `json:"created_at"`
	UpdatedAt         string                 `json:"updated_at"`
	// Ephemeral nodes are removed by the controller after sustained heartbeat silence.
	// The registration token decides it; it never changes.
	Ephemeral bool `json:"ephemeral"`
	// RegistrationTokenID is the registration token the node registered with, if any.
	RegistrationTokenID string `json:"registration_token_id,omitempty"`
	// EnrolledBy is what minted that token: a member's subject or "workload:<rule id>".
	EnrolledBy string `json:"enrolled_by,omitempty"`
}

// ExitSettings is how an exit node is set up.
type ExitSettings struct {
	NATMasquerade bool `json:"nat_masquerade"`
	// DNSRouting sends the DNS queries of devices using the exit node through it.
	DNSRouting bool `json:"dns_routing"`
	// DNSResolvers are the IPv4 resolvers they use through it. Empty keeps their own.
	DNSResolvers []string `json:"dns_resolvers"`
	// AllowSMTP lets devices send mail on TCP port 25 through the exit node. Off by
	// default.
	AllowSMTP bool `json:"allow_smtp"`
}

// NodeExitServer is an exit node's settings and what its agent last reported.
type NodeExitServer struct {
	ExitSettings
	// State is unknown, disabled, active, failed or unsupported.
	State string `json:"state"`
	// Detail is text from the agent. Show it as text.
	Detail         string `json:"detail,omitempty"`
	StateUpdatedAt string `json:"state_updated_at,omitempty"`
}

// SetExitNodeRequest turns the exit node role on or off. A nil setting keeps the
// stored value.
type SetExitNodeRequest struct {
	ExitNode      bool  `json:"exit_node"`
	NATMasquerade *bool `json:"nat_masquerade,omitempty"`
	DNSRouting    *bool `json:"dns_routing,omitempty"`
	// DNSResolvers replaces the list when set; an empty list clears it. At most 4.
	DNSResolvers *[]string `json:"dns_resolvers,omitempty"`
	// AllowSMTP lets devices send mail on TCP port 25 through the exit node. Only an
	// organization owner may change it.
	AllowSMTP *bool `json:"allow_smtp,omitempty"`
}

// ExitNodeResult is a node's exit settings after a change.
type ExitNodeResult struct {
	NodeID    string `json:"node_id"`
	NetworkID string `json:"network_id"`
	ExitNode  bool   `json:"exit_node"`
	ExitSettings
	AdvertisedRoutes []string `json:"advertised_routes"`
	// Warnings are conditions that will stop this exit node from carrying traffic.
	Warnings []string `json:"warnings,omitempty"`
}

// NodeExitClient is what a node's agent reported about the exit it uses.
type NodeExitClient struct {
	// State is unknown, inactive, pending, active, failed_over, failed or blocked.
	State string `json:"state"`
	// Reason is a code such as "exit_offline", empty when there is nothing to explain.
	Reason        string `json:"reason,omitempty"`
	ExitNodeID    string `json:"exit_node_id,omitempty"`
	PolicyID      string `json:"policy_id,omitempty"`
	PolicyVersion int64  `json:"policy_version,omitempty"`
	UpdatedAt     string `json:"updated_at,omitempty"`
}

// NodePolicyEnforcement is what a node's agent last reported about its access policy.
type NodePolicyEnforcement struct {
	// Enforced is false when the agent does not enforce the policy it was sent.
	Enforced bool `json:"enforced"`
	// Reason is text from the agent saying why it does not enforce the policy; empty
	// when it does. Show it as text.
	Reason string `json:"reason,omitempty"`
	// Since is when the node started enforcing the policy, or stopped, in RFC 3339.
	Since string `json:"since,omitempty"`
}

// CreateNodeRequest is the input for registering a node.
type CreateNodeRequest struct {
	Name      string            `json:"name"`
	PublicKey string            `json:"public_key"`
	ExitNode  bool              `json:"exit_node,omitempty"`
	Metadata  map[string]string `json:"metadata,omitempty"`
}

// ListNodesOptions extends ListOptions with node-specific filters.
type ListNodesOptions struct {
	ListOptions
	Status string // Filter by status (online, offline, pending)
	Tag    string // Filter by tag (key:value)
	// RegistrationTokenID lists the nodes a registration token created.
	RegistrationTokenID string
	// EnrolledBy lists the nodes enrolled by a minter, such as "workload:<rule id>"
	// for the nodes a trust rule enrolled.
	EnrolledBy string
}

// --- Tunnel types ---

// Tunnel represents a connection intent between two nodes.
type Tunnel struct {
	ID             string  `json:"id"`
	NetworkID      string  `json:"network_id"`
	NodeAID        string  `json:"node_a_id"`
	NodeBID        string  `json:"node_b_id"`
	Status         string  `json:"status"`
	ConnectionType *string `json:"connection_type,omitempty"`
	LatencyMs      *int    `json:"latency_ms,omitempty"`
	// Origin is "manual" (an operator or desired-state apply created it) or
	// "template" (the topology reconciler created it from the network's
	// mesh/hub-and-spoke shape; see TopologyService).
	Origin    string `json:"origin"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
}

// CreateTunnelRequest is the input for creating a tunnel.
type CreateTunnelRequest struct {
	NodeAID string `json:"node_a_id"`
	NodeBID string `json:"node_b_id"`
}

// --- Policy types ---

// Policy represents an ACL rule.
type Policy struct {
	ID           string          `json:"id"`
	NetworkID    string          `json:"network_id"`
	Name         string          `json:"name"`
	Action       string          `json:"action"`
	Sources      json.RawMessage `json:"sources"`
	Destinations json.RawMessage `json:"destinations"`
	Ports        json.RawMessage `json:"ports"`
	Protocols    json.RawMessage `json:"protocols"`
	Priority     int             `json:"priority"`
	CreatedAt    string          `json:"created_at"`
	UpdatedAt    string          `json:"updated_at"`
	// ManagedBy is set on a rule an exit policy owns. Update and Delete refuse it.
	ManagedBy *PolicyManagedBy `json:"managed_by,omitempty"`
}

// PolicyManagedBy names the exit policy that owns a rule.
type PolicyManagedBy struct {
	ExitPolicyID   string `json:"exit_policy_id"`
	ExitPolicyName string `json:"exit_policy_name"`
	// NodeID is the exit node that enforces the rule; empty for a rule enforced
	// everywhere.
	NodeID string `json:"node_id,omitempty"`
}

// CreatePolicyRequest is the input for creating a policy.
type CreatePolicyRequest struct {
	Name         string          `json:"name"`
	Action       string          `json:"action"`
	Sources      json.RawMessage `json:"sources"`
	Destinations json.RawMessage `json:"destinations"`
	Ports        json.RawMessage `json:"ports,omitempty"`
	Protocols    json.RawMessage `json:"protocols,omitempty"`
	Priority     int             `json:"priority"`
}

// UpdatePolicyRequest is the input for updating a policy.
type UpdatePolicyRequest struct {
	Name         string          `json:"name"`
	Action       string          `json:"action"`
	Sources      json.RawMessage `json:"sources"`
	Destinations json.RawMessage `json:"destinations"`
	Ports        json.RawMessage `json:"ports,omitempty"`
	Protocols    json.RawMessage `json:"protocols,omitempty"`
	Priority     int             `json:"priority"`
}

// --- Visibility rule types ---

// VisibilityRule gates which nodes in a network may be tunneled together (Phase 2
// of admin-controlled node visibility). A network with no rules is unrestricted;
// creating the first rule flips it to default-deny for tunnel creation. Existing
// tunnels are never retroactively affected.
type VisibilityRule struct {
	ID              string          `json:"id"`
	NetworkID       string          `json:"network_id"`
	Name            string          `json:"name"`
	Action          string          `json:"action"`
	SourceTags      json.RawMessage `json:"source_tags"`
	DestinationTags json.RawMessage `json:"destination_tags"`
	Priority        int             `json:"priority"`
	CreatedAt       string          `json:"created_at"`
	UpdatedAt       string          `json:"updated_at"`
}

// CreateVisibilityRuleRequest is the input for creating a visibility rule.
type CreateVisibilityRuleRequest struct {
	Name            string          `json:"name"`
	Action          string          `json:"action"`
	SourceTags      json.RawMessage `json:"source_tags"`
	DestinationTags json.RawMessage `json:"destination_tags"`
	Priority        int             `json:"priority"`
}

// UpdateVisibilityRuleRequest is the input for updating a visibility rule.
type UpdateVisibilityRuleRequest struct {
	Name            string          `json:"name"`
	Action          string          `json:"action"`
	SourceTags      json.RawMessage `json:"source_tags"`
	DestinationTags json.RawMessage `json:"destination_tags"`
	Priority        int             `json:"priority"`
}

// --- Desired State types ---

// DesiredState represents the full desired network configuration.
type DesiredState struct {
	Nodes    []DesiredNode   `json:"nodes"`
	Tunnels  []DesiredTunnel `json:"tunnels,omitempty"`
	Policies []DesiredPolicy `json:"policies,omitempty"`
}

// DesiredNode represents a node in the desired state.
type DesiredNode struct {
	Name      string            `json:"name"`
	PublicKey string            `json:"public_key"`
	ExitNode  bool              `json:"exit_node,omitempty"`
	Metadata  map[string]string `json:"metadata,omitempty"`
}

// DesiredTunnel represents a tunnel in the desired state.
type DesiredTunnel struct {
	NodeAName string `json:"node_a_name"`
	NodeBName string `json:"node_b_name"`
}

// DesiredPolicy represents a policy in the desired state.
type DesiredPolicy struct {
	Name         string          `json:"name"`
	Action       string          `json:"action"`
	Sources      json.RawMessage `json:"sources"`
	Destinations json.RawMessage `json:"destinations"`
	Ports        json.RawMessage `json:"ports,omitempty"`
	Protocols    json.RawMessage `json:"protocols,omitempty"`
	Priority     int             `json:"priority"`
}

// DesiredStateDiff summarizes changes applied by the desired-state endpoint.
type DesiredStateDiff struct {
	NodesAdded       int `json:"nodes_added"`
	NodesRemoved     int `json:"nodes_removed"`
	NodesUnchanged   int `json:"nodes_unchanged"`
	TunnelsAdded     int `json:"tunnels_added"`
	TunnelsRemoved   int `json:"tunnels_removed"`
	TunnelsUnchanged int `json:"tunnels_unchanged"`
	// TunnelsAdopted counts a desired pair that matched an existing
	// template-origin tunnel and was converted to manual rather than
	// duplicated or rejected.
	TunnelsAdopted int `json:"tunnels_adopted"`
	// TopologyTunnelsCreated/Removed/Adopted report the effect of the
	// topology reconcile this apply ran after its own node/tunnel/policy
	// changes, separate from the counts above because they describe tunnels
	// this apply did not itself list.
	TopologyTunnelsCreated int  `json:"topology_tunnels_created,omitempty"`
	TopologyTunnelsRemoved int  `json:"topology_tunnels_removed,omitempty"`
	TopologyTunnelsAdopted int  `json:"topology_tunnels_adopted,omitempty"`
	PoliciesAdded          int  `json:"policies_added"`
	PoliciesRemoved        int  `json:"policies_removed"`
	PoliciesUpdated        int  `json:"policies_updated"`
	PoliciesUnchanged      int  `json:"policies_unchanged"`
	Applied                bool `json:"applied"`
}

// --- Topology template types ---

// Topology is a network's connectivity template, as returned by
// TopologyService.Get.
type Topology struct {
	NetworkID        string              `json:"network_id"`
	Mode             string              `json:"mode"` // "manual", "mesh", "hub_and_spoke"
	HubSelectors     json.RawMessage     `json:"hub_selectors"`
	Version          int64               `json:"version"`
	Status           string              `json:"status"` // "ok", "over_capacity"
	LastReconciledAt *string             `json:"last_reconciled_at,omitempty"`
	Summary          TopologySummary     `json:"summary"`
	Exclusions       []TopologyExclusion `json:"exclusions"`
}

// TopologySummary reports the current state of a network's automatic
// connectivity.
type TopologySummary struct {
	Nodes           int            `json:"nodes"`
	Hubs            int            `json:"hubs"`
	TemplateTunnels int            `json:"template_tunnels"`
	ManualTunnels   int            `json:"manual_tunnels"`
	Blocked         map[string]int `json:"blocked"`
	Excluded        int            `json:"excluded"`
}

// TopologyExclusion is a node pair excluded from automatic connection.
type TopologyExclusion struct {
	ID        string `json:"id"`
	NodeAID   string `json:"node_a_id"`
	NodeBID   string `json:"node_b_id"`
	NodeAName string `json:"node_a_name"`
	NodeBName string `json:"node_b_name"`
	CreatedBy string `json:"created_by"`
	CreatedAt string `json:"created_at"`
}

// SetTopologyRequest is the input for TopologyService.Set.
type SetTopologyRequest struct {
	Mode            string          `json:"mode"`
	HubSelectors    json.RawMessage `json:"hub_selectors,omitempty"`
	ExpectedVersion int64           `json:"expected_version"`
	AllowRemovals   bool            `json:"allow_removals,omitempty"`
}

// TopologyPairRef names a node pair in a plan response.
type TopologyPairRef struct {
	NodeAID   string `json:"node_a_id"`
	NodeAName string `json:"node_a_name"`
	NodeBID   string `json:"node_b_id"`
	NodeBName string `json:"node_b_name"`
}

// TopologyBlockedPairRef is a TopologyPairRef plus why the pair was blocked.
type TopologyBlockedPairRef struct {
	TopologyPairRef
	Reason string `json:"reason"`
	Detail string `json:"detail"`
}

// TopologyPairList is a count-plus-sample list of node pairs. Count is always
// exact; Pairs is capped at 200 server-side, and Truncated says whether the
// cap was hit.
type TopologyPairList struct {
	Count     int               `json:"count"`
	Pairs     []TopologyPairRef `json:"pairs"`
	Truncated bool              `json:"truncated"`
}

// TopologyBlockedList is TopologyPairList plus a block reason per pair.
type TopologyBlockedList struct {
	Count     int                      `json:"count"`
	Pairs     []TopologyBlockedPairRef `json:"pairs"`
	Truncated bool                     `json:"truncated"`
}

// TopologyWarning is a non-blocking plan observation.
type TopologyWarning struct {
	Kind         string `json:"kind"` // "exit_route_added"
	NodeID       string `json:"node_id"`
	NodeName     string `json:"node_name"`
	ExitNodeID   string `json:"exit_node_id"`
	ExitNodeName string `json:"exit_node_name"`
}

// TopologyPlan is the dry-run/applied plan returned by TopologyService.Set.
type TopologyPlan struct {
	Create   TopologyPairList    `json:"create"`
	Remove   TopologyPairList    `json:"remove"`
	Adopt    TopologyPairList    `json:"adopt"`
	Blocked  TopologyBlockedList `json:"blocked"`
	Excluded TopologyPairList    `json:"excluded"`
	Warnings []TopologyWarning   `json:"warnings"`
}

// SetTopologyResult is the response from TopologyService.Set, whether
// dry-run or applied.
type SetTopologyResult struct {
	Applied  bool         `json:"applied"`
	Topology *Topology    `json:"topology,omitempty"`
	Plan     TopologyPlan `json:"plan"`
}

// UpdateNodeMetadataRequest is the input for NodesService.UpdateMetadata.
type UpdateNodeMetadataRequest struct {
	Metadata map[string]string `json:"metadata"`
}

// --- Webhook types ---

// Webhook represents a registered webhook endpoint.
type Webhook struct {
	ID         string   `json:"id"`
	URL        string   `json:"url"`
	EventTypes []string `json:"event_types"`
	NetworkID  *string  `json:"network_id,omitempty"`
	Secret     string   `json:"secret,omitempty"`
	Active     bool     `json:"active"`
	CreatedAt  string   `json:"created_at"`
}

// CreateWebhookRequest is the input for creating a webhook.
type CreateWebhookRequest struct {
	URL        string   `json:"url"`
	EventTypes []string `json:"event_types"`
	NetworkID  *string  `json:"network_id,omitempty"`
}

// --- TURN types ---

// TURNCredentials contains time-limited TURN server credentials.
type TURNCredentials struct {
	Username  string   `json:"username"`
	Password  string   `json:"password"`
	TTL       int      `json:"ttl"`
	URIs      []string `json:"uris"`
	ExpiresAt string   `json:"expires_at"`
}
