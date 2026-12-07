package peercloak

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
)

// Cloud accounts: PeerCloak deploys relays and exit nodes in an AWS account the
// organization connects, through a role the organization creates in that account. The
// organization's deployment policy bounds where, how large and how many. Connecting an
// account and the deployment policy are owner-only; deployments need the role that
// manages nodes. These calls are for members: a service principal's API key is
// refused, so use a member's token (NewStaticToken).
//
// Secrets: CloudConnection.ExternalID is the value the account's role trust policy
// requires. Treat it as a secret: do not log or print it.

// CloudConnection is a connected AWS account.
type CloudConnection struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Provider  string `json:"provider"`
	AccountID string `json:"account_id"`
	// Status is pending, active, awaiting_image_access, needs_role_update, broken or
	// revoked. StatusReason is a failure reason code, with StatusDetail and StatusFix.
	Status       string `json:"status"`
	StatusReason string `json:"status_reason,omitempty"`
	StatusDetail string `json:"status_detail,omitempty"`
	StatusFix    string `json:"status_fix,omitempty"`
	// RoleARN is the verified role.
	RoleARN string            `json:"role_arn,omitempty"`
	Verify  CloudVerifyStatus `json:"verify"`
	// ExternalID, DeployerRoleARN and RoleKit are returned to the role that connects
	// accounts only. ExternalID is a secret.
	ExternalID      string        `json:"external_id,omitempty"`
	DeployerRoleARN string        `json:"deployer_role_arn,omitempty"`
	RoleKit         *CloudRoleKit `json:"role_kit,omitempty"`
	// RoleKitUnavailable says why there is no kit yet, for example no deployment
	// policy.
	RoleKitUnavailable string `json:"role_kit_unavailable,omitempty"`
	// RoleSizeClass is the largest size class the verified role allows.
	RoleSizeClass string          `json:"role_size_class,omitempty"`
	ProbeResult   json.RawMessage `json:"probe_result,omitempty"`
	ModuleVersion string          `json:"module_version,omitempty"`
	CreatedBy     string          `json:"created_by"`
	CreatedAt     string          `json:"created_at"`
	VerifiedAt    string          `json:"verified_at,omitempty"`
	LastCheckedAt string          `json:"last_checked_at,omitempty"`
	// DeleteRequestedAt is set while a disconnect with teardown waits for the
	// connection's deployments to be torn down.
	DeleteRequestedAt string `json:"delete_requested_at,omitempty"`
}

// CloudVerifyStatus is the state of the last verify request.
type CloudVerifyStatus struct {
	// State is none, queued, running, succeeded or failed.
	State       string `json:"state"`
	RoleARN     string `json:"role_arn,omitempty"`
	Reason      string `json:"reason,omitempty"`
	Detail      string `json:"detail,omitempty"`
	Fix         string `json:"fix,omitempty"`
	RequestedAt string `json:"requested_at,omitempty"`
	FinishedAt  string `json:"finished_at,omitempty"`
}

// CloudRoleKit is what the account's administrator applies to create the role.
type CloudRoleKit struct {
	Module   *DeployKitModule `json:"module"`
	RoleName string           `json:"role_name"`
	// Variables are the values PeerCloak sets in the role module, the ExternalID among
	// them.
	Variables map[string]string `json:"variables"`
}

// DeployKitModule is a signed release of a PeerCloak Terraform module.
type DeployKitModule struct {
	Version       string `json:"version"`
	Repository    string `json:"repository"`
	Commit        string `json:"commit"`
	ArchiveSHA256 string `json:"archive_sha256"`
	Signature     string `json:"signature"`
}

// CloudSession is one role session PeerCloak opened in the account.
type CloudSession struct {
	ID           string `json:"id"`
	Task         string `json:"task"`
	SessionClass string `json:"session_class"`
	Region       string `json:"region,omitempty"`
	SessionName  string `json:"session_name"`
	StartedAt    string `json:"started_at"`
	ExpiresAt    string `json:"expires_at"`
	Outcome      string `json:"outcome"`
	ErrorCode    string `json:"error_code,omitempty"`
}

// CloudSessionPage is one page of sessions, newest first. NextBefore is passed as
// before for the next page; it is empty on the last.
type CloudSessionPage struct {
	Data       []*CloudSession `json:"data"`
	NextBefore string          `json:"next_before,omitempty"`
}

// DisconnectOptions chooses what happens to the connection's deployments. With
// neither, disconnecting an account that has deployments is refused.
type DisconnectOptions struct {
	// Detach keeps the deployments running, no longer managed by PeerCloak.
	Detach bool
	// Teardown removes them first; the connection is deleted once they are gone.
	Teardown bool
}

const cloudConnectionsPath = "/api/v1/cloud/aws-connections"

// CreateCloudConnection starts connecting an AWS account. The returned connection
// holds the ExternalID and the role kit to apply in the account; then VerifyCloudConnection.
func (c *Client) CreateCloudConnection(ctx context.Context, accountID, name string) (*CloudConnection, error) {
	body := map[string]string{"account_id": accountID, "name": name}
	return c.cloudConnection(ctx, "POST", cloudConnectionsPath, body)
}

// ListCloudConnections returns the organization's connected accounts.
func (c *Client) ListCloudConnections(ctx context.Context) ([]*CloudConnection, error) {
	var resp struct {
		Data []*CloudConnection `json:"data"`
	}
	if err := c.do(ctx, "GET", cloudConnectionsPath, nil, nil, &resp); err != nil {
		return nil, err
	}
	return resp.Data, nil
}

// GetCloudConnection returns one connection.
func (c *Client) GetCloudConnection(ctx context.Context, connectionID string) (*CloudConnection, error) {
	return c.cloudConnection(ctx, "GET", cloudConnectionsPath+"/"+seg(connectionID), nil)
}

// VerifyCloudConnection asks PeerCloak to check the role. The check runs in the
// background: poll GetCloudConnection while Verify.State is queued or running.
func (c *Client) VerifyCloudConnection(ctx context.Context, connectionID, roleARN string) (*CloudConnection, error) {
	body := map[string]string{"role_arn": roleARN}
	return c.cloudConnection(ctx, "POST", cloudConnectionsPath+"/"+seg(connectionID)+"/verify", body)
}

// DeleteCloudConnection disconnects an account. With Teardown the connection stays,
// with DeleteRequestedAt set, until its deployments are torn down; GetCloudConnection
// answers not found once it is gone.
func (c *Client) DeleteCloudConnection(ctx context.Context, connectionID string, opts DisconnectOptions) error {
	q := url.Values{}
	if opts.Detach {
		q.Set("detach", "true")
	}
	if opts.Teardown {
		q.Set("teardown", "true")
	}
	if len(q) == 0 {
		q = nil
	}
	return c.do(ctx, "DELETE", cloudConnectionsPath+"/"+seg(connectionID), q, nil, nil)
}

// ListCloudSessions returns a page of the role sessions PeerCloak opened for the
// connection, newest first. limit is 1 to 200, 0 for the default; before is a page's
// NextBefore, or empty for the newest.
func (c *Client) ListCloudSessions(ctx context.Context, connectionID string, limit int, before string) (*CloudSessionPage, error) {
	q := url.Values{}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	if before != "" {
		q.Set("before", before)
	}
	var page CloudSessionPage
	if err := c.do(ctx, "GET", cloudConnectionsPath+"/"+seg(connectionID)+"/sessions", q, nil, &page); err != nil {
		return nil, err
	}
	return &page, nil
}

func (c *Client) cloudConnection(ctx context.Context, method, path string, body any) (*CloudConnection, error) {
	var resp struct {
		Data CloudConnection `json:"data"`
	}
	if err := c.do(ctx, method, path, nil, body, &resp); err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// CloudMaintenanceWindow is a weekly window in UTC.
type CloudMaintenanceWindow struct {
	// Day is mon to sun.
	Day           string `json:"day"`
	Hour          int    `json:"hour"`
	DurationHours int    `json:"duration_hours"`
}

// CloudDeployPolicy is the organization's deployment policy. Fields left empty take
// their defaults when it is set.
type CloudDeployPolicy struct {
	AllowedRegions []string `json:"allowed_regions"`
	DefaultRegion  string   `json:"default_region"`
	// MaxSizeClass is S, M or L.
	MaxSizeClass string `json:"max_size_class"`
	// MaxDeployments is 1 to 5, default 3.
	MaxDeployments int `json:"max_deployments,omitempty"`
	// Resize is manual (default), recommend or auto_within_cap.
	Resize string `json:"resize,omitempty"`
	// ImageUpdates is manual (default), notify or auto_in_window.
	ImageUpdates string `json:"image_updates,omitempty"`
	// MaintenanceWindow is required for auto_within_cap and auto_in_window.
	MaintenanceWindow *CloudMaintenanceWindow `json:"maintenance_window,omitempty"`
	// Repair is off (default) or restart: a stopped instance is started again.
	Repair string `json:"repair,omitempty"`

	// Read only.
	InstanceTypes []string `json:"instance_types,omitempty"`
	UpdatedBy     string   `json:"updated_by,omitempty"`
	UpdatedAt     string   `json:"updated_at,omitempty"`
}

// CloudDeployPolicyResult is a policy as stored, and the connections whose role must
// be updated to allow its largest size.
type CloudDeployPolicyResult struct {
	Policy          *CloudDeployPolicy
	NeedsRoleUpdate []string
}

const cloudDeployPolicyPath = "/api/v1/cloud/deploy-policy"

// GetCloudDeployPolicy returns the organization's deployment policy.
func (c *Client) GetCloudDeployPolicy(ctx context.Context) (*CloudDeployPolicyResult, error) {
	return c.deployPolicy(ctx, "GET", nil)
}

// SetCloudDeployPolicy replaces the organization's deployment policy. The read-only
// fields of p are not sent.
func (c *Client) SetCloudDeployPolicy(ctx context.Context, p *CloudDeployPolicy) (*CloudDeployPolicyResult, error) {
	body := *p
	body.InstanceTypes, body.UpdatedBy, body.UpdatedAt = nil, "", ""
	return c.deployPolicy(ctx, "PUT", &body)
}

func (c *Client) deployPolicy(ctx context.Context, method string, body any) (*CloudDeployPolicyResult, error) {
	var resp struct {
		Data            CloudDeployPolicy `json:"data"`
		NeedsRoleUpdate []string          `json:"needs_role_update"`
	}
	if err := c.do(ctx, method, cloudDeployPolicyPath, nil, body, &resp); err != nil {
		return nil, err
	}
	return &CloudDeployPolicyResult{Policy: &resp.Data, NeedsRoleUpdate: resp.NeedsRoleUpdate}, nil
}

// CloudSizingRequest describes the load an instance serves.
type CloudSizingRequest struct {
	// Mode is relay, exit or both.
	Mode  string `json:"mode"`
	Users int    `json:"users"`
	// ExpectedPeakMbps is optional; without it a per-user figure is used.
	ExpectedPeakMbps int `json:"expected_peak_mbps,omitempty"`
	// Arch is amd64 or arm64; empty takes the default.
	Arch string `json:"arch,omitempty"`
	// Region, when given, limits the architectures to those with a published image.
	Region string `json:"region,omitempty"`
}

// CloudSizing is a size recommendation and its basis. Estimate is true when a figure
// it rests on is not measured.
type CloudSizing struct {
	Class        string `json:"class"`
	InstanceType string `json:"instance_type"`
	Arch         string `json:"arch"`
	ByUsers      string `json:"by_users"`
	ByThroughput string `json:"by_throughput"`
	PeakMbps     int    `json:"peak_mbps"`
	PeakAssumed  bool   `json:"peak_assumed"`
	PerUserMbps  int    `json:"per_user_mbps,omitempty"`
	Capped       bool   `json:"capped"`
	CappedBy     string `json:"capped_by,omitempty"`
	Confidence   string `json:"confidence"`
	Estimate     bool   `json:"estimate"`
	Source       string `json:"source"`
	MeasuredOn   string `json:"measured_on,omitempty"`
	Reason       string `json:"reason"`
}

// RecommendCloudSize returns the size class for a load, within the deployment policy.
func (c *Client) RecommendCloudSize(ctx context.Context, req *CloudSizingRequest) (*CloudSizing, error) {
	var out CloudSizing
	if err := c.do(ctx, "POST", "/api/v1/cloud/sizing/recommend", nil, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeployKitRequest chooses a relay's deploy kit: the Terraform files that create its
// instance in the organization's own account.
type DeployKitRequest struct {
	// Size is S, M or L, as RecommendCloudSize returned it.
	Size string
	// ControllerURL is the controller the relay enrolls with: https and a host.
	ControllerURL string
	Arch          string
	Region        string
	VPCID         string
	SubnetID      string
	Project       string
	Environment   string
}

// DeployKit is a relay's deploy kit. It holds no enrollment token: the instructions say
// where to put one.
type DeployKit struct {
	MainTF       string          `json:"main_tf"`
	TFVars       string          `json:"terraform_tfvars"`
	Instructions []string        `json:"instructions"`
	Verify       string          `json:"verify"`
	Module       DeployKitModule `json:"module"`
	Region       string          `json:"region"`
	Size         string          `json:"size"`
	Arch         string          `json:"arch"`
	InstanceType string          `json:"instance_type"`
	AMIID        string          `json:"ami_id"`
	ImageVersion string          `json:"image_version"`
}

// GetRelayDeployKit returns the deploy kit of a network's relay.
func (c *Client) GetRelayDeployKit(ctx context.Context, networkID, relayID string, req *DeployKitRequest) (*DeployKit, error) {
	q := url.Values{}
	q.Set("size", req.Size)
	q.Set("controller_url", req.ControllerURL)
	for k, v := range map[string]string{"arch": req.Arch, "region": req.Region, "vpc_id": req.VPCID,
		"subnet_id": req.SubnetID, "project": req.Project, "environment": req.Environment} {
		if v != "" {
			q.Set(k, v)
		}
	}
	var resp struct {
		Data DeployKit `json:"data"`
	}
	path := networkRelaysPath(networkID) + "/" + seg(relayID) + "/deploy-kit"
	if err := c.do(ctx, "GET", path, q, nil, &resp); err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// CloudDeploymentRequest asks PeerCloak to deploy a relay or exit in a connected
// account.
type CloudDeploymentRequest struct {
	ConnectionID string `json:"connection_id"`
	// Name is the relay's name, unique among the network's relays.
	Name string `json:"name"`
	// Mode is relay, exit or both.
	Mode string `json:"mode"`
	// Region defaults to the policy's default region.
	Region string `json:"region,omitempty"`
	// SizeClass defaults to the recommendation for Users and ExpectedPeakMbps.
	SizeClass        string `json:"size_class,omitempty"`
	Arch             string `json:"arch,omitempty"`
	Users            int    `json:"users"`
	ExpectedPeakMbps int    `json:"expected_peak_mbps,omitempty"`
	// SubnetID defaults to a public subnet of the region's default VPC.
	SubnetID     string             `json:"subnet_id,omitempty"`
	ExitSettings *RelayExitSettings `json:"exit_settings,omitempty"`
	// ExitPolicy adds the deployment's exit node to an exit policy of the network once
	// it exists (mode exit or both).
	ExitPolicy *CloudDeploymentExitPolicy `json:"exit_policy,omitempty"`
}

// CloudDeploymentExitPolicy names the exit policy a deployed exit joins. Position is
// backup (default) or primary, which needs the role that manages policies.
// CreateBaselineAllow is required when the network has no access rules and the policy
// manages its allow rules: true also creates a rule that keeps all traffic allowed,
// false denies what no rule allows. It needs the role that manages policies.
type CloudDeploymentExitPolicy struct {
	PolicyID            string `json:"policy_id"`
	Position            string `json:"position,omitempty"`
	CreateBaselineAllow *bool  `json:"create_baseline_allow,omitempty"`
	// Read only: whether the exit was added, or why not.
	Attached bool   `json:"attached,omitempty"`
	Warning  string `json:"warning,omitempty"`
}

// CloudDeployment is a relay or exit PeerCloak deployed in a connected account.
type CloudDeployment struct {
	ID               string `json:"id"`
	NetworkID        string `json:"network_id"`
	ConnectionID     string `json:"connection_id"`
	RelayID          string `json:"relay_id,omitempty"`
	Name             string `json:"name"`
	Mode             string `json:"mode"`
	Region           string `json:"region"`
	SizeClass        string `json:"size_class"`
	InstanceType     string `json:"instance_type"`
	Arch             string `json:"arch"`
	Users            int    `json:"users"`
	ExpectedPeakMbps int    `json:"expected_peak_mbps,omitempty"`
	SubnetID         string `json:"subnet_id,omitempty"`
	// Status is queued, running, ready, failed, failed_cleanup, replacing, resizing,
	// replace_failed, resize_failed, tearing_down, teardown_blocked, deleted or
	// detached. Reason and Fix explain a failure; Fix lists what remains in the
	// account for failed_cleanup and teardown_blocked.
	Status          string `json:"status"`
	Step            string `json:"step,omitempty"`
	Reason          string `json:"reason,omitempty"`
	Fix             string `json:"fix,omitempty"`
	InstanceID      string `json:"instance_id,omitempty"`
	EIPAllocationID string `json:"eip_allocation_id,omitempty"`
	SecurityGroupID string `json:"security_group_id,omitempty"`
	// NextInstanceID and NextSizeClass are set while a replace or resize runs.
	NextInstanceID string `json:"next_instance_id,omitempty"`
	NextSizeClass  string `json:"next_size_class,omitempty"`
	// Drift lists the codes of open drift findings (GetCloudDeployment only).
	Drift []string `json:"drift,omitempty"`
	// RecommendedSize differs from SizeClass when the sizing table recommends another;
	// ImageUpdateAvailable says a newer relay image is published.
	RecommendedSize      string                     `json:"recommended_size,omitempty"`
	ImageUpdateAvailable bool                       `json:"image_update_available,omitempty"`
	ExitPolicy           *CloudDeploymentExitPolicy `json:"exit_policy,omitempty"`
	CreatedBy            string                     `json:"created_by"`
	CreatedAt            string                     `json:"created_at"`
	UpdatedAt            string                     `json:"updated_at"`
	// Warnings is set on the deployment a create, replace or resize returns.
	Warnings []string `json:"-"`
}

func cloudDeploymentsPath(networkID string) string {
	return fmt.Sprintf("/api/v1/networks/%s/cloud-deployments", seg(networkID))
}

// CreateCloudDeployment queues a deployment. Poll GetCloudDeployment until its status
// is ready, or a failed one.
func (c *Client) CreateCloudDeployment(ctx context.Context, networkID string, req *CloudDeploymentRequest) (*CloudDeployment, error) {
	return c.cloudDeployment(ctx, "POST", cloudDeploymentsPath(networkID), nil, req)
}

// ListCloudDeployments returns a network's deployments, without deleted ones.
func (c *Client) ListCloudDeployments(ctx context.Context, networkID string) ([]*CloudDeployment, error) {
	var resp struct {
		Data []*CloudDeployment `json:"data"`
	}
	if err := c.do(ctx, "GET", cloudDeploymentsPath(networkID), nil, nil, &resp); err != nil {
		return nil, err
	}
	return resp.Data, nil
}

// GetCloudDeployment returns one deployment, with its open drift findings.
func (c *Client) GetCloudDeployment(ctx context.Context, networkID, deploymentID string) (*CloudDeployment, error) {
	return c.cloudDeployment(ctx, "GET", cloudDeploymentsPath(networkID)+"/"+seg(deploymentID), nil, nil)
}

// TeardownCloudDeployment queues the removal of the deployment's instance, address and
// security group, then its relay. The returned deployment is tearing_down.
func (c *Client) TeardownCloudDeployment(ctx context.Context, networkID, deploymentID string) (*CloudDeployment, error) {
	return c.cloudDeployment(ctx, "DELETE", cloudDeploymentsPath(networkID)+"/"+seg(deploymentID), nil, nil)
}

// ConfirmCloudDeploymentCleanup tells PeerCloak that the resources a failed_cleanup or
// teardown_blocked deployment left were removed by hand; it is deleted without calling
// AWS.
func (c *Client) ConfirmCloudDeploymentCleanup(ctx context.Context, networkID, deploymentID string) (*CloudDeployment, error) {
	q := url.Values{"confirm_cleanup": {"true"}}
	return c.cloudDeployment(ctx, "DELETE", cloudDeploymentsPath(networkID)+"/"+seg(deploymentID), q, nil)
}

// ReplaceCloudDeployment queues a new instance from the current image. The relay is
// offline for a minute or two while its address moves.
func (c *Client) ReplaceCloudDeployment(ctx context.Context, networkID, deploymentID string) (*CloudDeployment, error) {
	return c.cloudDeployment(ctx, "POST", cloudDeploymentsPath(networkID)+"/"+seg(deploymentID)+"/replace", nil, nil)
}

// ResizeCloudDeployment replaces the deployment's instance with one of sizeClass.
func (c *Client) ResizeCloudDeployment(ctx context.Context, networkID, deploymentID, sizeClass string) (*CloudDeployment, error) {
	body := map[string]string{"size_class": sizeClass}
	return c.cloudDeployment(ctx, "POST", cloudDeploymentsPath(networkID)+"/"+seg(deploymentID)+"/resize", nil, body)
}

func (c *Client) cloudDeployment(ctx context.Context, method, path string, q url.Values, body any) (*CloudDeployment, error) {
	var resp struct {
		Data     CloudDeployment `json:"data"`
		Warnings []string        `json:"warnings"`
	}
	if err := c.do(ctx, method, path, q, body, &resp); err != nil {
		return nil, err
	}
	resp.Data.Warnings = resp.Warnings
	return &resp.Data, nil
}
