package peercloak

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"testing"
)

// cloudRequest is what the test server received.
type cloudRequest struct {
	method, path, query, body string
}

// cloudServer answers every request with status and response, and records it.
func cloudServer(t *testing.T, status int, response string) (*Client, *[]cloudRequest) {
	t.Helper()
	var got []cloudRequest
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got = append(got, cloudRequest{r.Method, r.URL.EscapedPath(), r.URL.RawQuery, string(body)})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, response)
	}))
	t.Cleanup(server.Close)
	return NewClient(NewStaticToken("t"), WithBaseURL(server.URL)), &got
}

func sent(t *testing.T, got *[]cloudRequest, want ...cloudRequest) {
	t.Helper()
	if !reflect.DeepEqual(*got, want) {
		t.Errorf("sent %+v\nwant %+v", *got, want)
	}
}

const connectionJSON = `{"data":{"id":"c1","name":"prod","provider":"aws","account_id":"123456789012",
	"status":"pending","verify":{"state":"none"},"external_id":"EXTID","deployer_role_arn":"arn:aws:iam::1:role/d",
	"role_kit":{"module":{"version":"v1","repository":"r","commit":"abc","archive_sha256":"s","signature":"sig"},
	"role_name":"PeerCloakDeployRole","variables":{"external_id":"EXTID"}},"created_by":"u","created_at":"2026-12-06T10:00:00Z"}}`

func TestCloudConnections(t *testing.T) {
	ctx := context.Background()
	client, got := cloudServer(t, http.StatusCreated, connectionJSON)
	c, err := client.CreateCloudConnection(ctx, "123456789012", "prod")
	if err != nil {
		t.Fatal(err)
	}
	if c.ID != "c1" || c.ExternalID != "EXTID" || c.RoleKit == nil || c.RoleKit.Module.Commit != "abc" ||
		c.RoleKit.Variables["external_id"] != "EXTID" || c.Verify.State != "none" {
		t.Errorf("connection: %+v", c)
	}
	if _, err := client.VerifyCloudConnection(ctx, "c1", "arn:aws:iam::123456789012:role/PeerCloakDeployRole"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.GetCloudConnection(ctx, "c/1"); err != nil {
		t.Fatal(err)
	}
	sent(t, got,
		cloudRequest{"POST", "/api/v1/cloud/aws-connections", "", `{"account_id":"123456789012","name":"prod"}`},
		cloudRequest{"POST", "/api/v1/cloud/aws-connections/c1/verify", "", `{"role_arn":"arn:aws:iam::123456789012:role/PeerCloakDeployRole"}`},
		cloudRequest{"GET", "/api/v1/cloud/aws-connections/c%2F1", "", ""})
}

func TestDeleteCloudConnection(t *testing.T) {
	for _, tc := range []struct {
		opts  DisconnectOptions
		query string
	}{
		{DisconnectOptions{}, ""},
		{DisconnectOptions{Detach: true}, "detach=true"},
		{DisconnectOptions{Teardown: true}, "teardown=true"},
	} {
		client, got := cloudServer(t, http.StatusAccepted, "")
		if err := client.DeleteCloudConnection(context.Background(), "c1", tc.opts); err != nil {
			t.Fatal(err)
		}
		sent(t, got, cloudRequest{"DELETE", "/api/v1/cloud/aws-connections/c1", tc.query, ""})
	}
}

func TestListCloudSessions(t *testing.T) {
	client, got := cloudServer(t, http.StatusOK, `{"data":[{"id":"s1","task":"verify","session_class":"read",
		"session_name":"pc-1","started_at":"a","expires_at":"b","outcome":"ok"}],"next_before":"2026-12-06T09:00:00Z"}`)
	page, err := client.ListCloudSessions(context.Background(), "c1", 20, "2026-12-06T10:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Data) != 1 || page.Data[0].SessionClass != "read" || page.NextBefore != "2026-12-06T09:00:00Z" {
		t.Errorf("page: %+v", page)
	}
	sent(t, got, cloudRequest{"GET", "/api/v1/cloud/aws-connections/c1/sessions",
		"before=2026-12-06T10%3A00%3A00Z&limit=20", ""})
}

func TestCloudDeployPolicy(t *testing.T) {
	client, got := cloudServer(t, http.StatusOK, `{"data":{"allowed_regions":["us-east-1"],"default_region":"us-east-1",
		"max_size_class":"M","max_deployments":3,"resize":"manual","image_updates":"notify","repair":"off",
		"maintenance_window":{"day":"sun","hour":3,"duration_hours":2},
		"instance_types":["t4g.small"],"updated_by":"u","updated_at":"x"},"needs_role_update":["c1"]}`)
	res, err := client.SetCloudDeployPolicy(context.Background(), &CloudDeployPolicy{
		AllowedRegions: []string{"us-east-1"}, DefaultRegion: "us-east-1", MaxSizeClass: "M",
		ImageUpdates: "notify", MaintenanceWindow: &CloudMaintenanceWindow{Day: "sun", Hour: 3, DurationHours: 2},
		InstanceTypes: []string{"ignored"}, UpdatedBy: "ignored",
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Policy.MaxSizeClass != "M" || res.Policy.MaintenanceWindow.Day != "sun" ||
		!reflect.DeepEqual(res.NeedsRoleUpdate, []string{"c1"}) || res.Policy.InstanceTypes[0] != "t4g.small" {
		t.Errorf("result: %+v %+v", res.Policy, res.NeedsRoleUpdate)
	}
	// The read-only fields are not sent.
	sent(t, got, cloudRequest{"PUT", "/api/v1/cloud/deploy-policy", "",
		`{"allowed_regions":["us-east-1"],"default_region":"us-east-1","max_size_class":"M","image_updates":"notify",` +
			`"maintenance_window":{"day":"sun","hour":3,"duration_hours":2}}`})
}

func TestRecommendCloudSize(t *testing.T) {
	client, got := cloudServer(t, http.StatusOK, `{"class":"M","instance_type":"t4g.medium","arch":"arm64",
		"by_users":"S","by_throughput":"M","peak_mbps":400,"peak_assumed":true,"capped":false,
		"confidence":"rough","estimate":true,"source":"rough","reason":"throughput"}`)
	r, err := client.RecommendCloudSize(context.Background(), &CloudSizingRequest{Mode: "exit", Users: 100})
	if err != nil {
		t.Fatal(err)
	}
	if r.Class != "M" || !r.Estimate || r.PeakMbps != 400 {
		t.Errorf("sizing: %+v", r)
	}
	sent(t, got, cloudRequest{"POST", "/api/v1/cloud/sizing/recommend", "", `{"mode":"exit","users":100}`})
}

func TestGetRelayDeployKit(t *testing.T) {
	client, got := cloudServer(t, http.StatusOK, `{"data":{"main_tf":"m","terraform_tfvars":"v","instructions":["i"],
		"verify":"cosign","module":{"version":"v1","repository":"r","commit":"c","archive_sha256":"s","signature":"g"},
		"region":"us-east-1","size":"S","arch":"arm64","instance_type":"t4g.small","ami_id":"ami-1","image_version":"1"}}`)
	kit, err := client.GetRelayDeployKit(context.Background(), "n1", "r1", &DeployKitRequest{
		Size: "S", ControllerURL: "https://api.example", SubnetID: "subnet-0123456789abcdef0"})
	if err != nil {
		t.Fatal(err)
	}
	if kit.MainTF != "m" || kit.TFVars != "v" || kit.Module.Commit != "c" || kit.AMIID != "ami-1" {
		t.Errorf("kit: %+v", kit)
	}
	sent(t, got, cloudRequest{"GET", "/api/v1/networks/n1/relays/r1/deploy-kit",
		"controller_url=https%3A%2F%2Fapi.example&size=S&subnet_id=subnet-0123456789abcdef0", ""})
}

const deploymentJSON = `{"data":{"id":"d1","network_id":"n1","connection_id":"c1","relay_id":"r1","name":"edge",
	"mode":"exit","region":"us-east-1","size_class":"S","instance_type":"t4g.small","arch":"arm64","users":10,
	"status":"ready","drift":["INSTANCE_STOPPED"],"recommended_size":"M","image_update_available":true,
	"exit_policy":{"policy_id":"p1","position":"backup","attached":true,"create_baseline_allow":true},
	"created_by":"u","created_at":"a","updated_at":"b"},"warnings":["offline briefly"]}`

func TestCloudDeployments(t *testing.T) {
	ctx := context.Background()
	yes := true
	client, got := cloudServer(t, http.StatusAccepted, deploymentJSON)
	d, err := client.CreateCloudDeployment(ctx, "n1", &CloudDeploymentRequest{ConnectionID: "c1", Name: "edge",
		Mode: "exit", Users: 10, ExitPolicy: &CloudDeploymentExitPolicy{PolicyID: "p1", CreateBaselineAllow: new(bool)}})
	if err != nil {
		t.Fatal(err)
	}
	want := &CloudDeployment{ID: "d1", NetworkID: "n1", ConnectionID: "c1", RelayID: "r1", Name: "edge", Mode: "exit",
		Region: "us-east-1", SizeClass: "S", InstanceType: "t4g.small", Arch: "arm64", Users: 10, Status: "ready",
		Drift: []string{"INSTANCE_STOPPED"}, RecommendedSize: "M", ImageUpdateAvailable: true,
		ExitPolicy: &CloudDeploymentExitPolicy{PolicyID: "p1", Position: "backup", Attached: true, CreateBaselineAllow: &yes},
		CreatedBy:  "u", CreatedAt: "a", UpdatedAt: "b", Warnings: []string{"offline briefly"}}
	if !reflect.DeepEqual(d, want) {
		t.Errorf("deployment: %+v\nwant %+v", d, want)
	}
	for _, call := range []func() (*CloudDeployment, error){
		func() (*CloudDeployment, error) { return client.GetCloudDeployment(ctx, "n1", "d1") },
		func() (*CloudDeployment, error) { return client.ReplaceCloudDeployment(ctx, "n1", "d1") },
		func() (*CloudDeployment, error) { return client.ResizeCloudDeployment(ctx, "n1", "d1", "M") },
		func() (*CloudDeployment, error) { return client.TeardownCloudDeployment(ctx, "n1", "d1") },
		func() (*CloudDeployment, error) { return client.ConfirmCloudDeploymentCleanup(ctx, "n1", "d1") },
	} {
		if _, err := call(); err != nil {
			t.Fatal(err)
		}
	}
	base := "/api/v1/networks/n1/cloud-deployments"
	sent(t, got,
		cloudRequest{"POST", base, "", `{"connection_id":"c1","name":"edge","mode":"exit","users":10,"exit_policy":{"policy_id":"p1","create_baseline_allow":false}}`},
		cloudRequest{"GET", base + "/d1", "", ""},
		cloudRequest{"POST", base + "/d1/replace", "", ""},
		cloudRequest{"POST", base + "/d1/resize", "", `{"size_class":"M"}`},
		cloudRequest{"DELETE", base + "/d1", "", ""},
		cloudRequest{"DELETE", base + "/d1", "confirm_cleanup=true", ""})
}

func TestListCloudDeployments(t *testing.T) {
	client, got := cloudServer(t, http.StatusOK, `{"data":[{"id":"d1","status":"failed_cleanup","fix":"terminate i-1"}]}`)
	list, err := client.ListCloudDeployments(context.Background(), "n1")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Status != "failed_cleanup" || list[0].Fix != "terminate i-1" {
		t.Errorf("list: %+v", list)
	}
	sent(t, got, cloudRequest{"GET", "/api/v1/networks/n1/cloud-deployments", "", ""})
}

// A refusal comes back as an APIError with the server's status and detail.
func TestCloudErrors(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		status int
		call   func(c *Client) error
	}{
		{http.StatusConflict, func(c *Client) error {
			_, err := c.ReplaceCloudDeployment(ctx, "n1", "d1")
			return err
		}},
		{http.StatusUnprocessableEntity, func(c *Client) error {
			_, err := c.ResizeCloudDeployment(ctx, "n1", "d1", "XL")
			return err
		}},
		{http.StatusNotFound, func(c *Client) error {
			return c.DeleteCloudConnection(ctx, "c1", DisconnectOptions{Teardown: true})
		}},
		{http.StatusForbidden, func(c *Client) error {
			_, err := c.GetCloudDeployPolicy(ctx)
			return err
		}},
	} {
		client, _ := cloudServer(t, tc.status, `{"title":"x","status":`+strconv.Itoa(tc.status)+`,"detail":"refused"}`)
		err := tc.call(client)
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.Status != tc.status || apiErr.Detail != "refused" {
			t.Errorf("status %d: %v", tc.status, err)
		}
	}
}
