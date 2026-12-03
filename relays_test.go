package peercloak

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

// relayRequest is what the test server received.
type relayRequest struct {
	method, path, body string
}

// relayServer answers every request with status and response, and records it.
func relayServer(t *testing.T, status int, response string) (*Client, *[]relayRequest) {
	t.Helper()
	var got []relayRequest
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got = append(got, relayRequest{r.Method, r.URL.EscapedPath(), string(body)})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, response)
	}))
	t.Cleanup(server.Close)
	return NewClient(NewStaticToken("t"), WithBaseURL(server.URL)), &got
}

func TestCreateRelay(t *testing.T) {
	client, got := relayServer(t, http.StatusCreated, `{"data":{
		"id":"r1","network_id":"net","scope":"network","name":"edge-1","region":"us-east-1","mode":"both",
		"status":"pending","key_generation":0,"created_at":"2026-12-01T10:00:00Z",
		"enrollment":{"token":"pcr1_secret","expires_at":"2026-12-01T11:00:00Z"},
		"image_info":{"version":"2026.12.1","client_version":"0.3.2","region":"us-east-1",
			"images":[{"arch":"arm64","ami_id":"ami-1","instance_type":"t4g.small"}]},
		"warnings":["w"]}}`)
	off, on, resolvers := false, true, []string{"9.9.9.9"}

	relay, err := client.CreateRelay(context.Background(), "net", &CreateRelayRequest{
		Name: "edge-1", Region: "us-east-1", Mode: "both",
		ExpectedPublicIP: "203.0.113.7", EnrollmentTTLSeconds: 600,
		ExitSettings: &RelayExitSettings{NATMasquerade: &on, DNSRouting: &off, DNSResolvers: &resolvers},
	})
	if err != nil {
		t.Fatal(err)
	}

	sent := relayRequest{"POST", "/api/v1/networks/net/relays",
		`{"name":"edge-1","region":"us-east-1","mode":"both","expected_public_ip":"203.0.113.7",` +
			`"enrollment_ttl_seconds":600,"exit_settings":{"nat_masquerade":true,"dns_routing":false,` +
			`"dns_resolvers":["9.9.9.9"]}}`}
	if !reflect.DeepEqual(*got, []relayRequest{sent}) {
		t.Errorf("sent %+v, want %+v", *got, sent)
	}
	want := &Relay{
		ID: "r1", NetworkID: "net", Scope: "network", Name: "edge-1", Region: "us-east-1", Mode: "both",
		Status: "pending", CreatedAt: "2026-12-01T10:00:00Z",
		Enrollment: &RelayEnrollment{Token: "pcr1_secret", ExpiresAt: "2026-12-01T11:00:00Z"},
		ImageInfo: &RelayImageInfo{Version: "2026.12.1", ClientVersion: "0.3.2", Region: "us-east-1",
			Images: []RelayImage{{Arch: "arm64", AMIID: "ami-1", InstanceType: "t4g.small"}}},
		Warnings: []string{"w"},
	}
	if !reflect.DeepEqual(relay, want) {
		t.Errorf("relay = %+v, want %+v", relay, want)
	}
}

// Settings left unset are not sent, so the server applies its defaults. A false setting
// and an empty resolver list are sent.
func TestCreateRelay_UnsetFields(t *testing.T) {
	empty := []string{}
	for _, tc := range []struct {
		settings *RelayExitSettings
		want     string
	}{
		{nil, `{"name":"n","region":"us-east-1","mode":"exit"}`},
		{&RelayExitSettings{}, `{"name":"n","region":"us-east-1","mode":"exit","exit_settings":{}}`},
		{&RelayExitSettings{DNSResolvers: &empty},
			`{"name":"n","region":"us-east-1","mode":"exit","exit_settings":{"dns_resolvers":[]}}`},
	} {
		client, got := relayServer(t, http.StatusCreated, `{"data":{}}`)
		if _, err := client.CreateRelay(context.Background(), "net", &CreateRelayRequest{
			Name: "n", Region: "us-east-1", Mode: "exit", ExitSettings: tc.settings,
		}); err != nil {
			t.Fatal(err)
		}
		if len(*got) != 1 || (*got)[0].body != tc.want {
			t.Errorf("sent %+v, want body %s", *got, tc.want)
		}
	}
}

// An enrolled organization relay, as listed under a network.
func TestListRelays(t *testing.T) {
	client, got := relayServer(t, http.StatusOK, `{"data":[
		{"id":"r1","network_id":"net","scope":"network","status":"online","key_generation":2,
		 "public_ip":"203.0.113.7","relay_version":"2026.12.1","node_id":"node",
		 "enrolled_at":"2026-12-01T10:00:00Z","last_seen":"2026-12-01T10:05:00Z"},
		{"id":"r2","network_id":null,"scope":"organization","status":"offline",
		 "status_detail":"no heartbeat","inherited":true}],"meta":{"has_more":false}}`)

	relays, err := client.ListRelays(context.Background(), "net")
	if err != nil {
		t.Fatal(err)
	}
	if want := []relayRequest{{"GET", "/api/v1/networks/net/relays", ""}}; !reflect.DeepEqual(*got, want) {
		t.Errorf("sent %+v", *got)
	}
	want := []*Relay{
		{ID: "r1", NetworkID: "net", Scope: "network", Status: "online", KeyGeneration: 2,
			PublicIP: "203.0.113.7", RelayVersion: "2026.12.1", NodeID: "node",
			EnrolledAt: "2026-12-01T10:00:00Z", LastSeen: "2026-12-01T10:05:00Z"},
		{ID: "r2", Scope: "organization", Status: "offline", StatusDetail: "no heartbeat", Inherited: true},
	}
	if !reflect.DeepEqual(relays, want) {
		t.Errorf("relays = %+v", relays)
	}
}

// Every call reaches its own route, and an identifier cannot move it to another.
func TestRelayRoutes(t *testing.T) {
	const (
		network, relay  = "n/1", "r?x=1"
		scoped          = "/api/v1/networks/n%2F1/relays"
		one             = scoped + "/r%3Fx=1"
		org             = "/api/v1/relays"
		orgOne          = org + "/r%3Fx=1"
		single          = `{"data":{"id":"r1"}}`
		list            = `{"data":[{"id":"r1"}]}`
		token           = `{"data":{"token":"pcr1_secret","expires_at":"2026-12-01T11:00:00Z"}}`
		create          = `{"name":"n","region":"us-east-1","mode":"relay"}`
		created, ok     = http.StatusCreated, http.StatusOK
		deleted         = http.StatusNoContent
		ttl, defaultTTL = `{"enrollment_ttl_seconds":600}`, `{}`
	)
	req := &CreateRelayRequest{Name: "n", Region: "us-east-1", Mode: "relay"}
	tenMinutes := &RelayEnrollmentTokenRequest{EnrollmentTTLSeconds: 600}

	one1 := func(r *Relay, err error) (string, error) {
		if r == nil {
			return "", err
		}
		return r.ID, err
	}
	many := func(r []*Relay, err error) (string, error) {
		if len(r) != 1 {
			return "", err
		}
		return r[0].ID, err
	}
	tok := func(e *RelayEnrollment, err error) (string, error) {
		if e == nil {
			return "", err
		}
		return e.Token, err
	}
	none := func(err error) (string, error) { return "", err }

	ctx := context.Background()
	for _, tc := range []struct {
		name     string
		status   int
		response string
		call     func(*Client) (string, error)
		sent     relayRequest
		result   string
	}{
		{"CreateRelay", created, single,
			func(c *Client) (string, error) { return one1(c.CreateRelay(ctx, network, req)) },
			relayRequest{"POST", scoped, create}, "r1"},
		{"ListRelays", ok, list,
			func(c *Client) (string, error) { return many(c.ListRelays(ctx, network)) },
			relayRequest{"GET", scoped, ""}, "r1"},
		{"GetRelay", ok, single,
			func(c *Client) (string, error) { return one1(c.GetRelay(ctx, network, relay)) },
			relayRequest{"GET", one, ""}, "r1"},
		{"DeleteRelay", deleted, "",
			func(c *Client) (string, error) { return none(c.DeleteRelay(ctx, network, relay)) },
			relayRequest{"DELETE", one, ""}, ""},
		{"NewRelayEnrollmentToken", created, token,
			func(c *Client) (string, error) {
				return tok(c.NewRelayEnrollmentToken(ctx, network, relay, tenMinutes))
			},
			relayRequest{"POST", one + "/enrollment-tokens", ttl}, "pcr1_secret"},
		{"NewRelayEnrollmentToken, default TTL", created, token,
			func(c *Client) (string, error) { return tok(c.NewRelayEnrollmentToken(ctx, network, relay, nil)) },
			relayRequest{"POST", one + "/enrollment-tokens", defaultTTL}, "pcr1_secret"},
		{"CreateOrgRelay", created, single,
			func(c *Client) (string, error) { return one1(c.CreateOrgRelay(ctx, req)) },
			relayRequest{"POST", org, create}, "r1"},
		{"ListOrgRelays", ok, list,
			func(c *Client) (string, error) { return many(c.ListOrgRelays(ctx)) },
			relayRequest{"GET", org, ""}, "r1"},
		{"GetOrgRelay", ok, single,
			func(c *Client) (string, error) { return one1(c.GetOrgRelay(ctx, relay)) },
			relayRequest{"GET", orgOne, ""}, "r1"},
		{"DeleteOrgRelay", deleted, "",
			func(c *Client) (string, error) { return none(c.DeleteOrgRelay(ctx, relay)) },
			relayRequest{"DELETE", orgOne, ""}, ""},
		{"NewOrgRelayEnrollmentToken", created, token,
			func(c *Client) (string, error) { return tok(c.NewOrgRelayEnrollmentToken(ctx, relay, tenMinutes)) },
			relayRequest{"POST", orgOne + "/enrollment-tokens", ttl}, "pcr1_secret"},
		{"NewOrgRelayEnrollmentToken, default TTL", created, token,
			func(c *Client) (string, error) { return tok(c.NewOrgRelayEnrollmentToken(ctx, relay, nil)) },
			relayRequest{"POST", orgOne + "/enrollment-tokens", defaultTTL}, "pcr1_secret"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, got := relayServer(t, tc.status, tc.response)
			result, err := tc.call(client)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(*got, []relayRequest{tc.sent}) {
				t.Errorf("sent %+v, want %+v", *got, tc.sent)
			}
			if result != tc.result {
				t.Errorf("result = %q, want %q", result, tc.result)
			}
		})
	}
}

// A refusal reaches the caller as an APIError, with no relay, token or list.
func TestRelayErrors(t *testing.T) {
	ctx := context.Background()
	req := &CreateRelayRequest{Name: "n", Region: "us-east-1", Mode: "relay"}
	for name, call := range map[string]func(*Client) (bool, error){
		"CreateRelay": func(c *Client) (bool, error) { r, err := c.CreateRelay(ctx, "n", req); return r == nil, err },
		"ListRelays":  func(c *Client) (bool, error) { r, err := c.ListRelays(ctx, "n"); return r == nil, err },
		"GetRelay":    func(c *Client) (bool, error) { r, err := c.GetRelay(ctx, "n", "r"); return r == nil, err },
		"DeleteRelay": func(c *Client) (bool, error) { return true, c.DeleteRelay(ctx, "n", "r") },
		"NewRelayEnrollmentToken": func(c *Client) (bool, error) {
			e, err := c.NewRelayEnrollmentToken(ctx, "n", "r", nil)
			return e == nil, err
		},
		"CreateOrgRelay": func(c *Client) (bool, error) { r, err := c.CreateOrgRelay(ctx, req); return r == nil, err },
		"ListOrgRelays":  func(c *Client) (bool, error) { r, err := c.ListOrgRelays(ctx); return r == nil, err },
		"GetOrgRelay":    func(c *Client) (bool, error) { r, err := c.GetOrgRelay(ctx, "r"); return r == nil, err },
		"DeleteOrgRelay": func(c *Client) (bool, error) { return true, c.DeleteOrgRelay(ctx, "r") },
		"NewOrgRelayEnrollmentToken": func(c *Client) (bool, error) {
			e, err := c.NewOrgRelayEnrollmentToken(ctx, "r", nil)
			return e == nil, err
		},
	} {
		t.Run(name, func(t *testing.T) {
			client, _ := relayServer(t, http.StatusForbidden,
				`{"title":"Forbidden","status":403,"detail":"your role does not permit this operation"}`)
			empty, err := call(client)
			apiErr, ok := IsAPIError(err)
			if !ok || !apiErr.IsForbidden() || apiErr.Detail != "your role does not permit this operation" {
				t.Errorf("err = %v", err)
			}
			if !empty {
				t.Error("a result was returned with the error")
			}
		})
	}
}
