package peercloak

import (
	"context"
	"net/http"
	"reflect"
	"testing"
)

// A node's policy_enforcement is decoded as the API sends it, and stays nil for a node
// whose agent has never reported, so that is not mistaken for a node that does not
// enforce its policy.
func TestNode_PolicyEnforcement(t *testing.T) {
	client, _ := relayServer(t, http.StatusOK, `{"data":[
		{"id":"n1","network_id":"net","name":"build-7","public_key":"pk1","overlay_ip":"100.64.0.7",
			"owner_id":"u1","status":"online","exit_node":false,
			"policy_enforcement":{"enforced":false,"reason":"nftables is not available","since":"2026-12-06T15:30:00Z"},
			"agent_version":"0.3.9","created_at":"2026-12-01T10:00:00Z","updated_at":"2026-12-06T15:30:00Z",
			"ephemeral":false},
		{"id":"n2","network_id":"net","name":"web-1","public_key":"pk2","overlay_ip":"100.64.0.8",
			"owner_id":"u1","status":"online","exit_node":false,
			"policy_enforcement":{"enforced":true,"since":"2026-12-06T15:31:00Z"},
			"created_at":"2026-12-01T10:00:00Z","updated_at":"2026-12-06T15:31:00Z","ephemeral":false},
		{"id":"n3","network_id":"net","name":"old","public_key":"pk3","overlay_ip":"100.64.0.9",
			"owner_id":"u1","status":"offline","exit_node":false,
			"created_at":"2026-11-01T10:00:00Z","updated_at":"2026-11-01T10:00:00Z","ephemeral":false}
	],"meta":{"has_more":false}}`)
	nodes, _, err := client.Nodes("net").List(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []*NodePolicyEnforcement{
		{Enforced: false, Reason: "nftables is not available", Since: "2026-12-06T15:30:00Z"},
		{Enforced: true, Since: "2026-12-06T15:31:00Z"},
		nil,
	}
	if len(nodes) != len(want) {
		t.Fatalf("got %d nodes, want %d", len(nodes), len(want))
	}
	for i, n := range nodes {
		if !reflect.DeepEqual(n.PolicyEnforcement, want[i]) {
			t.Errorf("node %s policy_enforcement = %+v, want %+v", n.ID, n.PolicyEnforcement, want[i])
		}
	}
}
