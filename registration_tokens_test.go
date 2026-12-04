package peercloak

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

func TestCreateRegistrationToken(t *testing.T) {
	client, got := relayServer(t, http.StatusOK, `{"data":{"id":"t1","network_id":"net","token":"pcrt_x",
		"expires_at":"2026-12-04T13:00:00Z","created_at":"2026-12-04T12:00:00Z","ephemeral":true,
		"metadata":{"ci":"true"},"reap_after_seconds":900,"reusable":true,"max_uses":5,"uses":0,
		"warnings":[{"code":"manual_topology","message":"m"}]}}`)
	five := 5
	tok, err := client.CreateRegistrationToken(context.Background(), "net", &CreateRegistrationTokenRequest{
		TTLSeconds: 86400, Ephemeral: true, Metadata: map[string]string{"ci": "true"}, Reusable: true, MaxUses: &five,
	})
	if err != nil {
		t.Fatal(err)
	}
	want := relayRequest{"POST", "/api/v1/networks/net/registration-tokens",
		`{"ttl_seconds":86400,"ephemeral":true,"metadata":{"ci":"true"},"reusable":true,"max_uses":5}`}
	if (*got)[0] != want {
		t.Errorf("sent %+v, want %+v", (*got)[0], want)
	}
	wantTok := &RegistrationToken{ID: "t1", NetworkID: "net", Token: "pcrt_x", ExpiresAt: "2026-12-04T13:00:00Z",
		CreatedAt: "2026-12-04T12:00:00Z", Ephemeral: true, Metadata: map[string]string{"ci": "true"},
		ReapAfterSeconds: 900, Reusable: true, MaxUses: &five, Warnings: []Warning{{"manual_topology", "m"}}}
	if !reflect.DeepEqual(tok, wantTok) {
		t.Errorf("got %+v, want %+v", tok, wantTok)
	}
}

// A zero TTLSeconds goes on the wire as 3600: the API refuses ttl_seconds below 60.
func TestCreateRegistrationToken_DefaultTTL(t *testing.T) {
	client, got := relayServer(t, http.StatusOK, `{"data":{"id":"t1"}}`)
	if _, err := client.CreateRegistrationToken(context.Background(), "net", nil); err != nil {
		t.Fatal(err)
	}
	if body := (*got)[0].body; body != `{"ttl_seconds":3600}` {
		t.Errorf("body %s", body)
	}
}

func TestNode_EphemeralAndTokenFilter(t *testing.T) {
	var query string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"data":[{"id":"n1","ephemeral":true,"registration_token_id":"t1"}],"meta":{"has_more":false}}`)
	}))
	defer server.Close()
	client := NewClient(NewStaticToken("t"), WithBaseURL(server.URL))
	nodes, _, err := client.Nodes("net").List(context.Background(), &ListNodesOptions{RegistrationTokenID: "t1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 1 || !nodes[0].Ephemeral || nodes[0].RegistrationTokenID != "t1" {
		t.Errorf("nodes %+v", nodes)
	}
	if query != "registration_token_id=t1" {
		t.Errorf("query %q", query)
	}
}
