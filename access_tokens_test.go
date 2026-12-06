package peercloak

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestListAccessTokensReadsEveryPage(t *testing.T) {
	var queries []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.EscapedPath() != "/api/v1/service-principals/p1/tokens" {
			t.Errorf("request %s %s", r.Method, r.URL.EscapedPath())
		}
		queries = append(queries, r.URL.RawQuery)
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("cursor") == "" {
			_, _ = io.WriteString(w, `{"data":[{"id":"t2","credential_id":"k1","credential_kind":"key","credential_name":"deploy",
				"issued_at":"2026-12-06T10:00:00Z","expires_at":"2026-12-06T11:00:00Z","requested_scopes":null,"source_ip":"192.0.2.1"}],
				"meta":{"has_more":true,"next_cursor":"c1"}}`)
			return
		}
		_, _ = io.WriteString(w, `{"data":[{"id":"t1","credential_id":"f1","credential_kind":"federated","credential_name":"gh",
			"issued_at":"2026-12-06T09:00:00Z","expires_at":"2026-12-06T10:00:00Z","requested_scopes":["nodes:read"],
			"source_ip":null,"issuer":"https://issuer.example","subject":"repo:o/r"}],"meta":{"has_more":false}}`)
	}))
	t.Cleanup(server.Close)
	client := NewClient(NewStaticToken("t"), WithBaseURL(server.URL))

	tokens, err := client.ListAccessTokens(context.Background(), "p1", "k1")
	if err != nil {
		t.Fatal(err)
	}
	if len(tokens) != 2 || tokens[0].ID != "t2" || tokens[0].RequestedScopes != nil || *tokens[0].SourceIP != "192.0.2.1" ||
		tokens[1].CredentialKind != "federated" || tokens[1].Issuer != "https://issuer.example" ||
		tokens[1].Subject != "repo:o/r" || tokens[1].SourceIP != nil || tokens[1].RequestedScopes[0] != "nodes:read" {
		t.Errorf("tokens %+v %+v", tokens[0], tokens[1])
	}
	want := []string{"credential_id=k1&limit=2000", "credential_id=k1&cursor=c1&limit=2000"}
	if len(queries) != 2 || queries[0] != want[0] || queries[1] != want[1] {
		t.Errorf("queries %v, want %v", queries, want)
	}

	queries = nil
	if _, err := client.ListAccessTokens(context.Background(), "p1", ""); err != nil || queries[0] != "limit=2000" {
		t.Errorf("whole principal: %v %v", queries, err)
	}
}

func TestRevokeAccessTokenCalls(t *testing.T) {
	ctx := context.Background()
	client, got := relayServer(t, http.StatusOK, `{"revoked":true}`)
	ok, err := client.RevokeAccessToken(ctx, "t1")
	if err != nil || !ok {
		t.Fatalf("revoke: %v %v", ok, err)
	}
	if want := (relayRequest{"DELETE", "/api/v1/access-tokens/t1", ""}); (*got)[0] != want {
		t.Errorf("sent %+v", (*got)[0])
	}

	client, _ = relayServer(t, http.StatusOK, `{"revoked":false}`)
	if ok, err := client.RevokeAccessToken(ctx, "t1"); err != nil || ok {
		t.Errorf("revoke again: %v %v", ok, err)
	}

	client, got = relayServer(t, http.StatusOK, `{"revoked_tokens":3,"detail":"d"}`)
	n, err := client.RevokeAccessTokens(ctx, "p1", "")
	if err != nil || n != 3 {
		t.Fatalf("revoke all: %d %v", n, err)
	}
	if _, err := client.RevokeAccessTokens(ctx, "p1", "k1"); err != nil {
		t.Fatal(err)
	}
	want := []relayRequest{
		{"POST", "/api/v1/service-principals/p1/tokens/revoke", ""},
		{"POST", "/api/v1/service-principals/p1/tokens/revoke", `{"credential_id":"k1"}`},
	}
	for i, w := range want {
		if (*got)[i] != w {
			t.Errorf("request %d %+v, want %+v", i, (*got)[i], w)
		}
	}

	client, _ = relayServer(t, http.StatusNotFound, `{"title":"Not Found","status":404,"detail":"access token not found"}`)
	var apiErr *APIError
	if _, err := client.RevokeAccessToken(ctx, "nope"); !errors.As(err, &apiErr) || apiErr.Status != http.StatusNotFound {
		t.Errorf("404: %v", err)
	}
}
