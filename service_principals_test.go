package peercloak

import (
	"context"
	"net/http"
	"reflect"
	"testing"
)

func TestServicePrincipalCalls(t *testing.T) {
	ctx := context.Background()
	client, got := relayServer(t, http.StatusOK, `{"data":{"id":"p1","name":"ci","status":"active","scopes":["networks:read"],
		"all_networks":false,"network_ids":["n1"],"any_tag":false,"assignable_tags":["env"],"created_by":"u",
		"creator_is_admin":true,"created_at":"t","updated_at":"t","live_tokens":2,
		"credentials":[{"id":"k1","kind":"key","name":"k","status":"active","creator_is_admin":true}]}}`)

	p, err := client.CreateServicePrincipal(ctx, &CreateServicePrincipalRequest{Name: "ci",
		ServicePrincipalGrant: ServicePrincipalGrant{Scopes: []string{"networks:read"}, NetworkIDs: []string{"n1"},
			AssignableTags: []string{"env"}}})
	if err != nil {
		t.Fatal(err)
	}
	if p.ID != "p1" || p.LiveTokens != 2 || len(p.Credentials) != 1 || p.Credentials[0].Kind != "key" {
		t.Errorf("principal %+v", p)
	}
	_, _ = client.GetServicePrincipal(ctx, "p1")
	_, _ = client.ListServicePrincipals(ctx)
	disabled := "disabled"
	_, retired, _ := client.UpdateServicePrincipal(ctx, "p1", &UpdateServicePrincipalRequest{Status: &disabled})
	if retired != nil {
		t.Errorf("retired %+v from an answer without it", retired)
	}
	want := []relayRequest{
		{"POST", "/api/v1/service-principals", `{"name":"ci","scopes":["networks:read"],"network_ids":["n1"],"assignable_tags":["env"]}`},
		{"GET", "/api/v1/service-principals/p1", ""},
		{"GET", "/api/v1/service-principals", ""},
		{"PATCH", "/api/v1/service-principals/p1", `{"status":"disabled"}`},
	}
	if !reflect.DeepEqual(*got, want) {
		t.Errorf("sent %+v\nwant %+v", *got, want)
	}
}

func TestServicePrincipalRetiredAndPreview(t *testing.T) {
	ctx := context.Background()
	const retired = `{"created":{"webhooks":[{"id":"w1","event_types":["node.created"],"created_at":"t"}],"shares":[],
		"workload_issuers":[{"id":"i1","name":"gh","issuer_url":"u","kind":"github_actions","created_at":"t"}],"trust_rules":[]},
		"revoked":{"registration_tokens":3,"relay_enrollment_tokens":1}}`
	client, _ := relayServer(t, http.StatusOK, `{"data":{"id":"p1","status":"disabled"},"retired":`+retired+`}`)
	p, r, err := client.UpdateServicePrincipal(ctx, "p1", &UpdateServicePrincipalRequest{})
	if err != nil || p.Status != "disabled" || r == nil || r.Revoked.RegistrationTokens != 3 ||
		len(r.Created.Webhooks) != 1 || r.Created.WorkloadIssuers[0].Kind != "github_actions" {
		t.Fatalf("update: %+v %+v %v", p, r, err)
	}

	client, got := relayServer(t, http.StatusOK, retired)
	r, err = client.DeleteServicePrincipal(ctx, "p1")
	if err != nil || r.Revoked.RelayEnrollmentTokens != 1 || (*got)[0].method != "DELETE" {
		t.Fatalf("delete: %+v %v %+v", r, err, *got)
	}

	client, got = relayServer(t, http.StatusOK, `{"operations":["list-networks"],"all_networks":false,
		"networks":[{"id":"n1","name":"prod"}],"any_tag":true,"assignable_tags":[],"allow_regular_enrollment":false,
		"acknowledgement_needed":["any_tag"]}`)
	pv, err := client.PreviewServicePrincipal(ctx, &PreviewServicePrincipalRequest{PrincipalID: "p1",
		ServicePrincipalGrant: ServicePrincipalGrant{AnyTag: true}})
	if err != nil || pv.Networks[0].Name != "prod" || pv.AcknowledgementNeeded[0] != "any_tag" {
		t.Fatalf("preview: %+v %v", pv, err)
	}
	if want := (relayRequest{"POST", "/api/v1/service-principals/preview", `{"principal_id":"p1","any_tag":true}`}); (*got)[0] != want {
		t.Errorf("sent %+v", (*got)[0])
	}
}

func TestAPIKeyCalls(t *testing.T) {
	ctx := context.Background()
	client, got := relayServer(t, http.StatusCreated, `{"data":{"id":"k1","principal_id":"p1","name":"deploy","status":"active",
		"expired":false,"expires_at":"t","scopes":null,"network_ids":["n1"],"assignable_tags":null,"source_cidrs":["10.0.0.0/8"],
		"max_token_seconds":900,"created_by":"u","creator_is_admin":true,"created_at":"t","live_tokens":0},
		"client_id":"k1","client_secret":"pcsk_secret","warnings":["w"]}`)
	days, secs, nets := 7, 900, []string{"n1"}
	k, err := client.CreateAPIKey(ctx, "p1", &CreateAPIKeyRequest{Name: "deploy", ExpiresInDays: &days,
		NetworkIDs: &nets, SourceCIDRs: []string{"10.0.0.0/8"}, MaxTokenSeconds: &secs})
	if err != nil {
		t.Fatal(err)
	}
	if k.ClientID != "k1" || k.ClientSecret != "pcsk_secret" || k.Key.Scopes != nil || k.Key.NetworkIDs[0] != "n1" ||
		k.Key.MaxTokenSeconds != 900 || len(k.Warnings) != 1 {
		t.Errorf("key %+v", k)
	}
	want := relayRequest{"POST", "/api/v1/service-principals/p1/keys",
		`{"name":"deploy","expires_in_days":7,"network_ids":["n1"],"source_cidrs":["10.0.0.0/8"],"max_token_seconds":900}`}
	if (*got)[0] != want {
		t.Errorf("sent %+v", (*got)[0])
	}

	client, got = relayServer(t, http.StatusOK, `{"data":{"id":"k1","status":"disabled"},"revoked_tokens":4}`)
	ch, err := client.DisableAPIKey(ctx, "p1", "k1")
	if err != nil || ch.RevokedTokens != 4 || ch.Key.Status != "disabled" {
		t.Fatalf("disable: %+v %v", ch, err)
	}
	_, _ = client.EnableAPIKey(ctx, "p1", "k1")
	_, _ = client.RevokeAPIKey(ctx, "p1", "k1")
	_, _ = client.ListAPIKeys(ctx, "p1")
	wantPaths := []string{"/api/v1/service-principals/p1/keys/k1/disable", "/api/v1/service-principals/p1/keys/k1/enable",
		"/api/v1/service-principals/p1/keys/k1/revoke", "/api/v1/service-principals/p1/keys"}
	for i, w := range wantPaths {
		if (*got)[i].path != w {
			t.Errorf("request %d to %s, want %s", i, (*got)[i].path, w)
		}
	}
}

func TestFederatedCredentialCalls(t *testing.T) {
	ctx := context.Background()
	client, got := relayServer(t, http.StatusCreated, `{"data":{"id":"c1","principal_id":"p1","name":"gh","status":"active",
		"audience":"peercloak-api-c1","issuer_id":"i1","subject_match":"exact",
		"conditions":[{"claim":["repository_id"],"values":["123"]}],"allow_pull_request_events":false,
		"max_token_age_seconds":600,"single_use":false,"scopes":null,"network_ids":null,"assignable_tags":null,
		"source_cidrs":[],"max_token_seconds":3600,"created_by":"u","creator_is_admin":true,"created_at":"t","live_tokens":0,
		"warnings":[{"code":"token_age","message":"m"}]}}`)
	conds := []TrustCondition{{Claim: []string{"repository_id"}, Values: []string{"123"}}}
	c, err := client.CreateFederatedCredential(ctx, "p1", &CreateFederatedCredentialRequest{Name: "gh", IssuerID: "i1",
		FederatedCredentialFields: FederatedCredentialFields{Conditions: &conds}})
	if err != nil {
		t.Fatal(err)
	}
	if c.Audience != "peercloak-api-c1" || !reflect.DeepEqual(c.Conditions, conds) || len(c.Warnings) != 1 {
		t.Errorf("credential %+v", c)
	}
	want := relayRequest{"POST", "/api/v1/service-principals/p1/federated-credentials",
		`{"name":"gh","issuer_id":"i1","conditions":[{"claim":["repository_id"],"values":["123"]}]}`}
	if (*got)[0] != want {
		t.Errorf("sent %+v", (*got)[0])
	}

	client, got = relayServer(t, http.StatusOK, `{"data":{"id":"c1","status":"disabled"},"revoked_tokens":1}`)
	single := true
	_, _ = client.UpdateFederatedCredential(ctx, "p1", "c1", &UpdateFederatedCredentialRequest{
		FederatedCredentialFields: FederatedCredentialFields{SingleUse: &single}})
	ch, err := client.DisableFederatedCredential(ctx, "p1", "c1")
	if err != nil || ch.RevokedTokens != 1 || ch.Credential.Status != "disabled" {
		t.Fatalf("disable: %+v %v", ch, err)
	}
	_, _ = client.EnableFederatedCredential(ctx, "p1", "c1")
	_, _ = client.GetFederatedCredential(ctx, "p1", "c1")
	_, _ = client.ListFederatedCredentials(ctx, "p1")
	_ = client.DeleteFederatedCredential(ctx, "p1", "c1")
	_, _ = client.TestFederatedCredential(ctx, "p1", "c1", "jwt")
	const base = "/api/v1/service-principals/p1/federated-credentials"
	wantReqs := []relayRequest{
		{"PATCH", base + "/c1", `{"single_use":true}`},
		{"POST", base + "/c1/disable", ""},
		{"POST", base + "/c1/enable", ""},
		{"GET", base + "/c1", ""},
		{"GET", base, ""},
		{"DELETE", base + "/c1", ""},
		{"POST", base + "/c1/test", `{"token":"jwt"}`},
	}
	if !reflect.DeepEqual(*got, wantReqs) {
		t.Errorf("sent %+v\nwant %+v", *got, wantReqs)
	}
}

func TestTestFederatedCredentialResult(t *testing.T) {
	client, _ := relayServer(t, http.StatusOK, `{"data":{"accepted":false,"reason":"audience",
		"checks":[{"name":"signature","passed":true},{"name":"audience","passed":false,"detail":"d"}],"hint":"h"}}`)
	r, err := client.TestFederatedCredential(context.Background(), "p1", "c1", "jwt")
	if err != nil || r.Accepted || r.Reason != "audience" || len(r.Checks) != 2 || r.Checks[1].Passed || r.Hint != "h" {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestGetAccessTokenInfo(t *testing.T) {
	client, got := relayServer(t, http.StatusOK, `{"organization_id":"o1","principal_id":"p1","credential_id":"c1",
		"credential_kind":"federated","token_id":"t1","expires_at":"2026-12-05T13:00:00Z","scopes":["networks:read"],
		"all_networks":false,"network_ids":["n1"],"any_tag":false,"assignable_tags":[],"allow_regular_enrollment":false,
		"federated_issuer":"https://token.actions.githubusercontent.com","federated_subject":"repo:o/r:ref:refs/heads/main"}`)
	info, err := client.GetAccessTokenInfo(context.Background())
	if err != nil || info.CredentialKind != "federated" || info.NetworkIDs[0] != "n1" || info.FederatedSubject == "" {
		t.Fatalf("%+v %v", info, err)
	}
	if (*got)[0].path != "/api/v1/access-token" {
		t.Errorf("sent %+v", (*got)[0])
	}
}
