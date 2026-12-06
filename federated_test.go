package peercloak

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

func TestWorkloadIssuerRoundTrip(t *testing.T) {
	client, got := relayServer(t, http.StatusOK, `{"data":{"id":"i1","name":"gh","issuer_url":"https://token.actions.githubusercontent.com",
		"kind":"github_actions","key_source":"discovery","created_by":"u","created_at":"t","updated_at":"t"}}`)
	iss, err := client.CreateWorkloadIssuer(context.Background(), &CreateWorkloadIssuerRequest{
		Name: "gh", IssuerURL: "https://token.actions.githubusercontent.com", Kind: "github_actions", KeySource: "discovery"})
	if err != nil {
		t.Fatal(err)
	}
	want := relayRequest{"POST", "/api/v1/workload-issuers",
		`{"name":"gh","issuer_url":"https://token.actions.githubusercontent.com","kind":"github_actions","key_source":"discovery"}`}
	if (*got)[0] != want {
		t.Errorf("sent %+v", (*got)[0])
	}
	if iss.ID != "i1" || iss.Kind != "github_actions" {
		t.Errorf("got %+v", iss)
	}
	*got = nil
	name := "renamed"
	_, _ = client.UpdateWorkloadIssuer(context.Background(), "i1", &UpdateWorkloadIssuerRequest{Name: &name})
	if (*got)[0] != (relayRequest{"PATCH", "/api/v1/workload-issuers/i1", `{"name":"renamed"}`}) {
		t.Errorf("update sent %+v", (*got)[0])
	}
}

func TestTrustRuleRoundTrip(t *testing.T) {
	client, got := relayServer(t, http.StatusOK, `{"data":{"id":"r1","name":"ci","issuer_id":"i1","network_id":"n1",
		"audience":"peercloak-enroll-r1","subject_match":"exact","conditions":[{"claim":["repository_id"],"values":["123"]}],
		"max_enrollments_per_hour":100,"max_token_age_seconds":600,"enabled":true,"created_by":"u","creator_is_member":true,
		"created_at":"t","updated_at":"t","warnings":[{"code":"token_age","message":"m"}]}}`)
	conds := []TrustCondition{{Claim: []string{"repository_id"}, Values: []string{"123"}}}
	name := "ci"
	rule, err := client.CreateTrustRule(context.Background(), &CreateTrustRuleRequest{
		IssuerID: "i1", NetworkID: "n1", TrustRuleFields: TrustRuleFields{Name: &name, Conditions: &conds}})
	if err != nil {
		t.Fatal(err)
	}
	var sent map[string]any
	_ = json.Unmarshal([]byte((*got)[0].body), &sent)
	if (*got)[0].path != "/api/v1/enrollment-trust-rules" || sent["issuer_id"] != "i1" || sent["name"] != "ci" {
		t.Errorf("sent %+v", (*got)[0])
	}
	if rule.Audience != "peercloak-enroll-r1" || len(rule.Warnings) != 1 || !reflect.DeepEqual(rule.Conditions, conds) {
		t.Errorf("rule %+v", rule)
	}
}

// The exchange sends no Authorization header: the workload token is the authority.
func TestExchangeEnrollmentToken(t *testing.T) {
	var auth, path string
	var body map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, path = r.Header.Get("Authorization"), r.URL.Path
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		if body["token"] == "bad" {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"status":401,"detail":"enrollment refused"}`)
			return
		}
		_, _ = io.WriteString(w, `{"token":"pcrt_x","expires_at":"t","network_id":"n1","ephemeral":true,"reap_after_seconds":900}`)
	}))
	defer srv.Close()
	out, err := ExchangeEnrollmentToken(context.Background(), nil, srv.URL, "r1", "jwt")
	if err != nil {
		t.Fatal(err)
	}
	if auth != "" || path != "/api/v1/enroll/oidc" || body["rule_id"] != "r1" || body["token"] != "jwt" {
		t.Errorf("sent auth=%q path=%q body=%v", auth, path, body)
	}
	if out.Token != "pcrt_x" || !out.Ephemeral || out.ReapAfterSeconds != 900 {
		t.Errorf("out %+v", out)
	}
	_, err = ExchangeEnrollmentToken(context.Background(), nil, srv.URL, "r1", "bad")
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Status != 401 {
		t.Errorf("refusal: %v", err)
	}
}

func TestListNodesEnrolledByFilter(t *testing.T) {
	var query string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query = r.URL.RawQuery
		_, _ = io.WriteString(w, `{"data":[{"id":"n","enrolled_by":"workload:r1"}],"meta":{}}`)
	}))
	defer srv.Close()
	client := NewClient(NewStaticToken("t"), WithBaseURL(srv.URL))
	nodes, _, err := client.Nodes("net").List(context.Background(), &ListNodesOptions{EnrolledBy: "workload:r1"})
	if err != nil || len(nodes) != 1 || nodes[0].EnrolledBy != "workload:r1" {
		t.Fatalf("%v %+v", err, nodes)
	}
	if query != "enrolled_by=workload%3Ar1" {
		t.Errorf("query %q", query)
	}
}

// An empty NodeMetadata is sent, so an update can remove every tag; nil leaves the tags
// out of the request. The create request keeps its issuer and network.
func TestTrustRuleNodeMetadataEmptyIsSent(t *testing.T) {
	enabled := false
	for _, tc := range []struct {
		name   string
		fields TrustRuleFields
		want   string
	}{
		{"nil leaves the tags", TrustRuleFields{Enabled: &enabled}, `{"enabled":false}`},
		{"empty clears them", TrustRuleFields{NodeMetadata: map[string]string{}}, `{"node_metadata":{}}`},
		{"tags set them", TrustRuleFields{NodeMetadata: map[string]string{"role": "ci"}}, `{"node_metadata":{"role":"ci"}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, got := relayServer(t, http.StatusOK, `{"data":{"id":"r1"}}`)
			if _, err := client.UpdateTrustRule(context.Background(), "r1", &tc.fields); err != nil {
				t.Fatal(err)
			}
			if (*got)[0] != (relayRequest{"PATCH", "/api/v1/enrollment-trust-rules/r1", tc.want}) {
				t.Errorf("sent %+v, want body %s", (*got)[0], tc.want)
			}
		})
	}

	name := "ci"
	body, err := json.Marshal(&CreateTrustRuleRequest{IssuerID: "i1", NetworkID: "n1",
		TrustRuleFields: TrustRuleFields{Name: &name, NodeMetadata: map[string]string{}}})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"issuer_id":"i1","network_id":"n1","name":"ci","node_metadata":{}}`; string(body) != want {
		t.Errorf("create sent %s, want %s", body, want)
	}
	body, _ = json.Marshal(CreateTrustRuleRequest{IssuerID: "i1", NetworkID: "n1"})
	if want := `{"issuer_id":"i1","network_id":"n1"}`; string(body) != want {
		t.Errorf("create without fields sent %s, want %s", body, want)
	}
}
