package peercloak

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestExitPolicies_Requests(t *testing.T) {
	var method, path, body string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		method, path, body = r.Method, r.URL.EscapedPath(), string(b)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/networks/net/exit-policies":
			_, _ = io.WriteString(w, `{"data":[{"id":"p1","notify":{"email":["a@example.test"]},"exits":["n1"]}]}`)
		case r.URL.Path == "/api/v1/networks/net/exit-policies/preview":
			_, _ = io.WriteString(w, `{"data":{"covered_nodes":[{"node_id":"n2","name":"laptop"}],"warnings":["w"]}}`)
		default:
			_, _ = io.WriteString(w, `{"data":{"id":"p1","name":"office","strict":true,"warnings":["w"]}}`)
		}
	}))
	defer server.Close()
	client := NewClient(NewStaticToken("t"), WithBaseURL(server.URL))
	policies := client.ExitPolicies("net")
	ctx := context.Background()
	expect := func(wantMethod, wantPath, wantBody string) {
		t.Helper()
		if method != wantMethod || path != wantPath || body != wantBody {
			t.Errorf("sent %s %s %s\nwant %s %s %s", method, path, body, wantMethod, wantPath, wantBody)
		}
	}

	off, exits := false, []string{"n1"}
	create := &CreateExitPolicyRequest{
		Name: "office", Scope: ExitPolicyScope{Kind: "network"}, Mode: "default",
		ExitPolicyFields: ExitPolicyFields{Exits: &exits, FailClosed: &off, Notify: &ExitNotify{Email: EmailKeyword("off")}},
	}
	got, err := policies.Create(ctx, create)
	if err != nil || got.ID != "p1" || !got.Strict || len(got.Warnings) != 1 {
		t.Fatalf("Create: %+v, %v", got, err)
	}
	expect("POST", "/api/v1/networks/net/exit-policies",
		`{"name":"office","scope":{"kind":"network"},"mode":"default","exits":["n1"],"fail_closed":false,"notify":{"email":"off"}}`)

	list, err := policies.List(ctx)
	if err != nil || len(list) != 1 || string(list[0].Notify.Email) != `["a@example.test"]` {
		t.Fatalf("List: %+v, %v", list, err)
	}
	if _, err := policies.Get(ctx, "p/1"); err != nil {
		t.Fatalf("Get: %v", err)
	}
	expect("GET", "/api/v1/networks/net/exit-policies/p%2F1", "")

	empty := []string{}
	if _, err := policies.Update(ctx, "p1", &UpdateExitPolicyRequest{ExitPolicyFields: ExitPolicyFields{
		LANCIDRs: &empty, Notify: &ExitNotify{Email: EmailAddresses("a@example.test")},
	}}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	expect("PATCH", "/api/v1/networks/net/exit-policies/p1", `{"lan_cidrs":[],"notify":{"email":["a@example.test"]}}`)

	if _, err := policies.Delete(ctx, "p1"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	expect("DELETE", "/api/v1/networks/net/exit-policies/p1", "")

	preview, err := policies.Preview(ctx, &PreviewExitPolicyRequest{PolicyID: "p1", CreateExitPolicyRequest: *create})
	if err != nil || len(preview.CoveredNodes) != 1 || preview.Warnings[0] != "w" {
		t.Fatalf("Preview: %+v, %v", preview, err)
	}
	if method != "POST" || path != "/api/v1/networks/net/exit-policies/preview" || body[:17] != `{"policy_id":"p1"` {
		t.Errorf("preview sent %s %s %s", method, path, body)
	}
}
