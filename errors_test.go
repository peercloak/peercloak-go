package peercloak

import (
	"context"
	"fmt"
	"testing"
)

// A plan refusal is a 402 whose reason, limit and current use reach the caller typed,
// and which is not retried: only upgrading or freeing something up changes the answer.
func TestPlanRefusal(t *testing.T) {
	client, got := relayServer(t, 402, `{"title":"Payment Required","status":402,
		"detail":"Network limit reached for your plan: 2 of 2 in use. Delete a network, or upgrade your plan for more.",
		"reason":"network_limit","limit":2,"current":2,
		"errors":[{"location":"plan","message":"network_limit","value":"network_limit"}]}`)

	_, err := client.Networks().Create(context.Background(), &CreateNetworkRequest{Name: "third"})
	refusal, ok := AsPlanRefusal(fmt.Errorf("wrapped: %w", err))
	if !ok {
		t.Fatalf("AsPlanRefusal(%v) = false", err)
	}
	if refusal.Reason != PlanReasonNetworkLimit || refusal.Limit == nil || *refusal.Limit != 2 ||
		refusal.Current == nil || *refusal.Current != 2 || refusal.IsForbidden() || refusal.IsRetryable() {
		t.Errorf("refusal = %+v", refusal)
	}
	if len(*got) != 1 {
		t.Errorf("sent %d requests, want 1: a plan refusal is not retried", len(*got))
	}
}

func TestPlanRefusal_OtherErrorsAreNot(t *testing.T) {
	client, _ := relayServer(t, 403, `{"title":"Forbidden","status":403,"detail":"This organization is suspended."}`)
	_, err := client.Networks().Create(context.Background(), &CreateNetworkRequest{Name: "n"})
	if _, ok := AsPlanRefusal(err); ok {
		t.Errorf("a 403 was reported as a plan refusal: %v", err)
	}
	if apiErr, ok := IsAPIError(err); !ok || apiErr.Reason != "" {
		t.Errorf("err = %v", err)
	}
}

// A service principal refusal is a 403 whose reason reaches the caller as Refusal, with
// the scope an insufficient_scope refusal names. Reason stays a plan reason only.
func TestServiceRefusal(t *testing.T) {
	client, got := relayServer(t, 403, `{"title":"Forbidden","status":403,"detail":"needs networks:write",
		"reason":"insufficient_scope","scope":"networks:write",
		"errors":[{"location":"authorization","message":"insufficient_scope","value":"insufficient_scope"}]}`)
	_, err := client.Networks().Create(context.Background(), &CreateNetworkRequest{Name: "n"})
	refusal, ok := AsServiceRefusal(fmt.Errorf("wrapped: %w", err))
	if !ok {
		t.Fatalf("AsServiceRefusal(%v) = false", err)
	}
	if refusal.Refusal != RefusalReasonInsufficientScope || refusal.Scope != "networks:write" || refusal.Reason != "" ||
		!refusal.IsForbidden() || refusal.IsPlanRefusal() || refusal.IsRetryable() {
		t.Errorf("refusal = %+v", refusal)
	}
	if _, ok := AsPlanRefusal(err); ok {
		t.Error("a service refusal was reported as a plan refusal")
	}
	if len(*got) != 1 {
		t.Errorf("sent %d requests, want 1", len(*got))
	}
}

func TestServiceRefusal_Reasons(t *testing.T) {
	for _, r := range []RefusalReason{RefusalReasonMembersOnly, RefusalReasonInsufficientScope,
		RefusalReasonNetworkRestricted, RefusalReasonTagNotAssignable, RefusalReasonSourceNotAllowed,
		RefusalReasonRegularEnrollmentNotAllowed} {
		e := parseAPIError(403, []byte(`{"status":403,"reason":"`+string(r)+`"}`))
		if e.Refusal != r || !e.IsServiceRefusal() {
			t.Errorf("%s: %+v", r, e)
		}
	}
	// A member's 403 has no reason and is no service refusal.
	if e := parseAPIError(403, []byte(`{"status":403,"detail":"suspended"}`)); e.IsServiceRefusal() {
		t.Errorf("%+v", e)
	}
	// A plan refusal keeps its reason and has no Refusal.
	if e := parseAPIError(402, []byte(`{"status":402,"reason":"plan_feature"}`)); e.Reason != PlanReasonPlanFeature || e.Refusal != "" {
		t.Errorf("%+v", e)
	}
}
