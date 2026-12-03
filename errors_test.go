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
