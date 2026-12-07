package peercloak

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"testing"
)

const apiAccessBody = `{"service_principals_enabled":true,"api_keys_allowed":false,"api_federation_enabled":true,
	"switches":{"api_access":{"enabled":true,"effective":true,"owner_can_change":true},
	"api_keys":{"enabled":false,"effective":false,"reason":"owner_off","owner_can_change":true},
	"api_federation":{"enabled":true,"effective":false,"reason":"operator_off","owner_can_change":false}}}`

var apiAccessWant = &APIAccessSettings{
	ServicePrincipalsEnabled: true, APIFederationEnabled: true,
	Switches: map[string]APISwitch{
		APISwitchAccess:     {Enabled: true, Effective: true, OwnerCanChange: true},
		APISwitchKeys:       {Reason: APISwitchReasonOwnerOff, OwnerCanChange: true},
		APISwitchFederation: {Enabled: true, Reason: APISwitchReasonOperatorOff},
	},
}

func TestGetAPIAccessSettings(t *testing.T) {
	client, got := relayServer(t, http.StatusOK, apiAccessBody)
	s, err := client.GetAPIAccessSettings(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if (*got)[0].method != "GET" || (*got)[0].path != "/api/v1/org/api-access" {
		t.Errorf("sent %+v", *got)
	}
	if !reflect.DeepEqual(s, apiAccessWant) {
		t.Errorf("got %+v, want %+v", s, apiAccessWant)
	}
}

// Only the fields set are sent; the rest stay unchanged on the server.
func TestUpdateAPIAccessSettings_SendsOnlySetFields(t *testing.T) {
	client, got := relayServer(t, http.StatusOK, apiAccessBody)
	off := false
	s, err := client.UpdateAPIAccessSettings(context.Background(), &UpdateAPIAccessSettingsRequest{APIKeysAllowed: &off})
	if err != nil {
		t.Fatal(err)
	}
	sent := relayRequest{"PUT", "/api/v1/org/api-access", `{"api_keys_allowed":false}`}
	if !reflect.DeepEqual(*got, []relayRequest{sent}) {
		t.Errorf("sent %+v, want %+v", *got, sent)
	}
	if !reflect.DeepEqual(s, apiAccessWant) {
		t.Errorf("got %+v", s)
	}
}

func TestUpdateAPIAccessSettings_Refusals(t *testing.T) {
	sentinels := []error{ErrAPISwitchPlatformStop, ErrAPISwitchOperatorOff, ErrMFAEnrollmentRequired, ErrFreshAuthRequired}
	for _, tc := range []struct {
		status int
		body   string
		want   error
		maxAge int
	}{
		{403, `{"title":"Forbidden","status":403,"reason":"platform_stop"}`, ErrAPISwitchPlatformStop, 0},
		{403, `{"title":"Forbidden","status":403,"reason":"operator_off"}`, ErrAPISwitchOperatorOff, 0},
		{403, `{"title":"Forbidden","status":403,"reason":"mfa_enrollment_required"}`, ErrMFAEnrollmentRequired, 0},
		{401, `{"title":"Unauthorized","status":401,"reason":"fresh_auth_required","max_age":900}`, ErrFreshAuthRequired, 900},
		// A service principal caller is a service refusal, not a switch refusal.
		{403, `{"title":"Forbidden","status":403,"reason":"members_only"}`, nil, 0},
		// A reason under the wrong status matches nothing.
		{401, `{"title":"Unauthorized","status":401,"reason":"platform_stop"}`, nil, 0},
	} {
		client, _ := relayServer(t, tc.status, tc.body)
		on := true
		_, err := client.UpdateAPIAccessSettings(context.Background(), &UpdateAPIAccessSettingsRequest{ServicePrincipalsEnabled: &on})
		if err == nil {
			t.Fatalf("%s: no error", tc.body)
		}
		for _, s := range sentinels {
			if errors.Is(err, s) != (s == tc.want) {
				t.Errorf("%s: errors.Is(%v) = %v", tc.body, s, !(s == tc.want))
			}
		}
		apiErr, _ := IsAPIError(err)
		if apiErr.MaxAge != tc.maxAge {
			t.Errorf("%s: MaxAge %d", tc.body, apiErr.MaxAge)
		}
		if tc.want != nil && apiErr.IsServiceRefusal() {
			t.Errorf("%s: also a service refusal", tc.body)
		}
		if tc.want == nil && tc.status == 403 && apiErr.Refusal != RefusalReasonMembersOnly {
			t.Errorf("%s: Refusal %q", tc.body, apiErr.Refusal)
		}
	}
}

func TestGetMe_APISwitches(t *testing.T) {
	client, got := relayServer(t, http.StatusOK, `{"user":{"id":"u","email":"a@b.c","name":"A"},"mfa_used":true,
		"organization":{"id":"o","name":"Acme","plan":"team","status":"active",
		"features":{"api_access":true,"api_keys":false},
		"api_switches":{"api_access":{"enabled":true,"effective":true,"owner_can_change":true},
		"api_keys":{"enabled":true,"effective":false,"reason":"platform_stop","owner_can_change":false}}}}`)
	me, err := client.GetMe(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if (*got)[0].path != "/api/v1/me" {
		t.Errorf("sent %+v", *got)
	}
	if !me.MFAUsed || me.User.Email != "a@b.c" || me.Organization == nil || !me.Organization.Features["api_access"] {
		t.Fatalf("got %+v", me)
	}
	want := map[string]APISwitch{
		APISwitchAccess: {Enabled: true, Effective: true, OwnerCanChange: true},
		APISwitchKeys:   {Enabled: true, Reason: APISwitchReasonPlatformStop},
	}
	if !reflect.DeepEqual(me.Organization.APISwitches, want) {
		t.Errorf("api_switches %+v", me.Organization.APISwitches)
	}
}
