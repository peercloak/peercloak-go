package peercloak

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"testing"
)

func TestSetCustomDomain(t *testing.T) {
	client, got := relayServer(t, http.StatusOK,
		`{"data":{"domain":"db.corp.example","targets":["db-1","192.168.10.20"],"state":"resolving","public_domain":false}}`)
	d, err := client.SetCustomDomain(context.Background(), "net", &SetCustomDomainRequest{
		Domain: "DB.corp.example.", Targets: []string{"db-1", "192.168.10.20"},
	})
	if err != nil {
		t.Fatal(err)
	}
	sent := relayRequest{"PUT", "/api/v1/networks/net/dns/domains", `{"domain":"DB.corp.example.","targets":["db-1","192.168.10.20"]}`}
	if !reflect.DeepEqual(*got, []relayRequest{sent}) {
		t.Errorf("sent %+v, want %+v", *got, sent)
	}
	want := &CustomDomain{Domain: "db.corp.example", Targets: []string{"db-1", "192.168.10.20"}, State: "resolving"}
	if !reflect.DeepEqual(d, want) {
		t.Errorf("got %+v, want %+v", d, want)
	}
}

func TestListCustomDomains(t *testing.T) {
	client, got := relayServer(t, http.StatusOK, `{"data":[
		{"domain":"*.mesh.acme.io","targets":["web"],"state":"unresolved","public_domain":true}],"meta":{"total":1}}`)
	list, err := client.ListCustomDomains(context.Background(), "net")
	if err != nil {
		t.Fatal(err)
	}
	if (*got)[0].method != "GET" || (*got)[0].path != "/api/v1/networks/net/dns/domains" {
		t.Errorf("sent %+v", *got)
	}
	want := []*CustomDomain{{Domain: "*.mesh.acme.io", Targets: []string{"web"}, State: "unresolved", PublicDomain: true}}
	if !reflect.DeepEqual(list, want) {
		t.Errorf("got %+v, want %+v", list, want)
	}
}

// A wildcard is sent as one path segment, and a refusal comes back as the API's error.
func TestDeleteCustomDomain(t *testing.T) {
	client, got := relayServer(t, http.StatusNoContent, ``)
	if err := client.DeleteCustomDomain(context.Background(), "net", "*.mesh.acme.io"); err != nil {
		t.Fatal(err)
	}
	// "*" goes as %2A, which the controller's router decodes to "*" (measured with
	// humachi on chi, the controller's router).
	if want := (relayRequest{"DELETE", "/api/v1/networks/net/dns/domains/%2A.mesh.acme.io", ""}); (*got)[0] != want {
		t.Errorf("sent %+v, want %+v", (*got)[0], want)
	}
	for domain, path := range map[string]string{"..": "%2E%2E", "a/b": "a%2Fb"} {
		*got = nil
		_ = client.DeleteCustomDomain(context.Background(), "net", domain)
		if p := (*got)[0].path; p != "/api/v1/networks/net/dns/domains/"+path {
			t.Errorf("%q was sent as %s", domain, p)
		}
	}

	refusing, _ := relayServer(t, http.StatusNotFound, `{"status":404,"detail":"custom domain not found"}`)
	err := refusing.DeleteCustomDomain(context.Background(), "net", "gone.corp.example")
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusNotFound {
		t.Errorf("error %v, want a 404 APIError", err)
	}
}

func TestDNSSuffix(t *testing.T) {
	client, got := relayServer(t, http.StatusOK, `{"data":{"suffix":"mesh.acme.io","public_domain":true}}`)
	s, err := client.SetDNSSuffix(context.Background(), "net", "Mesh.acme.io.")
	if err != nil {
		t.Fatal(err)
	}
	sent := relayRequest{"PUT", "/api/v1/networks/net/dns/suffix", `{"suffix":"Mesh.acme.io."}`}
	if !reflect.DeepEqual(*got, []relayRequest{sent}) {
		t.Errorf("sent %+v, want %+v", *got, sent)
	}
	if s.Suffix == nil || *s.Suffix != "mesh.acme.io" || !s.PublicDomain {
		t.Errorf("got %+v", s)
	}

	none, got := relayServer(t, http.StatusOK, `{"data":{"suffix":null,"public_domain":false}}`)
	s, err = none.GetDNSSuffix(context.Background(), "net")
	if err != nil {
		t.Fatal(err)
	}
	if (*got)[0].method != "GET" || (*got)[0].path != "/api/v1/networks/net/dns/suffix" || s.Suffix != nil {
		t.Errorf("sent %+v, got %+v", *got, s)
	}

	deleting, got := relayServer(t, http.StatusNoContent, ``)
	if err := deleting.DeleteDNSSuffix(context.Background(), "net"); err != nil {
		t.Fatal(err)
	}
	if want := (relayRequest{"DELETE", "/api/v1/networks/net/dns/suffix", ""}); (*got)[0] != want {
		t.Errorf("sent %+v, want %+v", (*got)[0], want)
	}

	refusing, _ := relayServer(t, http.StatusConflict, `{"status":409,"detail":"web.mesh.acme.io is a custom domain"}`)
	_, err = refusing.SetDNSSuffix(context.Background(), "net", "mesh.acme.io")
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusConflict {
		t.Errorf("error %v, want a 409 APIError", err)
	}
}
