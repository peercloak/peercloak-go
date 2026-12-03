package peercloak

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

func TestSetExitNode(t *testing.T) {
	var method, path, body string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		method, path, body = r.Method, r.URL.EscapedPath(), string(b)
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, `{"data":{"id":"n1","exit_node":true,"exit_server":{"nat_masquerade":true,`+
				`"dns_routing":false,"dns_resolvers":["9.9.9.9"],"state":"failed","detail":"no iptables"}}}`)
			return
		}
		_, _ = io.WriteString(w, `{"data":{"node_id":"n1","network_id":"net","exit_node":true,"nat_masquerade":true,`+
			`"dns_routing":false,"dns_resolvers":[],"advertised_routes":["0.0.0.0/0","::/0"],"warnings":["w"]}}`)
	}))
	defer server.Close()
	nodes := NewClient(NewStaticToken("t"), WithBaseURL(server.URL)).Nodes("net")
	ctx := context.Background()

	// A setting left nil is not sent; an empty list is, and clears the resolvers.
	off, on, none := false, true, []string{}
	for _, tc := range []struct {
		req  SetExitNodeRequest
		want string
	}{
		{SetExitNodeRequest{ExitNode: true}, `{"exit_node":true}`},
		{SetExitNodeRequest{ExitNode: true, DNSRouting: &off, DNSResolvers: &none},
			`{"exit_node":true,"dns_routing":false,"dns_resolvers":[]}`},
		{SetExitNodeRequest{ExitNode: true, AllowSMTP: &on}, `{"exit_node":true,"allow_smtp":true}`},
		{SetExitNodeRequest{}, `{"exit_node":false}`},
	} {
		got, err := nodes.SetExitNode(ctx, "n/1", &tc.req)
		if err != nil {
			t.Fatal(err)
		}
		if method != http.MethodPatch || path != "/api/v1/networks/net/nodes/n%2F1" || body != tc.want {
			t.Errorf("sent %s %s %s, want %s", method, path, body, tc.want)
		}
		if !got.ExitNode || !got.NATMasquerade || got.DNSRouting || len(got.Warnings) != 1 || len(got.AdvertisedRoutes) != 2 {
			t.Errorf("result = %+v", got)
		}
	}

	node, err := nodes.Get(ctx, "n1")
	if err != nil {
		t.Fatal(err)
	}
	want := &NodeExitServer{ExitSettings: ExitSettings{NATMasquerade: true, DNSResolvers: []string{"9.9.9.9"}},
		State: "failed", Detail: "no iptables"}
	if !reflect.DeepEqual(node.ExitServer, want) {
		t.Errorf("exit_server = %+v", node.ExitServer)
	}
}
