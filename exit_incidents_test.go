package peercloak

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestExitIncidents_Requests(t *testing.T) {
	var method, url string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method, url = r.Method, r.URL.RequestURI()
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, `{"data":[{"id":"i1","kind":"exit.unreachable","client_reasons":{"no_handshake":2},"banner":true}],"meta":{"has_more":true,"next_cursor":"c"}}`)
			return
		}
		_, _ = io.WriteString(w, `{"data":{"id":"i1","acknowledged_at":"2026-01-01T00:00:00Z"}}`)
	}))
	defer server.Close()
	incidents := NewClient(NewStaticToken("t"), WithBaseURL(server.URL)).ExitIncidents("net")
	ctx := context.Background()

	list, meta, err := incidents.List(ctx, &ExitIncidentListOptions{Status: "open", Cursor: "a b", Limit: 5})
	if err != nil || len(list) != 1 || !list[0].Banner || list[0].ClientReasons["no_handshake"] != 2 ||
		!meta.HasMore || meta.NextCursor != "c" {
		t.Fatalf("List: %+v %+v, %v", list, meta, err)
	}
	if method != "GET" || url != "/api/v1/networks/net/exit-incidents?cursor=a+b&limit=5&status=open" {
		t.Errorf("sent %s %s", method, url)
	}
	if _, _, err := incidents.List(ctx, nil); err != nil || url != "/api/v1/networks/net/exit-incidents" {
		t.Errorf("List without options sent %s, %v", url, err)
	}
	got, err := incidents.Acknowledge(ctx, "i/1")
	if err != nil || got.AcknowledgedAt == "" {
		t.Fatalf("Acknowledge: %+v, %v", got, err)
	}
	if method != "POST" || url != "/api/v1/networks/net/exit-incidents/i%2F1/acknowledge" {
		t.Errorf("sent %s %s", method, url)
	}
}
