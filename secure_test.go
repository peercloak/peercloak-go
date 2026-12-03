package peercloak

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestClient_RefusesCleartextToRemoteHosts(t *testing.T) {
	c := NewClient(NewStaticToken("t"), WithBaseURL("http://api.example.test"))
	if _, err := c.Networks().Get(context.Background(), "n"); err == nil || !strings.Contains(err.Error(), "https is required") {
		t.Errorf("base URL: err = %v", err)
	}
	cc := NewClientCredentials("id", "secret", "http://auth.example.test/token")
	req := httptest.NewRequest(http.MethodGet, "https://api.example.test", nil)
	if err := cc.Authenticate(context.Background(), req); err == nil || !strings.Contains(err.Error(), "https is required") {
		t.Errorf("token URL: err = %v", err)
	}
}

func TestClient_IdentifierCannotChangeRoute(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.URL.EscapedPath())
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	c := NewClient(NewStaticToken("t"), WithBaseURL(srv.URL))
	for _, id := range []string{"a/../../webhooks", "..", "x?y=1"} {
		if err := c.Networks().Delete(context.Background(), id); err != nil {
			t.Fatalf("delete %q: %v", id, err)
		}
	}
	want := []string{
		"/api/v1/networks/a%2F..%2F..%2Fwebhooks",
		"/api/v1/networks/%2E%2E",
		"/api/v1/networks/x%3Fy=1",
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("path %d = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestReadLimited(t *testing.T) {
	if _, err := readLimited(strings.NewReader("12345"), 4); err == nil {
		t.Error("an oversized body was accepted")
	}
	if b, err := readLimited(strings.NewReader("1234"), 4); err != nil || string(b) != "1234" {
		t.Errorf("body = %q, err = %v", b, err)
	}
}
