package peercloak

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// redirectingAPI answers every request with status to target, and counts the requests.
func redirectingAPI(t *testing.T, status int, target string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Redirect(w, r, target, status)
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

// The general client from NewClient refuses a redirect: Go keeps the Authorization
// header across a redirect to the same host name on another port or scheme, and a 307
// or 308 re-sends the body. The refusal is an error that names the redirect, returned at
// once rather than retried.
func TestClient_DoesNotFollowRedirect(t *testing.T) {
	for _, c := range []struct {
		method string
		status int
	}{
		{http.MethodGet, http.StatusFound},
		{http.MethodGet, http.StatusTemporaryRedirect},
		{http.MethodPost, http.StatusTemporaryRedirect},
		{http.MethodDelete, http.StatusPermanentRedirect},
	} {
		t.Run(c.method+" "+http.StatusText(c.status), func(t *testing.T) {
			other := newRedirectSink(t)
			// Same host name (127.0.0.1), another port: Go would keep the Authorization header.
			api, hits := redirectingAPI(t, c.status, other.srv.URL+"/steal")
			client := NewClient(NewStaticToken("pcat_MEMBER-TOKEN"), WithBaseURL(api.URL))

			var body any
			if c.method == http.MethodPost {
				body = map[string]string{"name": "n"}
			}
			err := client.do(context.Background(), c.method, "/api/v1/networks", nil, body, nil)
			if !errors.Is(err, ErrRedirectRefused) {
				t.Errorf("err = %v, want ErrRedirectRefused", err)
			}
			if n := hits.Load(); n != 1 {
				t.Errorf("the API got %d requests; a refused redirect is not retried", n)
			}
			other.mu.Lock()
			defer other.mu.Unlock()
			if other.hits != 0 {
				t.Errorf("the request followed the redirect to %s (Authorization %q)", other.srv.URL, other.auth)
			}
		})
	}
}

// ExchangeEnrollmentToken with a nil client refuses a redirect: a followed 307 would
// re-send the workload token in the body to whatever host the Location names.
func TestExchangeEnrollmentToken_DoesNotFollowRedirect(t *testing.T) {
	other := newRedirectSink(t)
	target := strings.Replace(other.srv.URL, "127.0.0.1", "localhost", 1) + "/steal"
	api, _ := redirectingAPI(t, http.StatusTemporaryRedirect, target)

	_, err := ExchangeEnrollmentToken(context.Background(), nil, api.URL, "rule-1", "WORKLOAD-JWT-SECRET")
	if !errors.Is(err, ErrRedirectRefused) {
		t.Errorf("err = %v, want ErrRedirectRefused", err)
	}
	other.mu.Lock()
	defer other.mu.Unlock()
	if other.hits != 0 {
		t.Errorf("the exchange followed the redirect to %s: bodies %q", target, other.bodies)
	}
}

// The deprecated Zitadel client credentials refuse a redirect too: the secret is in the
// form body.
func TestClientCredentials_DoesNotFollowRedirect(t *testing.T) {
	other := newRedirectSink(t)
	target := strings.Replace(other.srv.URL, "127.0.0.1", "localhost", 1) + "/steal"
	api, _ := redirectingAPI(t, http.StatusTemporaryRedirect, target)

	cc := NewClientCredentials("app", "ZITADEL-SECRET", api.URL+"/oauth/v2/token")
	req, _ := http.NewRequest(http.MethodGet, api.URL+"/api/v1/networks", nil)
	if err := cc.Authenticate(context.Background(), req); !errors.Is(err, ErrRedirectRefused) {
		t.Errorf("err = %v, want ErrRedirectRefused", err)
	}
	other.mu.Lock()
	defer other.mu.Unlock()
	if other.hits != 0 {
		t.Errorf("the token request followed the redirect to %s: bodies %q", target, other.bodies)
	}
}

// A client the caller supplies with WithHTTPClient is used as it is: its redirect
// policy is the caller's.
func TestWithHTTPClient_KeepsCallerRedirectPolicy(t *testing.T) {
	other := newRedirectSink(t)
	api, _ := redirectingAPI(t, http.StatusFound, other.srv.URL+"/followed")
	client := NewClient(NewStaticToken("t"), WithBaseURL(api.URL), WithHTTPClient(&http.Client{}))
	if err := client.do(context.Background(), http.MethodGet, "/api/v1/networks", nil, nil, nil); err != nil {
		t.Fatalf("err = %v", err)
	}
	other.mu.Lock()
	defer other.mu.Unlock()
	if other.hits != 1 {
		t.Errorf("the caller's client did not follow the redirect (%d requests)", other.hits)
	}
}
