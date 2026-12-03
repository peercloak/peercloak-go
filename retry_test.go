package peercloak

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
)

// dropConnection is a status that closes the connection without answering.
const dropConnection = 0

// flakyServer answers request i with statuses[i], and later requests with the last one.
// The returned function lists the body of every request so far.
func flakyServer(t *testing.T, statuses ...int) (*Client, func() []string) {
	t.Helper()
	var (
		mu     sync.Mutex
		bodies []string
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		status := statuses[min(len(bodies), len(statuses)-1)]
		bodies = append(bodies, string(body))
		mu.Unlock()
		if status == dropConnection {
			panic(http.ErrAbortHandler)
		}
		w.WriteHeader(status)
		if status >= 400 {
			_, _ = io.WriteString(w, `{"title":"refused","detail":"d"}`)
			return
		}
		_, _ = io.WriteString(w, `{"data":{"id":"n1"}}`)
	}))
	t.Cleanup(server.Close)
	// A reused connection that is dropped makes net/http resend some requests itself;
	// these tests count what this client sends.
	httpClient := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	return NewClient(NewStaticToken("t"), WithBaseURL(server.URL), WithHTTPClient(httpClient)),
		func() []string {
			mu.Lock()
			defer mu.Unlock()
			return slices.Clone(bodies)
		}
}

// A retried request carries the same body as the first attempt, whatever made it retry.
func TestRetrySendsTheSameBody(t *testing.T) {
	const want = `{"name":"n"}`
	for name, tc := range map[string]struct {
		method string
		first  int
	}{
		"PUT after a dropped connection":  {"PUT", dropConnection},
		"PUT after a server error":        {"PUT", http.StatusBadGateway},
		"POST after a rate limit refusal": {"POST", http.StatusTooManyRequests},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			client, bodies := flakyServer(t, tc.first, tc.first, http.StatusOK)
			if err := client.do(context.Background(), tc.method, "/x", nil, map[string]string{"name": "n"}, nil); err != nil {
				t.Fatal(err)
			}
			if got := bodies(); !slices.Equal(got, []string{want, want, want}) {
				t.Errorf("bodies = %q", got)
			}
		})
	}
}

// A POST may have been carried out when its connection drops or the server fails, so it
// is sent once. Other methods can be repeated.
func TestRetryByMethod(t *testing.T) {
	for _, tc := range []struct {
		method   string
		status   int
		attempts int
	}{
		{"POST", dropConnection, 1},
		{"POST", http.StatusInternalServerError, 1},
		{"POST", http.StatusServiceUnavailable, 1},
		{"POST", http.StatusTooManyRequests, 4},
		{"POST", http.StatusConflict, 1},
		{"GET", dropConnection, 4},
		{"GET", http.StatusServiceUnavailable, 4},
		{"GET", http.StatusNotFound, 1},
		{"PUT", http.StatusBadGateway, 4},
		{"PATCH", http.StatusBadGateway, 4},
		{"DELETE", dropConnection, 4},
		{"DELETE", http.StatusTooManyRequests, 4},
	} {
		t.Run(tc.method+" "+http.StatusText(tc.status), func(t *testing.T) {
			t.Parallel()
			client, bodies := flakyServer(t, tc.status)
			err := client.do(context.Background(), tc.method, "/x", nil, nil, nil)
			if got := len(bodies()); got != tc.attempts {
				t.Errorf("attempts = %d, want %d", got, tc.attempts)
			}
			if err == nil {
				t.Fatal("no error")
			}
			// An answer from the server is an APIError, retried or not.
			apiErr, ok := IsAPIError(err)
			if tc.status == dropConnection {
				if ok {
					t.Errorf("a dropped connection reported as an API error: %v", err)
				}
				return
			}
			if !ok || apiErr.Status != tc.status || apiErr.Detail != "d" {
				t.Errorf("IsAPIError = %v, %v for %v", apiErr, ok, err)
			}
		})
	}
}

// A response cut short is not a reason to send a POST again.
func TestRetryAfterATruncatedResponse(t *testing.T) {
	for _, tc := range []struct {
		method   string
		attempts int32
	}{{"POST", 1}, {"GET", 4}} {
		t.Run(tc.method, func(t *testing.T) {
			t.Parallel()
			var attempts atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				attempts.Add(1)
				w.Header().Set("Content-Length", "100")
				w.WriteHeader(http.StatusCreated)
				_, _ = io.WriteString(w, `{"data":`)
			}))
			defer server.Close()
			client := NewClient(NewStaticToken("t"), WithBaseURL(server.URL))
			err := client.do(context.Background(), tc.method, "/x", nil, nil, nil)
			if !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Errorf("err = %v", err)
			}
			if got := attempts.Load(); got != tc.attempts {
				t.Errorf("attempts = %d, want %d", got, tc.attempts)
			}
		})
	}
}

func TestIsAPIError_Nil(t *testing.T) {
	if e, ok := IsAPIError(nil); ok || e != nil {
		t.Errorf("IsAPIError(nil) = %v, %v", e, ok)
	}
	if e, ok := IsAPIError(errors.New("other")); ok || e != nil {
		t.Errorf("IsAPIError(other) = %v, %v", e, ok)
	}
}
