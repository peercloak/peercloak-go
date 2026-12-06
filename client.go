// Package peercloak provides a typed Go SDK client for the PeerCloak API.
// It handles authentication (a service principal's API key or workload identity, or a
// bearer token), pagination, retries, and structured error handling.
package peercloak

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// userAgent is sent with every request the SDK makes.
const userAgent = "peercloak-go-sdk/1.0.0"

// Client is the PeerCloak API client.
type Client struct {
	baseURL    string
	httpClient *http.Client
	auth       Authenticator

	// Rate limit tracking from response headers
	mu             sync.Mutex
	rateLimitReset time.Time
}

// ClientOption configures the client.
type ClientOption func(*Client)

// WithHTTPClient sets a custom HTTP client, used as it is. The SDK's default client
// follows no redirect (a redirect is an error that wraps ErrRedirectRefused); a client
// passed here keeps its own CheckRedirect, and Go's default follows up to 10 redirects,
// keeping the Authorization header for the same host name on any port or scheme. Set
// CheckRedirect on it to refuse them too. The token requests of NewAPIKey and
// NewWorkloadIdentity use the SDK's own client whatever is passed here.
func WithHTTPClient(c *http.Client) ClientOption {
	return func(cl *Client) {
		cl.httpClient = c
	}
}

// WithBaseURL overrides the default API base URL.
func WithBaseURL(u string) ClientOption {
	return func(cl *Client) {
		cl.baseURL = u
	}
}

// NewClient creates a new PeerCloak API client.
func NewClient(auth Authenticator, opts ...ClientOption) *Client {
	c := &Client{
		baseURL: "https://api.peercloak.com",
		httpClient: &http.Client{
			Timeout:       30 * time.Second,
			CheckRedirect: refuseRedirects,
		},
		auth: auth,
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

// --- Request/Response helpers ---

func (c *Client) do(ctx context.Context, method, path string, query url.Values, body interface{}, result interface{}) error {
	// Build URL
	u, err := url.Parse(c.baseURL + path)
	if err != nil {
		return fmt.Errorf("parse URL: %w", err)
	}
	if err := requireSecureURL(u); err != nil {
		return err
	}
	if query != nil {
		u.RawQuery = query.Encode()
	}

	// Build body
	var data []byte
	if body != nil {
		data, err = json.Marshal(body)
		if err != nil {
			return fmt.Errorf("marshal body: %w", err)
		}
	}

	// A POST that failed may still have been carried out, so sending it again could
	// create a second resource. It is repeated only when the server refused it for
	// the rate limit.
	repeatable := method != http.MethodPost

	// An authenticator that caches tokens gets one chance to replace a token the API
	// answered 401 to: the request is authenticated again and repeated at once, a POST
	// included, since a 401 means it was not carried out. That repeat is not a retry.
	invalidator, _ := c.auth.(Invalidator)
	reauthenticated := false
	repeatNow := false

	// Execute with retry
	var lastErr error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if attempt > 0 && !repeatNow {
			delay := retryDelay(attempt)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(delay):
			}
		}
		repeatNow = false

		// Each attempt reads the body from the start.
		var bodyReader io.Reader
		if body != nil {
			bodyReader = bytes.NewReader(data)
		}

		req, err := http.NewRequestWithContext(ctx, method, u.String(), bodyReader)
		if err != nil {
			return fmt.Errorf("create request: %w", err)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", userAgent)

		// Authenticate
		if err := c.auth.Authenticate(ctx, req); err != nil {
			return fmt.Errorf("authenticate: %w", err)
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("request failed: %w", err)
			// A redirect answers the same way each time; repeating the request would not help.
			if !repeatable || errors.Is(err, ErrRedirectRefused) {
				return lastErr
			}
			continue
		}

		// Track rate limit headers
		c.trackRateLimit(resp)

		respBody, err := readLimited(resp.Body, maxResponseBytes)
		resp.Body.Close()
		if err != nil {
			lastErr = fmt.Errorf("read response: %w", err)
			if !repeatable && resp.StatusCode != http.StatusTooManyRequests {
				return lastErr
			}
			continue
		}

		// Handle success
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			if result != nil && len(respBody) > 0 {
				if err := json.Unmarshal(respBody, result); err != nil {
					return fmt.Errorf("decode response: %w", err)
				}
			}
			return nil
		}

		if resp.StatusCode == http.StatusUnauthorized && invalidator != nil && !reauthenticated {
			reauthenticated = true
			invalidator.Invalidate(strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer "))
			repeatNow = true
			attempt--
			continue
		}

		// Handle errors
		apiErr := parseAPIError(resp.StatusCode, respBody)

		// Retryable errors
		if resp.StatusCode == http.StatusTooManyRequests || (resp.StatusCode >= 500 && repeatable) {
			lastErr = apiErr
			continue
		}

		// Non-retryable error
		return apiErr
	}

	return fmt.Errorf("max retries exceeded: %w", lastErr)
}

func (c *Client) trackRateLimit(resp *http.Response) {
	resetStr := resp.Header.Get("X-RateLimit-Reset")
	if resetStr == "" {
		return
	}
	resetUnix, err := strconv.ParseInt(resetStr, 10, 64)
	if err != nil {
		return
	}
	c.mu.Lock()
	c.rateLimitReset = time.Unix(resetUnix, 0)
	c.mu.Unlock()
}

// --- Retry logic ---

const maxRetries = 3

func retryDelay(attempt int) time.Duration {
	delays := []time.Duration{
		500 * time.Millisecond,
		1 * time.Second,
		2 * time.Second,
	}
	if attempt-1 < len(delays) {
		return delays[attempt-1]
	}
	return 2 * time.Second
}
