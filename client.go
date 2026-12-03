// Package peercloak provides a typed Go SDK client for the PeerCloak API.
// It handles authentication (Zitadel client credentials), pagination, retries,
// and structured error handling.
package peercloak

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"
)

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

// WithHTTPClient sets a custom HTTP client.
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
			Timeout: 30 * time.Second,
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

	// Execute with retry
	var lastErr error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if attempt > 0 {
			delay := retryDelay(attempt)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(delay):
			}
		}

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
		req.Header.Set("User-Agent", "peercloak-go-sdk/1.0.0")

		// Authenticate
		if err := c.auth.Authenticate(ctx, req); err != nil {
			return fmt.Errorf("authenticate: %w", err)
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("request failed: %w", err)
			if !repeatable {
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
