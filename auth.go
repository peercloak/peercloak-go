package peercloak

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Authenticator provides authentication for API requests.
type Authenticator interface {
	Authenticate(ctx context.Context, req *http.Request) error
}

// ClientCredentials authenticates with a Zitadel service account's client credentials
// (OAuth 2.0), refreshing the token before it expires.
//
// It is for Zitadel only: TokenURL is a Zitadel token endpoint, and the token is a
// Zitadel token, not a PeerCloak access token. A Zitadel service account is not a
// supported way for a customer to call the PeerCloak API. Automation should use a
// service principal instead, through NewAPIKey or NewWorkloadIdentity.
type ClientCredentials struct {
	ClientID     string
	ClientSecret string
	TokenURL     string // Zitadel token endpoint

	mu          sync.Mutex
	token       string
	tokenExpiry time.Time
	httpClient  *http.Client
}

// NewClientCredentials creates a new client credentials authenticator.
func NewClientCredentials(clientID, clientSecret, tokenURL string) *ClientCredentials {
	return &ClientCredentials{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		TokenURL:     tokenURL,
		httpClient:   &http.Client{Timeout: 10 * time.Second, CheckRedirect: refuseRedirects},
	}
}

// Authenticate adds the Bearer token to the request, refreshing if needed.
func (cc *ClientCredentials) Authenticate(ctx context.Context, req *http.Request) error {
	token, err := cc.getToken(ctx)
	if err != nil {
		return fmt.Errorf("get token: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	return nil
}

func (cc *ClientCredentials) getToken(ctx context.Context) (string, error) {
	cc.mu.Lock()
	defer cc.mu.Unlock()

	// Return cached token if still valid (with 60s buffer)
	if cc.token != "" && time.Now().Add(60*time.Second).Before(cc.tokenExpiry) {
		return cc.token, nil
	}

	// Request new token
	data := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {cc.ClientID},
		"client_secret": {cc.ClientSecret},
		"scope":         {"openid"},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cc.TokenURL, strings.NewReader(data.Encode()))
	if err != nil {
		return "", fmt.Errorf("create token request: %w", err)
	}
	if err := requireSecureURL(req.URL); err != nil {
		return "", fmt.Errorf("token URL: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := cc.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("token request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := readLimited(resp.Body, maxTokenResponseBytes)
	if err != nil {
		return "", fmt.Errorf("read token response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("token request returned %d: %s", resp.StatusCode, body)
	}

	var tokenResp struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
		TokenType   string `json:"token_type"`
	}
	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return "", fmt.Errorf("decode token response: %w", err)
	}

	cc.token = tokenResp.AccessToken
	cc.tokenExpiry = time.Now().Add(time.Duration(tokenResp.ExpiresIn) * time.Second)

	return cc.token, nil
}

// StaticToken provides authentication with a static bearer token.
// Useful for testing or short-lived operations.
type StaticToken struct {
	Token string
}

// NewStaticToken creates a static token authenticator.
func NewStaticToken(token string) *StaticToken {
	return &StaticToken{Token: token}
}

// Authenticate adds the static token to the request.
func (s *StaticToken) Authenticate(_ context.Context, req *http.Request) error {
	req.Header.Set("Authorization", "Bearer "+s.Token)
	return nil
}
