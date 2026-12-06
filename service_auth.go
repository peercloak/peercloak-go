package peercloak

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// A service principal is a non-human identity in an organization. It holds credentials,
// API keys and federated credentials, that it exchanges at the PeerCloak token endpoint
// for short-lived access tokens. NewAPIKey and NewWorkloadIdentity are the two
// authenticators for it. Each finds the token endpoint from the API it is calling, caches
// the access token it obtains and replaces it a minute before it expires, and obtains a
// new one once when the API answers 401.

// Invalidator is implemented by an Authenticator that caches a token. Client calls
// Invalidate with the bearer token of a request the API answered with 401, then
// authenticates the request again and repeats it once.
type Invalidator interface {
	Invalidate(token string)
}

// TokenSource returns a workload identity token: a JSON Web Token signed by an issuer
// that a federated credential trusts, such as GitHub Actions or a Kubernetes cluster. It
// is called each time a new access token is needed.
type TokenSource func(ctx context.Context) (string, error)

// maxTokenFileBytes bounds what TokenFile reads.
const maxTokenFileBytes = 64 << 10

// TokenFile is a TokenSource that reads the token from a file on each call, such as a
// Kubernetes projected service account token, which the platform rewrites before it
// expires. Surrounding white space is removed. The path must name a regular file, or a
// symbolic link to one, of at most 64 KiB: a FIFO, a device or a directory is refused
// before it is opened, so a misconfigured path cannot block the exchange.
//
// The file holds the same token until it is rewritten, so several exchanges may present
// one token. A federated credential accepts that unless it is single_use; with a
// single_use credential, each token in the file obtains one access token and later
// exchanges are refused.
func TokenFile(path string) TokenSource {
	return func(_ context.Context) (string, error) {
		// Stat follows a symbolic link; a FIFO would block the open itself.
		info, err := os.Stat(path)
		if err != nil {
			return "", fmt.Errorf("read token file: %w", err)
		}
		if err := checkTokenFile(path, info); err != nil {
			return "", err
		}
		f, err := os.Open(path)
		if err != nil {
			return "", fmt.Errorf("read token file: %w", err)
		}
		defer f.Close()
		// The file may have been replaced between the two calls: check what was opened.
		if info, err = f.Stat(); err != nil {
			return "", fmt.Errorf("read token file %s: %w", path, err)
		}
		if err := checkTokenFile(path, info); err != nil {
			return "", err
		}
		raw, err := readLimited(f, maxTokenFileBytes)
		if errors.Is(err, errResponseTooLarge) {
			return "", fmt.Errorf("token file %s is larger than %d bytes", path, maxTokenFileBytes)
		}
		if err != nil {
			return "", fmt.Errorf("read token file %s: %w", path, err)
		}
		token := strings.TrimSpace(string(raw))
		if token == "" {
			return "", fmt.Errorf("token file %s is empty", path)
		}
		return token, nil
	}
}

// checkTokenFile refuses a token file that is not a regular file or is too large.
func checkTokenFile(path string, info os.FileInfo) error {
	if !info.Mode().IsRegular() {
		return fmt.Errorf("token file %s is not a regular file (%s)", path, info.Mode().Type())
	}
	if info.Size() > maxTokenFileBytes {
		return fmt.Errorf("token file %s is larger than %d bytes", path, maxTokenFileBytes)
	}
	return nil
}

// NewAPIKey authenticates as a service principal with one of its API keys: the key's ID
// as clientID and its secret, shown once when the key was created, as clientSecret. It
// obtains access tokens with the OAuth 2.0 client_credentials grant.
func NewAPIKey(clientID, clientSecret string) Authenticator {
	a := &apiKeyAuth{clientSecret: clientSecret}
	a.tokenCache = newTokenCache(clientID, grantClientCredentials, a.request)
	return a
}

// NewWorkloadIdentity authenticates as a service principal through one of its federated
// credentials: the credential's ID as clientID, and a source of workload tokens issued
// with the credential's audience (peercloak-api-<credential id>). It obtains access
// tokens with the OAuth 2.0 token exchange grant (RFC 8693) and stores no secret.
//
// When the token endpoint refuses an exchange with invalid_grant or invalid_request, it
// asks the source for a token again and repeats the exchange once.
func NewWorkloadIdentity(clientID string, source TokenSource) Authenticator {
	a := &workloadAuth{source: source}
	a.tokenCache = newTokenCache(clientID, grantTokenExchange, a.request)
	return a
}

const (
	grantClientCredentials = "client_credentials"
	grantTokenExchange     = "urn:ietf:params:oauth:grant-type:token-exchange"
	tokenTypeJWT           = "urn:ietf:params:oauth:token-type:jwt"

	oauthMetadataPath = "/.well-known/oauth-authorization-server"

	// renewBefore is how long before its expiry a cached access token is replaced.
	renewBefore = time.Minute
)

// TokenError is a refusal from the PeerCloak token endpoint (RFC 6749 section 5.2).
// The endpoint gives one answer for every refusal of a grant, invalid_client for an API
// key and invalid_grant for a workload token, so Code does not say which check failed;
// RequestID lets the organization's audit trail or PeerCloak support find out.
type TokenError struct {
	// Status is the HTTP status.
	Status int
	// Code is the OAuth error code, such as invalid_client, invalid_grant, rate_limited
	// or token_limit.
	Code        string
	Description string
	RequestID   string
	// RetryAfter is set on a 429 or 503 that says when to try again.
	RetryAfter time.Duration
}

func (e *TokenError) Error() string {
	msg := fmt.Sprintf("peercloak: token endpoint refused the request (status %d): %s", e.Status, e.Code)
	if e.Description != "" {
		msg += ": " + e.Description
	}
	if e.RequestID != "" {
		msg += " (request id " + e.RequestID + ")"
	}
	return msg
}

// tokenResponse is a successful token endpoint answer.
type tokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
}

// requestFunc obtains an access token from endpoint for clientID.
type requestFunc func(ctx context.Context, httpClient *http.Client, endpoint, clientID string) (*tokenResponse, error)

// tokenCache holds one access token per API origin, with the token endpoint that the
// origin's metadata named. One lock serializes renewals, so concurrent requests that find
// no usable token obtain one between them.
type tokenCache struct {
	clientID   string
	grant      string
	request    requestFunc
	httpClient *http.Client
	now        func() time.Time

	mu      sync.Mutex
	origins map[string]*originToken
}

type originToken struct {
	tokenEndpoint string
	token         string
	renewAt       time.Time
}

// errRedirectRefused is returned when the metadata or token endpoint answers with a
// redirect.
var errRedirectRefused = errors.New("the API answered with a redirect, which is not followed for a token request")

// refuseRedirect is the token cache client's CheckRedirect. A followed 307 or 308 would
// re-send the token request's body, which holds a workload token, to whatever host the
// Location names, and Go keeps the Authorization header, which holds an API key's
// secret, across a redirect to the same host name on another port or scheme. The
// metadata request does not follow one either, so the document always comes from the
// API's origin.
func refuseRedirect(*http.Request, []*http.Request) error {
	return errRedirectRefused
}

func newTokenCache(clientID, grant string, request requestFunc) *tokenCache {
	return &tokenCache{
		clientID:   clientID,
		grant:      grant,
		request:    request,
		httpClient: &http.Client{Timeout: 10 * time.Second, CheckRedirect: refuseRedirect},
		now:        time.Now,
		origins:    map[string]*originToken{},
	}
}

// Authenticate adds an access token for the API that req is addressed to.
func (c *tokenCache) Authenticate(ctx context.Context, req *http.Request) error {
	token, err := c.token(ctx, req.URL)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	return nil
}

// Invalidate drops token from the cache, so the next request obtains a new one. A token
// that is no longer the cached one, because another request already replaced it, is
// ignored.
func (c *tokenCache) Invalidate(token string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, o := range c.origins {
		if o.token == token {
			o.token = ""
		}
	}
}

func (c *tokenCache) token(ctx context.Context, target *url.URL) (string, error) {
	if err := requireSecureURL(target); err != nil {
		return "", err
	}
	origin := strings.ToLower(target.Scheme + "://" + target.Host)

	c.mu.Lock()
	defer c.mu.Unlock()
	o := c.origins[origin]
	if o != nil && o.token != "" && c.now().Before(o.renewAt) {
		return o.token, nil
	}
	if o == nil {
		endpoint, err := c.discover(ctx, origin)
		if err != nil {
			return "", err
		}
		o = &originToken{tokenEndpoint: endpoint}
		c.origins[origin] = o
	}
	issued := c.now()
	resp, err := c.request(ctx, c.httpClient, o.tokenEndpoint, c.clientID)
	if err != nil {
		return "", err
	}
	lifetime := time.Duration(resp.ExpiresIn) * time.Second
	margin := min(renewBefore, lifetime/2)
	o.token = resp.AccessToken
	o.renewAt = issued.Add(lifetime - margin)
	return o.token, nil
}

// authorizationServerMetadata is the part of RFC 8414 metadata that is read.
type authorizationServerMetadata struct {
	Issuer              string   `json:"issuer"`
	TokenEndpoint       string   `json:"token_endpoint"`
	GrantTypesSupported []string `json:"grant_types_supported"`
}

// discover reads the authorization server metadata at origin and returns its token
// endpoint. The metadata's issuer must be origin itself, and the token endpoint must be
// on origin, so that neither a misdirected base URL nor the document can send a
// credential anywhere but the API it is for.
func (c *tokenCache) discover(ctx context.Context, origin string) (string, error) {
	// origin is that of the API URL the caller configured, already required to be https
	// or loopback.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+oauthMetadataPath, nil) //nolint:gosec // G704: the caller's API origin
	if err != nil {
		return "", fmt.Errorf("create metadata request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	resp, err := c.httpClient.Do(req) //nolint:gosec // G704: the caller's API origin
	if err != nil {
		return "", fmt.Errorf("authorization server metadata: %w", err)
	}
	defer resp.Body.Close()
	body, err := readLimited(resp.Body, maxTokenResponseBytes)
	if err != nil {
		return "", fmt.Errorf("read authorization server metadata: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("authorization server metadata at %s returned %d", origin, resp.StatusCode)
	}
	var md authorizationServerMetadata
	if err := json.Unmarshal(body, &md); err != nil {
		return "", fmt.Errorf("decode authorization server metadata: %w", err)
	}
	if !strings.EqualFold(strings.TrimRight(md.Issuer, "/"), origin) {
		return "", fmt.Errorf("authorization server metadata at %s names issuer %q: use the API's public URL as the base URL", origin, md.Issuer)
	}
	endpoint, err := url.Parse(md.TokenEndpoint)
	if err != nil || !endpoint.IsAbs() {
		return "", fmt.Errorf("authorization server metadata at %s has no usable token_endpoint", origin)
	}
	if !strings.EqualFold(endpoint.Scheme+"://"+endpoint.Host, origin) {
		return "", fmt.Errorf("authorization server metadata at %s names a token endpoint on another origin", origin)
	}
	supported := false
	for _, g := range md.GrantTypesSupported {
		supported = supported || g == c.grant
	}
	if !supported {
		return "", fmt.Errorf("the API at %s does not support the %s grant", origin, c.grant)
	}
	return endpoint.String(), nil
}

// postToken sends a token request and decodes the answer. form and the Authorization
// header carry the credential; neither appears in an error.
func postToken(ctx context.Context, httpClient *http.Client, endpoint string, form url.Values, setAuth func(*http.Request)) (*tokenResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("create token request: %w", err)
	}
	if err := requireSecureURL(req.URL); err != nil {
		return nil, fmt.Errorf("token endpoint: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	if setAuth != nil {
		setAuth(req)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("token request failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := readLimited(resp.Body, maxTokenResponseBytes)
	if err != nil {
		return nil, fmt.Errorf("read token response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, parseTokenError(resp, body)
	}
	var out tokenResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode token response: %w", err)
	}
	if out.AccessToken == "" || out.ExpiresIn <= 0 {
		return nil, errors.New("token response has no access token or lifetime")
	}
	return &out, nil
}

func parseTokenError(resp *http.Response, body []byte) *TokenError {
	var doc struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
		RequestID   string `json:"request_id"`
	}
	e := &TokenError{Status: resp.StatusCode}
	if json.Unmarshal(body, &doc) == nil && doc.Error != "" {
		e.Code, e.Description, e.RequestID = doc.Error, doc.Description, doc.RequestID
	} else {
		e.Code = http.StatusText(resp.StatusCode)
	}
	if secs, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && secs > 0 {
		e.RetryAfter = time.Duration(secs) * time.Second
	}
	return e
}

// apiKeyAuth is NewAPIKey's authenticator.
type apiKeyAuth struct {
	*tokenCache
	clientSecret string
}

// request uses client_secret_basic: the secret travels in the Authorization header,
// form-encoded as RFC 6749 section 2.3.1 requires, not in the body.
func (a *apiKeyAuth) request(ctx context.Context, httpClient *http.Client, endpoint, clientID string) (*tokenResponse, error) {
	form := url.Values{"grant_type": {grantClientCredentials}}
	return postToken(ctx, httpClient, endpoint, form, func(r *http.Request) {
		r.SetBasicAuth(url.QueryEscape(clientID), url.QueryEscape(a.clientSecret))
	})
}

// workloadAuth is NewWorkloadIdentity's authenticator.
type workloadAuth struct {
	*tokenCache
	source TokenSource
}

func (a *workloadAuth) request(ctx context.Context, httpClient *http.Client, endpoint, clientID string) (*tokenResponse, error) {
	for attempt := 0; ; attempt++ {
		subject, err := a.source(ctx)
		if err != nil {
			return nil, fmt.Errorf("workload token source: %w", err)
		}
		if subject == "" {
			return nil, errors.New("workload token source returned an empty token")
		}
		form := url.Values{
			"grant_type":         {grantTokenExchange},
			"client_id":          {clientID},
			"subject_token":      {subject},
			"subject_token_type": {tokenTypeJWT},
		}
		resp, err := postToken(ctx, httpClient, endpoint, form, nil)
		var te *TokenError
		if attempt == 0 && errors.As(err, &te) && (te.Code == "invalid_grant" || te.Code == "invalid_request") {
			continue
		}
		return resp, err
	}
}
