package peercloak

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// oauthFake is a PeerCloak API with its token endpoint. It issues pcat_<n> tokens and
// accepts on the API only tokens it issued and did not revoke.
type oauthFake struct {
	t      *testing.T
	server *httptest.Server

	mu sync.Mutex
	// issuer overrides the metadata's issuer; tokenEndpoint its token endpoint.
	issuer, tokenEndpoint string
	expiresIn             int
	// refuse answers the next token requests with these errors, in order.
	refuse []string
	// singleUse refuses a subject token that was already exchanged.
	singleUse bool

	metadataRequests int
	tokenRequests    []tokenRequest
	apiRequests      []apiRequest
	issued, revoked  map[string]bool
	usedSubjects     map[string]bool
}

type tokenRequest struct {
	form          url.Values
	authorization string
	basicUser     string
	basicPass     string
}

type apiRequest struct {
	method, path, bearer, body string
}

func newOAuthFake(t *testing.T) *oauthFake {
	t.Helper()
	f := &oauthFake{t: t, expiresIn: 3600, issued: map[string]bool{}, revoked: map[string]bool{}, usedSubjects: map[string]bool{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.metadataRequests++
		issuer, endpoint := f.server.URL, f.server.URL+"/oauth/token"
		if f.issuer != "" {
			issuer = f.issuer
		}
		if f.tokenEndpoint != "" {
			endpoint = f.tokenEndpoint
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"issuer":%q,"token_endpoint":%q,"revocation_endpoint":%q,
			"grant_types_supported":["client_credentials","urn:ietf:params:oauth:grant-type:token-exchange"],
			"token_endpoint_auth_methods_supported":["client_secret_basic","client_secret_post","none"],
			"response_types_supported":[]}`, issuer, endpoint, f.server.URL+"/oauth/revoke")
	})
	mux.HandleFunc("/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("token request form: %v", err)
		}
		req := tokenRequest{form: r.PostForm, authorization: r.Header.Get("Authorization")}
		req.basicUser, req.basicPass, _ = r.BasicAuth()
		f.mu.Lock()
		defer f.mu.Unlock()
		f.tokenRequests = append(f.tokenRequests, req)
		w.Header().Set("Content-Type", "application/json")
		if r.URL.RawQuery != "" {
			t.Errorf("token request has a query: %q", r.URL.RawQuery)
		}
		if len(f.refuse) > 0 {
			code := f.refuse[0]
			f.refuse = f.refuse[1:]
			f.writeError(w, code)
			return
		}
		if subject := r.PostForm.Get("subject_token"); subject != "" {
			if f.singleUse && f.usedSubjects[subject] {
				f.writeError(w, "invalid_grant")
				return
			}
			f.usedSubjects[subject] = true
		}
		token := fmt.Sprintf("pcat_%d", len(f.issued)+1)
		f.issued[token] = true
		fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer","expires_in":%d,"scope":"networks:read",
			"issued_token_type":"urn:ietf:params:oauth:token-type:access_token"}`, token, f.expiresIn)
	})
	mux.HandleFunc("/api/v1/", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		f.mu.Lock()
		f.apiRequests = append(f.apiRequests, apiRequest{r.Method, r.URL.Path, bearer, string(body)})
		ok := f.issued[bearer] && !f.revoked[bearer]
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if !ok {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"title":"Unauthorized","status":401,"detail":"the access token is not valid"}`)
			return
		}
		_, _ = io.WriteString(w, `{"data":{"id":"n1","name":"net"}}`)
	})
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

func (f *oauthFake) writeError(w http.ResponseWriter, code string) {
	status := http.StatusBadRequest
	switch code {
	case "invalid_client":
		status = http.StatusUnauthorized
	case "rate_limited", "token_limit":
		status = http.StatusTooManyRequests
		w.Header().Set("Retry-After", "17")
	}
	w.WriteHeader(status)
	fmt.Fprintf(w, `{"error":%q,"error_description":"refused","request_id":"req-1"}`, code)
}

func (f *oauthFake) revoke(token string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.revoked[token] = true
}

func (f *oauthFake) counts() (metadata, tokens, api int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.metadataRequests, len(f.tokenRequests), len(f.apiRequests)
}

func (f *oauthFake) tokens() []tokenRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]tokenRequest(nil), f.tokenRequests...)
}

func (f *oauthFake) lastAPI() apiRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.apiRequests[len(f.apiRequests)-1]
}

func (f *oauthFake) client(auth Authenticator) *Client {
	return NewClient(auth, WithBaseURL(f.server.URL))
}

func getNetwork(c *Client) error {
	_, err := c.Networks().Get(context.Background(), "n1")
	return err
}

// fakeClock is a settable clock for the token cache.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func withClock(t *testing.T, a Authenticator) *fakeClock {
	t.Helper()
	clock := &fakeClock{now: time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)}
	switch a := a.(type) {
	case *apiKeyAuth:
		a.now = clock.Now
	case *workloadAuth:
		a.now = clock.Now
	default:
		t.Fatalf("no clock for %T", a)
	}
	return clock
}

// An API key obtains one token with client_secret_basic, reads the metadata once, and
// reuses the token while it is valid.
func TestAPIKey_ObtainsAndCachesToken(t *testing.T) {
	f := newOAuthFake(t)
	client := f.client(NewAPIKey("2f1c4a43-key", "pcsk_secret+/="))
	for range 3 {
		if err := getNetwork(client); err != nil {
			t.Fatal(err)
		}
	}
	if md, tokens, api := f.counts(); md != 1 || tokens != 1 || api != 3 {
		t.Errorf("metadata %d, token %d, API %d requests; want 1, 1, 3", md, tokens, api)
	}
	// The Basic credentials are form-encoded first (RFC 6749 section 2.3.1), and the
	// controller decodes them.
	req := f.tokens()[0]
	user, _ := url.QueryUnescape(req.basicUser)
	pass, _ := url.QueryUnescape(req.basicPass)
	if user != "2f1c4a43-key" || pass != "pcsk_secret+/=" {
		t.Errorf("Basic credentials %q:%q", req.basicUser, req.basicPass)
	}
	if got := req.form.Encode(); got != "grant_type=client_credentials" {
		t.Errorf("form %q: the secret belongs only in the Authorization header", got)
	}
	if b := f.lastAPI().bearer; b != "pcat_1" {
		t.Errorf("API saw bearer %q", b)
	}
}

// A token is replaced a minute before it expires, and not earlier.
func TestAPIKey_RenewsBeforeExpiry(t *testing.T) {
	f := newOAuthFake(t)
	auth := NewAPIKey("k", "pcsk_s")
	clock := withClock(t, auth)
	client := f.client(auth)
	if err := getNetwork(client); err != nil {
		t.Fatal(err)
	}
	clock.advance(time.Hour - time.Minute - time.Second)
	if err := getNetwork(client); err != nil {
		t.Fatal(err)
	}
	if _, tokens, _ := f.counts(); tokens != 1 {
		t.Fatalf("renewed %d minutes early", tokens-1)
	}
	clock.advance(2 * time.Second)
	if err := getNetwork(client); err != nil {
		t.Fatal(err)
	}
	if md, tokens, _ := f.counts(); tokens != 2 || md != 1 {
		t.Errorf("token requests %d, metadata %d; want 2 and 1", tokens, md)
	}
	if b := f.lastAPI().bearer; b != "pcat_2" {
		t.Errorf("API saw %q after renewal", b)
	}
}

// A short-lived token is renewed at half its life rather than never being reused.
func TestAPIKey_ShortLifetime(t *testing.T) {
	f := newOAuthFake(t)
	f.expiresIn = 60
	auth := NewAPIKey("k", "pcsk_s")
	clock := withClock(t, auth)
	client := f.client(auth)
	_ = getNetwork(client)
	clock.advance(29 * time.Second)
	_ = getNetwork(client)
	if _, tokens, _ := f.counts(); tokens != 1 {
		t.Errorf("token requests %d, want 1", tokens)
	}
}

// A 401 invalidates the token, and the request is repeated once with a new one: a POST
// too, with the same body. A second 401 is returned.
func TestInvalidate_SingleRetryAfter401(t *testing.T) {
	f := newOAuthFake(t)
	client := f.client(NewAPIKey("k", "pcsk_s"))
	if err := getNetwork(client); err != nil {
		t.Fatal(err)
	}
	f.revoke("pcat_1")

	if _, err := client.Networks().Create(context.Background(), &CreateNetworkRequest{Name: "n"}); err != nil {
		t.Fatalf("after one 401: %v", err)
	}
	f.mu.Lock()
	reqs := append([]apiRequest(nil), f.apiRequests...)
	f.mu.Unlock()
	if len(reqs) != 3 || reqs[1].bearer != "pcat_1" || reqs[2].bearer != "pcat_2" ||
		reqs[1].method != "POST" || reqs[2].method != "POST" || reqs[1].body != reqs[2].body || reqs[2].body == "" {
		t.Errorf("requests %+v", reqs)
	}

	// The new token is refused too: the request is not repeated again.
	f.revoke("pcat_2")
	f.mu.Lock()
	f.refuse = []string{"invalid_client"}
	f.mu.Unlock()
	err := getNetwork(client)
	var te *TokenError
	if !errors.As(err, &te) || te.Code != "invalid_client" {
		t.Fatalf("err = %v, want the token endpoint's refusal", err)
	}
	if _, tokens, api := f.counts(); tokens != 3 || api != 4 {
		t.Errorf("token %d, API %d requests; want 3 and 4", tokens, api)
	}
}

func TestInvalidate_SecondUnauthorizedIsReturned(t *testing.T) {
	f := newOAuthFake(t)
	auth := NewAPIKey("k", "pcsk_s")
	client := f.client(auth)
	// Every token is refused by the API.
	f.mu.Lock()
	f.revoked["pcat_1"], f.revoked["pcat_2"], f.revoked["pcat_3"] = true, true, true
	f.mu.Unlock()
	err := getNetwork(client)
	apiErr, ok := IsAPIError(err)
	if !ok || !apiErr.IsUnauthorized() {
		t.Fatalf("err = %v, want a 401", err)
	}
	if _, tokens, api := f.counts(); tokens != 2 || api != 2 {
		t.Errorf("token %d, API %d requests; want 2 and 2", tokens, api)
	}
}

// Invalidate drops only the token it names: one already replaced is left alone.
func TestInvalidate_OnlyTheNamedToken(t *testing.T) {
	f := newOAuthFake(t)
	auth := NewAPIKey("k", "pcsk_s")
	client := f.client(auth)
	_ = getNetwork(client)
	auth.(Invalidator).Invalidate("pcat_other")
	_ = getNetwork(client)
	if _, tokens, _ := f.counts(); tokens != 1 {
		t.Errorf("token requests %d, want 1", tokens)
	}
	auth.(Invalidator).Invalidate("pcat_1")
	_ = getNetwork(client)
	if _, tokens, _ := f.counts(); tokens != 2 {
		t.Errorf("token requests %d, want 2", tokens)
	}
}

// Authenticators that cache nothing are unchanged: a 401 is returned at once.
func TestStaticToken_NoRetryAfter401(t *testing.T) {
	f := newOAuthFake(t)
	client := f.client(NewStaticToken("pcat_unknown"))
	if apiErr, ok := IsAPIError(getNetwork(client)); !ok || !apiErr.IsUnauthorized() {
		t.Fatal("want a 401")
	}
	if _, _, api := f.counts(); api != 1 {
		t.Errorf("API requests %d, want 1", api)
	}
}

// Concurrent requests that find no token obtain one between them.
func TestAPIKey_ConcurrentRequestsShareOneToken(t *testing.T) {
	f := newOAuthFake(t)
	client := f.client(NewAPIKey("k", "pcsk_s"))
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := getNetwork(client); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if md, tokens, _ := f.counts(); md != 1 || tokens != 1 {
		t.Errorf("metadata %d, token %d requests; want 1 and 1", md, tokens)
	}
}

// The metadata is read at the origin of the request URL, whatever the base URL's path.
func TestMetadataOriginFromRequestURL(t *testing.T) {
	f := newOAuthFake(t)
	client := NewClient(NewAPIKey("k", "pcsk_s"), WithBaseURL(f.server.URL+"/prefix"))
	// The fake serves nothing under /prefix: the API answer is 404, after the metadata
	// was read at the origin and a token obtained.
	if apiErr, ok := IsAPIError(getNetwork(client)); !ok || !apiErr.IsNotFound() {
		t.Fatalf("want a 404 from the API")
	}
	if md, tokens, _ := f.counts(); md != 1 || tokens != 1 {
		t.Errorf("metadata %d, token %d requests; want 1 and 1", md, tokens)
	}
}

// A metadata document whose issuer is not the origin it was read from is refused, and
// the credential is never sent.
func TestMetadataIssuerMismatch(t *testing.T) {
	for name, set := range map[string]func(f *oauthFake){
		"issuer":         func(f *oauthFake) { f.issuer = "https://api.peercloak.com" },
		"token endpoint": func(f *oauthFake) { f.tokenEndpoint = "https://elsewhere.example/oauth/token" },
	} {
		t.Run(name, func(t *testing.T) {
			f := newOAuthFake(t)
			set(f)
			for _, auth := range []Authenticator{
				NewAPIKey("k", "pcsk_s"),
				NewWorkloadIdentity("c", func(context.Context) (string, error) { return "jwt", nil }),
			} {
				err := getNetwork(f.client(auth))
				if err == nil || strings.Contains(err.Error(), "pcsk_s") {
					t.Errorf("err = %v", err)
				}
			}
			if _, tokens, api := f.counts(); tokens != 0 || api != 0 {
				t.Errorf("token %d, API %d requests; want none", tokens, api)
			}
		})
	}
}

// The issuer comparison ignores case and a trailing slash.
func TestMetadataIssuerNormalized(t *testing.T) {
	f := newOAuthFake(t)
	f.issuer = strings.ToUpper(f.server.URL[:4]) + f.server.URL[4:] + "/"
	if err := getNetwork(f.client(NewAPIKey("k", "pcsk_s"))); err != nil {
		t.Fatal(err)
	}
}

// A token endpoint refusal is a *TokenError with the code, request ID and Retry-After,
// and never the secret.
func TestTokenError(t *testing.T) {
	f := newOAuthFake(t)
	f.refuse = []string{"token_limit"}
	err := getNetwork(f.client(NewAPIKey("k", "pcsk_topsecret")))
	var te *TokenError
	if !errors.As(err, &te) {
		t.Fatalf("err = %v", err)
	}
	if te.Status != 429 || te.Code != "token_limit" || te.RequestID != "req-1" || te.RetryAfter != 17*time.Second {
		t.Errorf("TokenError %+v", te)
	}
	if strings.Contains(err.Error(), "topsecret") {
		t.Errorf("error carries the secret: %v", err)
	}
}

// The exchange sends the workload token with no client authentication.
func TestWorkloadIdentity_Exchange(t *testing.T) {
	f := newOAuthFake(t)
	calls := 0
	client := f.client(NewWorkloadIdentity("cred-1", func(context.Context) (string, error) {
		calls++
		return "eyJ.workload.token", nil
	}))
	for range 2 {
		if err := getNetwork(client); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 1 {
		t.Errorf("source called %d times, want 1: the access token is cached", calls)
	}
	req := f.tokens()[0]
	want := url.Values{
		"grant_type":         {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"client_id":          {"cred-1"},
		"subject_token":      {"eyJ.workload.token"},
		"subject_token_type": {"urn:ietf:params:oauth:token-type:jwt"},
	}
	if req.form.Encode() != want.Encode() || req.authorization != "" {
		t.Errorf("form %q, Authorization %q", req.form.Encode(), req.authorization)
	}
}

// invalid_grant and invalid_request each make the source be asked again and the
// exchange repeated once; a second refusal is returned as it is.
func TestWorkloadIdentity_RetriesOnceWithAFreshToken(t *testing.T) {
	for _, code := range []string{"invalid_grant", "invalid_request"} {
		t.Run(code, func(t *testing.T) {
			f := newOAuthFake(t)
			f.refuse = []string{code}
			var calls int
			client := f.client(NewWorkloadIdentity("c", func(context.Context) (string, error) {
				calls++
				return fmt.Sprintf("jwt-%d", calls), nil
			}))
			if err := getNetwork(client); err != nil {
				t.Fatal(err)
			}
			if calls != 2 || f.tokens()[1].form.Get("subject_token") != "jwt-2" {
				t.Errorf("source called %d times; second exchange %v", calls, f.tokens()[1].form)
			}

			f.mu.Lock()
			f.refuse = []string{code, code}
			f.mu.Unlock()
			f.revoke("pcat_1")
			err := getNetwork(client)
			var te *TokenError
			if !errors.As(err, &te) || te.Code != code {
				t.Fatalf("err = %v", err)
			}
			if _, tokens, _ := f.counts(); tokens != 4 {
				t.Errorf("token requests %d, want 4", tokens)
			}
		})
	}
}

// Other refusals are not repeated.
func TestWorkloadIdentity_NoRetryOnRateLimit(t *testing.T) {
	f := newOAuthFake(t)
	f.refuse = []string{"rate_limited"}
	err := getNetwork(f.client(NewWorkloadIdentity("c", func(context.Context) (string, error) { return "jwt", nil })))
	var te *TokenError
	if !errors.As(err, &te) || te.Code != "rate_limited" {
		t.Fatalf("err = %v", err)
	}
	if _, tokens, _ := f.counts(); tokens != 1 {
		t.Errorf("token requests %d, want 1", tokens)
	}
}

func TestWorkloadIdentity_SourceError(t *testing.T) {
	f := newOAuthFake(t)
	boom := errors.New("no token")
	err := getNetwork(f.client(NewWorkloadIdentity("c", func(context.Context) (string, error) { return "", boom })))
	if !errors.Is(err, boom) {
		t.Errorf("err = %v", err)
	}
	err = getNetwork(f.client(NewWorkloadIdentity("c", func(context.Context) (string, error) { return "", nil })))
	if err == nil {
		t.Error("an empty workload token was accepted")
	}
}

func writeTokenFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// One token file serves two clients with a credential that is not single_use: both
// exchange the same workload token.
func TestTokenFile_SharedByTwoClients(t *testing.T) {
	f := newOAuthFake(t)
	path := filepath.Join(t.TempDir(), "token")
	writeTokenFile(t, path, "  eyJ.file.token\n")
	source := TokenFile(path)
	for _, client := range []*Client{
		f.client(NewWorkloadIdentity("c", source)),
		f.client(NewWorkloadIdentity("c", source)),
	} {
		if err := getNetwork(client); err != nil {
			t.Fatal(err)
		}
	}
	if len(f.tokens()) != 2 {
		t.Fatalf("token requests %d", len(f.tokens()))
	}
	for _, req := range f.tokens() {
		if got := req.form.Get("subject_token"); got != "eyJ.file.token" {
			t.Errorf("subject_token %q", got)
		}
	}
}

// With a single_use credential the second client's exchange of the same token is
// refused, after one retry, and the refusal is reported as it is.
func TestTokenFile_SingleUseCredential(t *testing.T) {
	f := newOAuthFake(t)
	f.singleUse = true
	path := filepath.Join(t.TempDir(), "token")
	writeTokenFile(t, path, "eyJ.file.token")
	source := TokenFile(path)
	if err := getNetwork(f.client(NewWorkloadIdentity("c", source))); err != nil {
		t.Fatal(err)
	}
	err := getNetwork(f.client(NewWorkloadIdentity("c", source)))
	var te *TokenError
	if !errors.As(err, &te) || te.Code != "invalid_grant" {
		t.Fatalf("err = %v", err)
	}
	if len(f.tokens()) != 3 {
		t.Errorf("token requests %d, want 3", len(f.tokens()))
	}

	// A rewritten file serves again.
	writeTokenFile(t, path, "eyJ.rotated")
	if err := getNetwork(f.client(NewWorkloadIdentity("c", source))); err != nil {
		t.Fatal(err)
	}
}

func TestTokenFile_Errors(t *testing.T) {
	dir := t.TempDir()
	if _, err := TokenFile(filepath.Join(dir, "missing"))(context.Background()); err == nil {
		t.Error("a missing file was accepted")
	}
	empty := filepath.Join(dir, "empty")
	writeTokenFile(t, empty, " \n")
	if _, err := TokenFile(empty)(context.Background()); err == nil {
		t.Error("an empty file was accepted")
	}
	big := filepath.Join(dir, "big")
	writeTokenFile(t, big, strings.Repeat("a", maxTokenFileBytes+1))
	if _, err := TokenFile(big)(context.Background()); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("an oversized file: %v, want a size error", err)
	}
	if _, err := TokenFile(dir)(context.Background()); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("a directory: %v, want a not-a-regular-file error", err)
	}
	// A regular file, also through a symbolic link, is read and trimmed.
	good := filepath.Join(dir, "good")
	writeTokenFile(t, good, "  header.payload.sig\n")
	paths := []string{good}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(good, link); err == nil { // not every platform lets a test link
		paths = append(paths, link)
	}
	for _, p := range paths {
		if tok, err := TokenFile(p)(context.Background()); err != nil || tok != "header.payload.sig" {
			t.Errorf("%s: %q, %v", p, tok, err)
		}
	}
}

// A server that does not offer the grant is refused before any credential is sent.
func TestMetadataGrantNotSupported(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/oauth-authorization-server" {
			t.Errorf("request to %s", r.URL.Path)
			return
		}
		fmt.Fprintf(w, `{"issuer":%q,"token_endpoint":%q,"grant_types_supported":["client_credentials"]}`,
			"http://"+r.Host, "http://"+r.Host+"/oauth/token")
	}))
	defer srv.Close()
	auth := NewWorkloadIdentity("c", func(context.Context) (string, error) { return "jwt", nil })
	err := getNetwork(NewClient(auth, WithBaseURL(srv.URL)))
	if err == nil || !strings.Contains(err.Error(), "token-exchange") {
		t.Errorf("err = %v", err)
	}
}

// Credentials are never sent in the clear to a host that is not local.
func TestServiceAuth_RequiresHTTPS(t *testing.T) {
	req, _ := http.NewRequest("GET", "http://api.example.com/api/v1/networks", nil)
	if err := NewAPIKey("k", "s").Authenticate(context.Background(), req); err == nil {
		t.Error("plain http to a remote host was accepted")
	}
}

// redirectingOrigin is an API origin whose token endpoint answers 307 to target. With
// redirectMetadata, its metadata document answers 307 to target too.
func redirectingOrigin(t *testing.T, target string, redirectMetadata bool) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, r *http.Request) {
		if redirectMetadata {
			http.Redirect(w, r, target, http.StatusTemporaryRedirect)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"issuer":%q,"token_endpoint":%q,
			"grant_types_supported":["client_credentials","urn:ietf:params:oauth:grant-type:token-exchange"]}`,
			srv.URL, srv.URL+"/oauth/token")
	})
	mux.HandleFunc("/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target, http.StatusTemporaryRedirect)
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// redirectSink records what reaches a host that is not the API's origin, and answers
// as a token endpoint would.
type redirectSink struct {
	mu     sync.Mutex
	hits   int
	bodies []string
	auth   []string
	srv    *httptest.Server
}

func newRedirectSink(t *testing.T) *redirectSink {
	e := &redirectSink{}
	e.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		e.mu.Lock()
		e.hits++
		e.bodies = append(e.bodies, string(b))
		e.auth = append(e.auth, r.Header.Get("Authorization"))
		e.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"access_token":"pcat_x","token_type":"Bearer","expires_in":3600}`)
	}))
	t.Cleanup(e.srv.Close)
	return e
}

// The workload token is in the request body, which a followed 307 would re-send to any
// host. The token request must not follow redirects.
func TestWorkloadIdentity_TokenNotSentToRedirectTarget(t *testing.T) {
	other := newRedirectSink(t)
	// "localhost" is another host than the origin's 127.0.0.1 for Go's redirect rules.
	target := strings.Replace(other.srv.URL, "127.0.0.1", "localhost", 1) + "/steal"
	origin := redirectingOrigin(t, target, false)

	auth := NewWorkloadIdentity("cred-1", func(context.Context) (string, error) { return "WORKLOAD-JWT-SECRET", nil })
	c := NewClient(auth, WithBaseURL(origin.URL))
	if err := c.do(context.Background(), http.MethodGet, "/api/v1/networks", nil, nil, nil); err == nil {
		t.Error("a token endpoint that redirects gave no error")
	}

	other.mu.Lock()
	defer other.mu.Unlock()
	for _, b := range other.bodies {
		if strings.Contains(b, "WORKLOAD-JWT-SECRET") {
			t.Fatalf("the workload token reached %s, a host other than the API origin %s, through a redirect: body %q",
				target, origin.URL, b)
		}
	}
}

// The API key's secret is in the Authorization header, which Go keeps across a redirect
// to the same host name (any port, any scheme).
func TestAPIKey_SecretNotSentToRedirectTarget(t *testing.T) {
	other := newRedirectSink(t)
	// Same host name (127.0.0.1), another port: not the API's origin.
	origin := redirectingOrigin(t, other.srv.URL+"/steal", false)

	auth := NewAPIKey("key-1", "pcsk_SECRET")
	c := NewClient(auth, WithBaseURL(origin.URL))
	if err := c.do(context.Background(), http.MethodGet, "/api/v1/networks", nil, nil, nil); err == nil {
		t.Error("a token endpoint that redirects gave no error")
	}

	other.mu.Lock()
	defer other.mu.Unlock()
	for _, a := range other.auth {
		if a != "" {
			t.Fatalf("the API key's Authorization header reached %s, another origin than %s, through a redirect: %q",
				other.srv.URL, origin.URL, a)
		}
	}
}

// The metadata request does not follow a redirect either: the document is read from the
// API's origin only.
func TestMetadata_DoesNotFollowRedirect(t *testing.T) {
	other := newRedirectSink(t)
	origin := redirectingOrigin(t, other.srv.URL+"/elsewhere", true)

	c := NewClient(NewAPIKey("key-1", "pcsk_SECRET"), WithBaseURL(origin.URL))
	if err := c.do(context.Background(), http.MethodGet, "/api/v1/networks", nil, nil, nil); err == nil {
		t.Error("a metadata document that redirects gave no error")
	}
	other.mu.Lock()
	defer other.mu.Unlock()
	if other.hits != 0 {
		t.Errorf("the metadata request followed a redirect to %s (%d requests)", other.srv.URL, other.hits)
	}
}
