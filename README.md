# peercloak-go

The Go client for the PeerCloak API: networks, nodes, tunnels, policies, topology templates, relays,
exit policies, custom domains, webhooks, and service principals with their API keys and federated
credentials.

```sh
go get github.com/peercloak/peercloak-go
```

Needs Go 1.23 or later.

## Use

```go
package main

import (
	"context"
	"fmt"
	"log"
	"os"

	peercloak "github.com/peercloak/peercloak-go"
)

func main() {
	// A service principal's API key: its ID and the secret shown when it was created.
	client := peercloak.NewClient(peercloak.NewAPIKey(
		os.Getenv("PEERCLOAK_CLIENT_ID"), os.Getenv("PEERCLOAK_CLIENT_SECRET")))

	networks, _, err := client.Networks().List(context.Background(), nil)
	if err != nil {
		log.Fatal(err)
	}
	for _, n := range networks {
		fmt.Println(n.ID, n.Name, n.IPv4CIDR)
	}
}
```

## API switches

An owner turns service principals, API keys and API federation on and off for the
organization. PeerCloak can also turn API access off. Members only, with a member's
token; a service principal is refused.

```go
on := true
s, err := client.UpdateAPIAccessSettings(ctx, &peercloak.UpdateAPIAccessSettingsRequest{
	APIFederationEnabled: &on, // nil fields are unchanged
})
switch {
case errors.Is(err, peercloak.ErrFreshAuthRequired):
	// Sign in again with multi-factor authentication, then retry within the window
	// APIError.MaxAge gives, in seconds.
case errors.Is(err, peercloak.ErrMFAEnrollmentRequired):
	// Enrol multi-factor authentication first.
case errors.Is(err, peercloak.ErrAPISwitchPlatformStop), errors.Is(err, peercloak.ErrAPISwitchOperatorOff):
	// API access was turned off by PeerCloak; the owner cannot turn it on.
}
fmt.Println(s.Switches[peercloak.APISwitchFederation].Effective)
```

`GetAPIAccessSettings` and `GetMe` (`Organization.APISwitches`) report each switch's
owner setting, whether it is on, and why not (`APISwitchReason`).

## Authentication

Automation authenticates as a service principal, which an owner or admin creates in the
organization with the scopes, networks and tags it needs:

- `peercloak.NewAPIKey(clientID, clientSecret)` uses one of the principal's API keys.
- `peercloak.NewWorkloadIdentity(clientID, source)` uses a federated credential: `source` returns a
  token from a workload identity issuer the organization trusts, such as GitHub Actions or a
  Kubernetes cluster, requested with the credential's audience (`peercloak-api-<credential id>`).
  `peercloak.TokenFile(path)` reads it from a file, such as a Kubernetes projected service account
  token. Nothing secret is stored.

A federated credential that is `single_use` accepts each workload token once. A token file holds
the same token until it is rewritten, so with `single_use` only the first exchange of each token
succeeds.

A refusal from the token endpoint is a `*peercloak.TokenError`. A request the API refuses to a
service principal is an `*peercloak.APIError` with status 403 and `Refusal` saying why, such as
`insufficient_scope` (with the scope in `Scope`) or `network_restricted`; `peercloak.AsServiceRefusal`
finds it.

`peercloak.NewStaticToken` sends a bearer token as it is. `peercloak.NewClientCredentials` uses
legacy client credentials (deprecated) and is not a supported way to call the API.

## Options

By default the client calls `https://api.peercloak.com`. Pass `peercloak.WithBaseURL` for another
endpoint and `peercloak.WithHTTPClient` for your own HTTP client.

The SDK's own HTTP clients follow no redirect: a redirect answer is an error that wraps
`peercloak.ErrRedirectRefused`. A client passed to `WithHTTPClient` (or to
`ExchangeEnrollmentToken`) is used as it is, with its own `CheckRedirect`. Go's default client
follows redirects and keeps the `Authorization` header for the same host name on another port or
over plain http, so set `CheckRedirect` to refuse redirects if you pass one.

A request refused by the rate limit is retried, and so is a server error on any request except a
POST. Errors from the API are returned as `*peercloak.APIError`.

## Issues

Open issues in this repository.

## License

Apache License 2.0. See [LICENSE](LICENSE).
