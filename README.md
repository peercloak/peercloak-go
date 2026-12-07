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
organization. Members only, with a member's token; a service principal is refused.

```go
on := true
s, err := client.UpdateAPIAccessSettings(ctx, &peercloak.UpdateAPIAccessSettingsRequest{
	APIFederationEnabled: &on, // nil fields are unchanged
})
switch {
case errors.Is(err, peercloak.ErrFreshAuthRequired):
	// Sign in again (with MFA) and retry within 15 minutes.
case errors.Is(err, peercloak.ErrMFAEnrollmentRequired):
	// Enrol multi-factor authentication first.
case errors.Is(err, peercloak.ErrAPISwitchPlatformStop), errors.Is(err, peercloak.ErrAPISwitchOperatorOff):
	// PeerCloak has turned the switch off; the owner cannot turn it on.
}
fmt.Println(s.Switches[peercloak.APISwitchFederation].Effective)
```

`GetAPIAccessSettings` and `GetMe` (`Organization.APISwitches`) report each switch's
owner setting, whether it is on, and why not (`APISwitchReason`).

## Cloud accounts

PeerCloak can deploy relays and exit nodes in an AWS account you connect. These calls
are for members only: a service principal's API key is refused, so use a member's token
(`NewStaticToken`). Connecting accounts and the deployment policy are owner-only.

```go
conn, err := client.CreateCloudConnection(ctx, "123456789012", "prod")
// Apply conn.RoleKit in the account, then:
conn, err = client.VerifyCloudConnection(ctx, conn.ID, "arn:aws:iam::123456789012:role/PeerCloakDeployRole")
// Poll GetCloudConnection while conn.Verify.State is queued or running.

dep, err := client.CreateCloudDeployment(ctx, networkID, &peercloak.CloudDeploymentRequest{
	ConnectionID: conn.ID, Name: "edge-1", Mode: "both", Users: 50,
})
// Poll GetCloudDeployment until dep.Status is ready, or a failed status with Reason and Fix.
```

`CloudConnection.ExternalID` and the role kit's `external_id` variable are what the
account's role trust policy requires: treat them as secrets and do not log them.

## Authentication

Automation authenticates as a service principal, which an owner or admin creates in the
organization with the scopes, networks and tags it needs:

- `peercloak.NewAPIKey(clientID, clientSecret)` uses one of the principal's API keys.
- `peercloak.NewWorkloadIdentity(clientID, source)` uses a federated credential: `source` returns a
  token from a workload identity issuer the organization trusts, such as GitHub Actions or a
  Kubernetes cluster, requested with the credential's audience (`peercloak-api-<credential id>`).
  `peercloak.TokenFile(path)` reads it from a file, such as a Kubernetes projected service account
  token. Nothing secret is stored.

Both find the token endpoint from the API they call, refuse an endpoint whose metadata names
another issuer, cache the access token and replace it a minute before it expires. When the API
answers 401, the client obtains a new token and repeats the request once.

A file holds the same token until the platform rewrites it, so several exchanges can present one
token. That works unless the federated credential is `single_use`, which accepts each workload token
once.

A refusal from the token endpoint is a `*peercloak.TokenError`. A request the API refuses to a
service principal is an `*peercloak.APIError` with status 403 and `Refusal` saying why, such as
`insufficient_scope` (with the scope in `Scope`) or `network_restricted`; `peercloak.AsServiceRefusal`
finds it.

`peercloak.NewStaticToken` sends a bearer token as it is. `peercloak.NewClientCredentials` is for
Zitadel service accounts only and is not a supported way to call the API.

## Options

By default the client calls `https://api.peercloak.com`. Pass `peercloak.WithBaseURL` for another
endpoint and `peercloak.WithHTTPClient` for your own HTTP client.

The SDK's own HTTP clients follow no redirect: a redirect answer is an error that wraps
`peercloak.ErrRedirectRefused`, returned without a retry. That covers the default client of
`NewClient`, the one `ExchangeEnrollmentToken` uses when given `nil`, and the token requests.
A client passed to `WithHTTPClient` (or to `ExchangeEnrollmentToken`) is used as it is, with its
own `CheckRedirect`; Go's default follows redirects and keeps the `Authorization` header for the
same host name on any port or scheme, so set `CheckRedirect` to refuse them if you pass one.

A request refused by the rate limit is retried, and so is a server error on any request except a
POST. Errors from the API are returned as `*peercloak.APIError`.

## Source

This repository is a copy of the SDK in PeerCloak's main repository, made on each change there. Open
issues here. Pull requests can't be merged here directly; a change that is accepted is made in the
main repository and arrives here with the next copy.

## License

Apache License 2.0. See [LICENSE](LICENSE).
