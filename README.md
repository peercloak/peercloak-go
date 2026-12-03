# peercloak-go

The Go client for the PeerCloak API: networks, nodes, tunnels, policies, topology templates, relays,
exit policies, custom domains and webhooks.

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
	// An API token. For a service account, use peercloak.NewClientCredentials instead.
	client := peercloak.NewClient(peercloak.NewStaticToken(os.Getenv("PEERCLOAK_TOKEN")))

	networks, _, err := client.Networks().List(context.Background(), nil)
	if err != nil {
		log.Fatal(err)
	}
	for _, n := range networks {
		fmt.Println(n.ID, n.Name, n.IPv4CIDR)
	}
}
```

By default the client calls `https://api.peercloak.com`. Pass `peercloak.WithBaseURL` for another
endpoint and `peercloak.WithHTTPClient` for your own HTTP client.

A request refused by the rate limit is retried, and so is a server error on any request except a
POST. Errors from the API are returned as `*peercloak.APIError`.

## Source

This repository is a copy of the SDK in PeerCloak's main repository, made on each change there. Open
issues here. Pull requests can't be merged here directly; a change that is accepted is made in the
main repository and arrives here with the next copy.

## License

Apache License 2.0. See [LICENSE](LICENSE).
