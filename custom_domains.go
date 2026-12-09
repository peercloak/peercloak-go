package peercloak

import (
	"context"
	"fmt"
)

// A custom domain is a name a network's devices resolve to devices of the network,
// such as db.corp.example. The network's agents answer it from their own resolver;
// nothing is published in public DNS and no certificate is issued. A network holds at
// most 32.

// CustomDomain is one custom domain of a network.
type CustomDomain struct {
	// Domain is lower case without a final dot. A leading "*." is a wildcard: it
	// answers any name one or more labels below the rest that has no entry of its own.
	Domain string `json:"domain"`
	// Targets are node names of the network and IP addresses: a node's overlay address,
	// or one inside an approved subnet route of the network. A node name follows the
	// node's addresses.
	Targets []string `json:"targets"`
	// State is resolving while at least one target resolves, and unresolved when none
	// does, such as after every target node was deleted.
	State string `json:"state"`
	// PublicDomain is set when the name is under a public domain: on the network's
	// devices it hides the public one.
	PublicDomain bool `json:"public_domain"`
}

// SetCustomDomainRequest creates or replaces a custom domain.
type SetCustomDomainRequest struct {
	Domain  string   `json:"domain"`
	Targets []string `json:"targets"`
}

func customDomainsPath(networkID string) string {
	return fmt.Sprintf("/api/v1/networks/%s/dns/domains", seg(networkID))
}

// SetCustomDomain creates the network's custom domain for req.Domain, or replaces its
// targets. The same request twice leaves one entry. A refused name or target is an
// *APIError with status 422 saying why; a 33rd entry is 409.
func (c *Client) SetCustomDomain(ctx context.Context, networkID string, req *SetCustomDomainRequest) (*CustomDomain, error) {
	var resp struct {
		Data CustomDomain `json:"data"`
	}
	if err := c.do(ctx, "PUT", customDomainsPath(networkID), nil, req, &resp); err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// ListCustomDomains returns the network's custom domains, ordered by name.
func (c *Client) ListCustomDomains(ctx context.Context, networkID string) ([]*CustomDomain, error) {
	var resp struct {
		Data []*CustomDomain `json:"data"`
	}
	if err := c.do(ctx, "GET", customDomainsPath(networkID), nil, nil, &resp); err != nil {
		return nil, err
	}
	return resp.Data, nil
}

// DeleteCustomDomain removes the network's custom domain. One that does not exist is an
// *APIError with status 404.
func (c *Client) DeleteCustomDomain(ctx context.Context, networkID, domain string) error {
	return c.do(ctx, "DELETE", customDomainsPath(networkID)+"/"+seg(domain), nil, nil, nil)
}

// DNSSuffix is a network's DNS suffix: every device of the network also resolves as
// <name>.<suffix>, next to <name>.peercloak. It counts as one of the network's 32
// custom domains.
type DNSSuffix struct {
	// Suffix is nil when the network has none.
	Suffix *string `json:"suffix"`
	// PublicDomain is set when the suffix is under a public domain: on the network's
	// devices it hides the public names under it.
	PublicDomain bool `json:"public_domain"`
}

func dnsSuffixPath(networkID string) string {
	return fmt.Sprintf("/api/v1/networks/%s/dns/suffix", seg(networkID))
}

// GetDNSSuffix returns the network's DNS suffix; Suffix is nil when it has none.
func (c *Client) GetDNSSuffix(ctx context.Context, networkID string) (*DNSSuffix, error) {
	var resp struct {
		Data DNSSuffix `json:"data"`
	}
	if err := c.do(ctx, "GET", dnsSuffixPath(networkID), nil, nil, &resp); err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// SetDNSSuffix sets or replaces the network's DNS suffix, such as mesh.example.com. A
// refused name is an *APIError with status 422; a suffix that would make a device's
// name equal a custom domain, or a 33rd custom name, is 409.
func (c *Client) SetDNSSuffix(ctx context.Context, networkID, suffix string) (*DNSSuffix, error) {
	var resp struct {
		Data DNSSuffix `json:"data"`
	}
	body := struct {
		Suffix string `json:"suffix"`
	}{suffix}
	if err := c.do(ctx, "PUT", dnsSuffixPath(networkID), nil, body, &resp); err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// DeleteDNSSuffix removes the network's DNS suffix. A network without one is an
// *APIError with status 404.
func (c *Client) DeleteDNSSuffix(ctx context.Context, networkID string) error {
	return c.do(ctx, "DELETE", dnsSuffixPath(networkID), nil, nil, nil)
}
