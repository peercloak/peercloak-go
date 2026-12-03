package peercloak

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
)

// Response size limits. A larger body is an error rather than being read into memory.
const (
	maxResponseBytes      = 10 << 20
	maxTokenResponseBytes = 1 << 20
)

// requireSecureURL refuses to send credentials in the clear. Plain http is accepted
// only for a loopback address, for local development.
func requireSecureURL(u *url.URL) error {
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		host := u.Hostname()
		if ip := net.ParseIP(host); strings.EqualFold(host, "localhost") || (ip != nil && ip.IsLoopback()) {
			return nil
		}
	}
	return fmt.Errorf("refusing %q URL for host %q: https is required", u.Scheme, u.Hostname())
}

// seg escapes a caller-supplied identifier for use as one path segment, so that it
// cannot reach a different route.
func seg(id string) string {
	if id == "." || id == ".." {
		return strings.ReplaceAll(id, ".", "%2E")
	}
	return url.PathEscape(id)
}

var errResponseTooLarge = errors.New("response exceeds the size limit")

// readLimited reads at most limit bytes and fails if there are more.
func readLimited(r io.Reader, limit int64) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, errResponseTooLarge
	}
	return body, nil
}
