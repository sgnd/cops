// Package weburl writes a host the way a URL wants it. The red engines make
// their requests and the places of their findings with it, so that an IPv6
// address is written the same everywhere.
package weburl

import (
	"net"
	"net/netip"
	"strconv"
)

const httpsPort = 443

// Host is a name or an address as the host of a URL: an IPv6 address stands in
// brackets, without its zone.
func Host(host string) string {
	if a, err := netip.ParseAddr(host); err == nil && a.Is6() {
		return "[" + a.WithZone("").String() + "]"
	}
	return host
}

// HostPort is Host with the port, which is left out when it is the one of
// HTTPS.
func HostPort(host string, port int) string {
	if port == httpsPort {
		return Host(host)
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}
