package surface

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"strconv"

	"github.com/sgnd/cops/internal/egress"
)

// resolve reads the addresses of a host, or returns the host itself when it is
// already an address. It makes no outbound connection: a name resolution asks
// the system resolver, it does not reach the target.
func resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a}, nil
	}
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// cname reads the canonical name a host points at, if any. An address has no
// canonical name. Like resolve, it asks the resolver and reaches no target.
func cname(ctx context.Context, host string) (string, error) {
	if _, err := netip.ParseAddr(host); err == nil {
		return "", nil
	}
	return net.DefaultResolver.LookupCNAME(ctx, host)
}

// readCertSANs opens one TLS connection to the host through the egress guard
// and returns the DNS names the server certificate lists in its subject
// alternative names. It is the one reach of discovery that touches the target
// itself, and it goes through the guard like every other red reach: a host
// outside the scope is refused before any packet leaves. dials is 1 when a
// connection was made to the target, 0 when the guard refused it.
//
// InsecureSkipVerify is deliberate and safe here: the connection is used only
// to read the names in the certificate, never to send or trust data. The web
// engine verifies a certificate itself where that matters; discovery only
// reads the names, so a certificate that does not validate still yields the
// names it claims, which is what a map of the surface wants.
func readCertSANs(ctx context.Context, guard egress.DialFunc, host string, addr netip.Addr, port int) (names []string, dials int, err error) {
	ctx, cancel := context.WithTimeout(ctx, certTimeout)
	defer cancel()
	raw, err := guard(ctx, "tcp", net.JoinHostPort(addr.String(), strconv.Itoa(port)))
	if err != nil {
		return nil, 0, err
	}
	dials = 1
	defer raw.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
	}
	conn := tls.Client(raw, &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true, // reads the certificate's names only; never sends or trusts data (see the doc comment)
		MinVersion:         tls.VersionTLS10,
		MaxVersion:         tls.VersionTLS13,
	})
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, dials, err
	}
	state := conn.ConnectionState()
	_ = conn.Close()
	if len(state.PeerCertificates) == 0 {
		return nil, dials, nil
	}
	return state.PeerCertificates[0].DNSNames, dials, nil
}
