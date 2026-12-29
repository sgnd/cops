// Package egress is the one egress gate the red engines dial through. It
// turns a saved or confirmed permission into a list of addresses a run may
// reach, and wraps a dialer so a connection is made only to one of them.
//
// The check runs in the binary, before any packet leaves: an address outside
// the scope, or an address given as a name instead of a literal, is refused
// without a dial, so a redirect, a template or a bug cannot reach a host the
// person did not permit. The default is no scope, which reaches nothing, so a
// caller that forgets to set one fails closed.
package egress

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"
)

// ErrOutOfScope stops a connection to an address the run's scope does not
// allow. It is returned before any packet leaves.
var ErrOutOfScope = errors.New("egress: the address is outside the allowed scope")

// Loopback is the scope of a run against this machine: its own loopback
// ranges and nothing else.
var Loopback = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("::1/128"),
}

// Scope is the permission a run reaches under. Exactly one of the three
// decides the allowed addresses; the zero value allows nothing.
type Scope struct {
	// OnlyLoopback scopes a run to this machine's loopback ranges.
	OnlyLoopback bool
	// ScopeToTarget scopes a run to exactly the addresses the target
	// resolved to, for a one-off run a person confirmed at the terminal.
	ScopeToTarget bool
	// Allow is the scope of a saved, scoped permission: the addresses and
	// ranges a check may reach.
	Allow []netip.Prefix
}

// Allowed is the scope's prefixes for a run whose target resolved to addrs.
// A run against this machine reaches the loopback ranges; a one-off run
// reaches exactly the resolved addresses; a saved permission reaches its own
// scope. Nothing set reaches nothing.
func (s Scope) Allowed(addrs []netip.Addr) []netip.Prefix {
	switch {
	case s.OnlyLoopback:
		return Loopback
	case s.ScopeToTarget:
		ps := make([]netip.Prefix, 0, len(addrs))
		for _, a := range addrs {
			a = a.Unmap()
			ps = append(ps, netip.PrefixFrom(a, a.BitLen()))
		}
		return ps
	default:
		return s.Allow
	}
}

// DialFunc dials one address, as net.Dialer.DialContext does.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// Dialer returns the base dialer, with a per-connection timeout, that a guard
// wraps. This is the one place in the module that opens an outbound
// connection: every red engine dials through Guard(Dialer(...), scope), and a
// test (TestOnlyEgressDials) fails if another package opens one by itself.
func Dialer(timeout time.Duration) DialFunc {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		d := net.Dialer{Timeout: timeout}
		return d.DialContext(ctx, network, address)
	}
}

// Guard wraps base so a connection is made only to a literal address inside
// allow. The address is split and parsed before the dial, so an address that
// is not a literal (a name a resolver could point anywhere), and one outside
// the scope, are both refused without a dial. allow of nil or empty refuses
// every address.
func Guard(base DialFunc, allow []netip.Prefix) DialFunc {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return nil, ErrOutOfScope
		}
		a, err := netip.ParseAddr(host)
		if err != nil {
			return nil, ErrOutOfScope // a guarded dial takes a literal address; a name is not one
		}
		a = a.Unmap()
		for _, p := range allow {
			if p.Contains(a) {
				return base(ctx, network, address)
			}
		}
		return nil, ErrOutOfScope
	}
}
