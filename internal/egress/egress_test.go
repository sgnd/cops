package egress

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

// The base dialer opens a connection to the address it is given. The listener
// is on this machine.
func TestDialerConnects(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := Dialer(5*time.Second)(context.Background(), "tcp", l.Addr().String())
	if err != nil {
		t.Fatalf("dial %s: %v", l.Addr(), err)
	}
	defer c.Close()
	if got := c.RemoteAddr().String(); got != l.Addr().String() {
		t.Errorf("connected to %s, want %s", got, l.Addr())
	}
}

// never is a dialer that fails the test if it is ever called: it stands for
// the packet that must not leave for an address outside the scope.
func never(t *testing.T) DialFunc {
	t.Helper()
	return func(context.Context, string, string) (net.Conn, error) {
		t.Fatal("the guard dialed an address outside the scope")
		return nil, nil
	}
}

// A dial to an address outside the scope is refused before the base dialer
// is ever called, so no packet leaves.
func TestGuardRefusesOutsideTheScope(t *testing.T) {
	allow := []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	g := Guard(never(t), allow)
	for _, addr := range []string{"198.51.100.9:443", "[2001:db8::1]:443", "203.0.114.1:443"} {
		if _, err := g(context.Background(), "tcp", addr); !errors.Is(err, ErrOutOfScope) {
			t.Errorf("dial %s = %v, want ErrOutOfScope", addr, err)
		}
	}
	// A host inside the range reaches the base dialer.
	reached := ""
	ok := func(_ context.Context, network, address string) (net.Conn, error) {
		reached = network + " " + address
		return nil, errStub
	}
	if _, err := Guard(ok, allow)(context.Background(), "tcp", "203.0.113.9:443"); err != errStub || reached != "tcp 203.0.113.9:443" {
		t.Errorf("dial inside the scope = %v, reached %q", err, reached)
	}
}

// An empty scope reaches nothing, so a caller that set no scope fails closed.
func TestGuardEmptyScopeReachesNothing(t *testing.T) {
	for _, allow := range [][]netip.Prefix{nil, {}} {
		if _, err := Guard(never(t), allow)(context.Background(), "tcp", "203.0.113.9:443"); !errors.Is(err, ErrOutOfScope) {
			t.Errorf("empty scope dial = %v, want ErrOutOfScope", err)
		}
	}
}

// A name, not a literal address, is refused: a guarded dial only reaches
// addresses the caller resolved and scoped itself.
func TestGuardRefusesAName(t *testing.T) {
	allow := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
	for _, addr := range []string{"example.com:443", "localhost:443", "not-an-address", "203.0.113.9"} {
		if _, err := Guard(never(t), allow)(context.Background(), "tcp", addr); !errors.Is(err, ErrOutOfScope) {
			t.Errorf("dial %q = %v, want ErrOutOfScope", addr, err)
		}
	}
}

// Allowed turns each kind of scope into the prefixes a run may reach, and the
// zero scope reaches nothing.
func TestAllowed(t *testing.T) {
	addrs := []netip.Addr{netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("::ffff:198.51.100.4")}
	saved := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	for _, tt := range []struct {
		name  string
		scope Scope
		want  []netip.Prefix
	}{
		{"loopback", Scope{OnlyLoopback: true}, Loopback},
		{"to target", Scope{ScopeToTarget: true}, []netip.Prefix{
			netip.MustParsePrefix("203.0.113.7/32"), netip.MustParsePrefix("198.51.100.4/32"),
		}},
		{"saved", Scope{Allow: saved}, saved},
		{"nothing", Scope{}, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.scope.Allowed(addrs)
			if len(got) != len(tt.want) {
				t.Fatalf("Allowed = %v, want %v", got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("Allowed[%d] = %v, want %v", i, got[i], tt.want[i])
				}
			}
		})
	}
}

var errStub = errors.New("stub")
