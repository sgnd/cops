package surface

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/sgnd/cops/internal/egress"
	"github.com/sgnd/cops/internal/engine"
	"github.com/sgnd/cops/internal/finding"
)

// ruleOf returns the finding, if any, whose location names host.
func findingFor(fs []finding.Finding, host string) (finding.Finding, bool) {
	for _, f := range fs {
		for _, l := range f.Locations {
			if l.URL == "dns://"+host {
				return f, true
			}
		}
	}
	return finding.Finding{}, false
}

// The safety invariant: discovery resolves the certificate's names, but a
// discovered host whose address is outside the run's scope is reported, never
// dialled. The base dialer is the one place a packet can leave; the test
// counts what it is handed and proves the out-of-scope address never reaches
// it, while the in-scope one does.
func TestDiscoveryNeverDialsAHostOutsideTheGrant(t *testing.T) {
	allow := []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	e := New(Config{Allow: allow})
	// The names and their addresses: the target and an in-scope subdomain are
	// inside the grant; the out-of-scope subdomain is not.
	addrs := map[string]netip.Addr{
		"root.example": netip.MustParseAddr("203.0.113.10"),
		"in.example":   netip.MustParseAddr("203.0.113.20"),
		"out.example":  netip.MustParseAddr("198.51.100.5"),
	}
	e.resolve = func(_ context.Context, host string) ([]netip.Addr, error) {
		if a, ok := addrs[host]; ok {
			return []netip.Addr{a}, nil
		}
		return nil, errors.New("no such host")
	}
	e.cname = func(context.Context, string) (string, error) { return "", nil }
	// The certificate of the target lists both subdomains; the stub makes no
	// connection, so the base dialer below sees only the reach for discovered
	// hosts.
	e.sans = func(context.Context, egress.DialFunc, string, netip.Addr, int) ([]string, int, error) {
		return []string{"in.example", "out.example"}, 1, nil
	}
	var reached []netip.Addr
	e.dial = func(_ context.Context, _, address string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(address)
		reached = append(reached, netip.MustParseAddr(host))
		return nil, errors.New("refused")
	}

	res, err := e.Run(context.Background(), engine.Target{Root: "root.example", Kinds: []finding.Kind{finding.KindDomain}})
	if err != nil {
		t.Fatalf("Run = %v", err)
	}

	// The out-of-scope address never reached the base dialer.
	out := netip.MustParseAddr("198.51.100.5")
	in := netip.MustParseAddr("203.0.113.20")
	sawIn := false
	for _, a := range reached {
		if a == out {
			t.Errorf("the base dialer was handed %s, a host outside the grant", a)
		}
		if a == in {
			sawIn = true
		}
	}
	if !sawIn {
		t.Error("the in-scope discovered host was never reached; discovery must reach what the grant allows")
	}

	// The out-of-scope host is still reported, so the surface map is complete.
	f, ok := findingFor(res.Findings, "out.example")
	if !ok {
		t.Fatal("out.example was not reported; a discovered host outside the grant must be reported, not hidden")
	}
	if f.Rule != ruleOutOfScope {
		t.Errorf("out.example rule = %q, want %q", f.Rule, ruleOutOfScope)
	}
	if f.Severity != finding.SeverityInfo {
		t.Errorf("out.example severity = %v, want info; discovery reports, it does not judge", f.Severity)
	}
	// The in-scope host is reported as part of the surface.
	if f, ok := findingFor(res.Findings, "in.example"); !ok || f.Rule != ruleInScope {
		t.Errorf("in.example finding = %v (ok %v), want rule %q", f.Rule, ok, ruleInScope)
	}
}

// Discovery reads the real certificate and lists the names it holds. The test
// server presents the standard test certificate, whose SAN names example.com.
func TestDiscoveryFindsNamesFromTheCertificate(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer ts.Close()
	tcp, ok := ts.Listener.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("test server address is %T, want *net.TCPAddr", ts.Listener.Addr())
	}

	e := New(Config{OnlyLoopback: true})
	e.port = tcp.Port
	// Keep every name on this machine's loopback, so no real resolver is used.
	e.resolve = func(_ context.Context, host string) ([]netip.Addr, error) {
		if a, err := netip.ParseAddr(host); err == nil {
			return []netip.Addr{a}, nil
		}
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	e.cname = func(context.Context, string) (string, error) { return "", nil }

	res, err := e.Run(context.Background(), engine.Target{Root: "localhost", Kinds: []finding.Kind{finding.KindDomain}})
	if err != nil {
		t.Fatalf("Run = %v", err)
	}
	f, found := findingFor(res.Findings, "example.com")
	if !found {
		t.Fatalf("example.com was not discovered from the certificate; findings = %v", res.Findings)
	}
	// example.com resolved to loopback, which the run's scope allows, so it is
	// an in-scope asset the person may check.
	if f.Rule != ruleInScope {
		t.Errorf("example.com rule = %q, want %q", f.Rule, ruleInScope)
	}
}

// A certificate that could not be read is counted: the names it lists are
// missing from the map.
func TestACertificateThatIsNotReadIsCounted(t *testing.T) {
	for _, tt := range []struct {
		name string
		err  error
		want engine.Count
	}{
		{"silent", context.DeadlineExceeded, engine.CountNotSeen},
		{"outside the scope", egress.ErrOutOfScope, engine.CountNotSeen},
		{"no route", errors.New("no route to host"), engine.CountNotSeen},
		{"reset", io.ErrUnexpectedEOF, engine.CountNotSeen},
		{"refused", egress.ConnRefused, engine.CountNoAnswer},
		{"not TLS", tls.RecordHeaderError{Msg: "not TLS"}, engine.CountNoAnswer},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := New(Config{OnlyLoopback: true})
			e.cname = func(context.Context, string) (string, error) { return "", nil }
			e.sans = func(context.Context, egress.DialFunc, string, netip.Addr, int) ([]string, int, error) {
				return nil, 0, tt.err
			}
			res, err := e.Run(context.Background(), engine.Target{Root: "127.0.0.1", Kinds: []finding.Kind{finding.KindDomain}})
			if err != nil || res.Counts[tt.want] != 1 {
				t.Errorf("counts = %v, %v; want %s 1", res.Counts, err, tt.want)
			}
		})
	}
}
