// Package web is a red engine that looks at the HTTPS service of a host from
// the outside and reports weaknesses it can see without attacking: the TLS
// configuration, and the security headers and content security policy of the
// response. It is written for cops.
//
// # Passive only
//
// Every check here is passive: it opens ordinary connections, reads what the
// server returns, and changes nothing. It sends no login, no attack payload
// and no probe that a weakness could act on; it never reads data the service
// holds and never follows a redirect. The TLS layer asks the server what it
// will negotiate (its best version, and, with a capped offer, whether it
// still accepts an old protocol or a weak cipher); the header layer makes one
// GET and reads the response headers. Active checks that prove a weakness
// (injection and the like) are a separate engine and are not here.
//
// # Under the egress gate
//
// A check reaches a host only through the egress gate (internal/egress): the
// engine resolves the target, scopes egress to the addresses its permission
// allows, and dials every connection through the guard. A host the person did
// not grant is refused in the binary, before any packet leaves. The caller
// decides the scope from a saved or confirmed permission; the default scope
// reaches nothing, so a misconfigured caller fails closed.
package web

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/sgnd/cops/internal/egress"
	"github.com/sgnd/cops/internal/engine"
	"github.com/sgnd/cops/internal/finding"
)

// Name is the engine's name in a finding and a report.
const Name = "web"

const (
	dialTimeout  = 5 * time.Second
	checkTimeout = 10 * time.Second // the handshake and the one request
	httpsPort    = 443
	// expirySoon is how long before a certificate ends the check warns.
	expirySoon = 21 * 24 * time.Hour
	// minHSTS is the smallest max-age an HSTS header should set, in seconds
	// (180 days). A shorter one is reported as weak.
	minHSTS = 15552000
	// maxResponse bounds how much of a response is read for its headers.
	maxResponse = 64 << 10
)

// The scan's errors. They are fixed text.
var (
	errResolve  = fmt.Errorf("web engine: the host name does not resolve: %w", engine.ErrNoTarget)
	errLoopback = errors.New("web engine: the host is not this machine")
)

// Config is how the engine is set up: the egress scope a check keeps to. Its
// three fields map to internal/egress.Scope; the zero value reaches nothing,
// so a caller that forgets to set one fails closed.
type Config struct {
	// OnlyLoopback refuses any address that is not this machine's loopback,
	// whatever the name says, and scopes egress to the loopback ranges.
	OnlyLoopback bool
	// ScopeToTarget scopes egress to exactly the addresses the target
	// resolves to for this run, for a one-off run a person confirmed.
	ScopeToTarget bool
	// Allow is the egress scope of a saved, scoped permission.
	Allow []netip.Prefix
}

// Engine is the web engine. It is safe for use by several goroutines at once.
type Engine struct {
	scope   egress.Scope
	port    int
	dial    egress.DialFunc
	resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	now     func() time.Time
}

// New returns the engine.
func New(cfg Config) *Engine {
	return &Engine{
		scope:   egress.Scope{OnlyLoopback: cfg.OnlyLoopback, ScopeToTarget: cfg.ScopeToTarget, Allow: cfg.Allow},
		port:    httpsPort,
		dial:    egress.Dialer(dialTimeout),
		resolve: resolve,
		now:     time.Now,
	}
}

// Spec says the engine checks the web and TLS kinds, over the network.
func (e *Engine) Spec() engine.Spec {
	return engine.Spec{Name: Name, Kinds: []finding.Kind{finding.KindWeb, finding.KindTLS}, Network: true}
}

func resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a}, nil
	}
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// Run looks at the HTTPS service of the host named by t.Root.
func (e *Engine) Run(ctx context.Context, t engine.Target) (engine.Result, error) {
	addrs, err := e.resolve(ctx, t.Root)
	if err != nil || len(addrs) == 0 {
		return engine.Result{}, errResolve
	}
	for i, a := range addrs {
		addrs[i] = a.Unmap()
		if e.scope.OnlyLoopback && !addrs[i].IsLoopback() {
			return engine.Result{}, errLoopback
		}
	}
	// The egress scope of this run. Every dial goes through the guard, so a
	// check can reach only an address the scope allows.
	guard := egress.Guard(e.dial, e.scope.Allowed(addrs))
	c := &checker{
		ctx: ctx, guard: guard, host: t.Root, addr: addrs[0], port: e.port,
		now: e.now, wantWeb: wants(t.Kinds, finding.KindWeb), wantTLS: wants(t.Kinds, finding.KindTLS),
		counts: map[engine.Count]int{},
	}
	if err := c.run(); err != nil {
		return engine.Result{}, err
	}
	return engine.Result{Findings: c.findings, Counts: c.counts}, nil
}

func wants(ks []finding.Kind, k finding.Kind) bool {
	for _, x := range ks {
		if x == k {
			return true
		}
	}
	return false
}

// checker holds one run against one host.
type checker struct {
	ctx              context.Context
	guard            egress.DialFunc
	host             string
	addr             netip.Addr
	port             int
	now              func() time.Time
	wantWeb, wantTLS bool
	connected        bool // the main connection was made
	weakProto        bool // set once a weak protocol is seen, to report it once
	counts           map[engine.Count]int
	findings         []finding.Finding
}

// run makes the main TLS connection and, from it, the TLS and header
// findings, then the extra TLS probes. A host that cannot be reached leaves
// no findings; whether that is a blocked egress or a host with no HTTPS is
// counted apart.
func (c *checker) run() error {
	state, body, err := c.hello()
	if err != nil {
		c.countUnreached(err)
		return c.ctx.Err()
	}
	if c.wantTLS {
		if err := c.tlsFindings(state); err != nil {
			return err
		}
	}
	if c.wantWeb && body != nil {
		if err := c.headerFindings(body); err != nil {
			return err
		}
	}
	if c.wantTLS {
		if err := c.protocolAndCipherProbes(); err != nil {
			return err
		}
	}
	return c.ctx.Err()
}

// countUnreached records why the host gave no answer. A connection that was
// not made (a blocked egress, no route) and a timeout leave the check
// incomplete (not_seen). A host that refuses the connection, or takes it and
// speaks no TLS, is a definite "no HTTPS here" (no_answer).
func (c *checker) countUnreached(err error) {
	switch {
	case !c.connected && !errors.Is(err, egress.ConnRefused), isTimeout(err):
		c.counts[engine.CountNotSeen]++
	default:
		c.counts[engine.CountNoAnswer]++
	}
}

func isTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// add appends a finding, building its ID from the host.
func (c *checker) add(kind finding.Kind, rule, title, fix string, sev finding.Severity, cwe, owasp string) error {
	loc := "https://" + hostURL(c.host, c.port)
	id, err := finding.ID(kind, rule, c.host, "")
	if err != nil {
		return err
	}
	c.findings = append(c.findings, finding.Finding{
		ID: id, Kind: kind, Rule: rule, Severity: sev, Confidence: finding.ConfidenceHigh,
		Engines: []string{Name}, CWE: cwe, OWASP: owasp,
		Locations: []finding.Location{{URL: loc}},
		Title:     title, Fix: fix, Reachable: finding.ReachableYes, Status: finding.StatusNew,
	})
	return nil
}

// hostURL is the host for a location, with the port only when it is not 443.
func hostURL(host string, port int) string {
	if port == httpsPort {
		return host
	}
	return net.JoinHostPort(host, fmt.Sprint(port))
}
