// Package surface is a red engine that maps the external attack surface of a
// domain: the hosts and subdomains it exposes. It is written for cops.
//
// # What it discovers
//
// From a target it resolves the addresses, reads the names the target's TLS
// certificate lists in its subject alternative names, and follows the target's
// canonical name. Each name it finds becomes an asset. It discovers only from
// the certificate and from name resolution, never a brute-force word list that
// would flood a resolver, and it is bounded: a capped number of names, a
// timeout on each, and a few at a time.
//
// # Under the egress gate, and never widening the scope
//
// Every reach goes through the one egress gate (internal/egress): the engine
// scopes egress to the addresses the run's permission allows and dials every
// connection through the guard, so a host the permission does not allow is
// refused in the binary, before any packet leaves. Discovery classifies each
// discovered host against that same scope. A host inside the scope is an asset
// the person may check, and the engine opens one connection to see whether it
// answers. A host outside the scope is reported as found, not checked, and is
// never dialled: it needs its own permission before cops reaches it. So
// discovery can never widen the permitted scope on its own; a stray or
// attacker-chosen name in a certificate cannot turn into a reach of a host the
// person did not grant. The default scope reaches nothing, so a caller that
// forgets to set one fails closed.
package surface

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sgnd/cops/internal/egress"
	"github.com/sgnd/cops/internal/engine"
	"github.com/sgnd/cops/internal/finding"
)

// Name is the engine's name in a finding and a report.
const Name = "surface"

const (
	dialTimeout     = 5 * time.Second
	certTimeout     = 10 * time.Second
	resolveTimeout  = 5 * time.Second
	httpsPort       = 443
	maxNames        = 128 // the most discovered names examined; the rest are counted, not reached
	maxAddrs        = 8   // the most addresses of one name looked at
	discoverWorkers = 8   // names examined at once; bounds the load discovery makes
)

// The rules of a surface finding. The names are part of the output contract.
const (
	ruleInScope    = "surface-asset-in-scope"
	ruleOutOfScope = "surface-asset-out-of-scope"
	ruleUnresolved = "surface-asset-unresolved"
)

// The fixed text of each finding. Nothing a certificate or a resolver returned
// is in it; the discovered name is the finding's location only.
const (
	titleInScope = "a host was discovered on your attack surface, inside the permitted scope"
	fixInScope   = "confirm you meant to expose this host; run cops red check on it to look at its services, or take it off the internet if it should not be reachable"

	titleOutOfScope = "a host was discovered outside the permitted scope"
	fixOutOfScope   = "cops did not reach it: a discovered host needs its own permission. If it is yours, save a scoped permission with cops red grant add, then run cops red check on it"

	titleUnresolved = "a name was discovered on the certificate but does not resolve"
	fixUnresolved   = "the name is in the certificate but has no address now; it may be retired or internal. Check whether it should still be on the certificate"
)

// The scan's errors. They are fixed text.
var (
	errResolve  = fmt.Errorf("surface engine: the host name does not resolve: %w", engine.ErrNoTarget)
	errLoopback = errors.New("surface engine: the host is not this machine")
)

// hostnameRe is the shape a discovered name must have to be examined: lower
// case letters, digits, dots, dashes and underscores, up to 253 characters. A
// name that does not match (a wildcard, an email address in a certificate, a
// stray value) is left out, so discovery resolves and reaches only plausible
// host names.
var hostnameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]{0,251}[a-z0-9])?$`)

// Config is how the engine is set up: the egress scope a reach keeps to. Its
// three fields map to internal/egress.Scope; the zero value reaches nothing,
// so a caller that forgets to set one fails closed.
type Config struct {
	// OnlyLoopback refuses a target with any address that is not this
	// machine's loopback, and scopes egress to the loopback ranges.
	OnlyLoopback bool
	// ScopeToTarget scopes egress to exactly the addresses the target resolves
	// to for this run, for a one-off run a person confirmed. A discovered host
	// on any other address is then out of scope.
	ScopeToTarget bool
	// Allow is the egress scope of a saved, scoped permission.
	Allow []netip.Prefix
}

// Engine is the attack-surface discovery engine. It is safe for use by several
// goroutines at once.
type Engine struct {
	scope   egress.Scope
	port    int
	workers int
	dial    egress.DialFunc
	resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	cname   func(ctx context.Context, host string) (string, error)
	sans    func(ctx context.Context, guard egress.DialFunc, host string, addr netip.Addr, port int) ([]string, int, error)
}

// New returns the engine.
func New(cfg Config) *Engine {
	return &Engine{
		scope:   egress.Scope{OnlyLoopback: cfg.OnlyLoopback, ScopeToTarget: cfg.ScopeToTarget, Allow: cfg.Allow},
		port:    httpsPort,
		workers: discoverWorkers,
		dial:    egress.Dialer(dialTimeout),
		resolve: resolve,
		cname:   cname,
		sans:    readCertSANs,
	}
}

// Spec says the engine covers the domain kind, over the network.
func (e *Engine) Spec() engine.Spec {
	return engine.Spec{Name: Name, Kinds: []finding.Kind{finding.KindDomain}, Network: true}
}

// Run maps the attack surface of the target named by t.Root.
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
	if len(addrs) > maxAddrs {
		addrs = addrs[:maxAddrs]
	}
	// The egress scope of this run. Every dial goes through the guard, so a
	// reach can only touch an address the scope allows. The classification of
	// a discovered host below uses the same scope, so a host reported in scope
	// is exactly one the guard would let through.
	allow := e.scope.Allowed(addrs)
	guard := egress.Guard(e.dial, allow)
	counts := map[engine.Count]int{}

	target := normalName(t.Root)
	seen := map[string]bool{}
	var names []string
	add := func(n string) {
		n = normalName(n)
		if n == "" || n == target || strings.HasPrefix(n, "*.") || !hostnameRe.MatchString(n) || seen[n] {
			return
		}
		seen[n] = true
		names = append(names, n)
	}

	// The one reach of discovery that touches the target: read the names its
	// certificate lists. A certificate that cannot be read leaves discovery to
	// the canonical name and the resolution; it is not an error for the run,
	// but it is counted: not_seen for a host outside the scope or one that is
	// silent, no_answer for one that has no TLS on the port.
	sans, dials, serr := e.sans(ctx, guard, t.Root, addrs[0], e.port)
	counts[engine.CountRequests] += dials
	var ne net.Error
	switch {
	case serr == nil:
	case errors.Is(serr, egress.ErrOutOfScope), errors.As(serr, &ne) && ne.Timeout():
		counts[engine.CountNotSeen]++
	default:
		counts[engine.CountNoAnswer]++
	}
	for _, n := range sans {
		add(n)
	}
	if cn, cerr := e.cname(ctx, t.Root); cerr == nil {
		add(cn)
	}

	sort.Strings(names)
	if over := len(names) - maxNames; over > 0 {
		counts[engine.CountCapped] += over
		names = names[:maxNames]
	}

	results := e.examineAll(ctx, guard, allow, names)
	var fs []finding.Finding
	for _, r := range results {
		if r.err != nil {
			return engine.Result{}, r.err
		}
		counts[engine.CountRequests] += r.dials
		if r.set {
			fs = append(fs, r.finding)
		}
	}
	if err := ctx.Err(); err != nil {
		return engine.Result{}, err
	}
	return engine.Result{Findings: fs, Counts: counts}, nil
}

// nameResult is what examining one discovered name produced.
type nameResult struct {
	finding finding.Finding
	set     bool
	dials   int
	err     error
}

// examineAll examines the names with a bounded number at once, so discovery
// makes a bounded amount of load whatever the certificate holds. Each result
// is written to its own slot, so the goroutines share nothing.
func (e *Engine) examineAll(ctx context.Context, guard egress.DialFunc, allow []netip.Prefix, names []string) []nameResult {
	results := make([]nameResult, len(names))
	sem := make(chan struct{}, e.workers)
	var wg sync.WaitGroup
	for i, name := range names {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(i int, name string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()
			results[i] = e.examine(ctx, guard, allow, name)
		}(i, name)
	}
	wg.Wait()
	return results
}

// examine resolves one discovered name, classifies it against the run's scope,
// and makes its finding. A host inside the scope is probed once, through the
// guard, to see whether it answers. A host outside the scope is never dialled.
func (e *Engine) examine(ctx context.Context, guard egress.DialFunc, allow []netip.Prefix, name string) nameResult {
	rctx, cancel := context.WithTimeout(ctx, resolveTimeout)
	addrs, err := e.resolve(rctx, name)
	cancel()
	for i := range addrs {
		addrs[i] = addrs[i].Unmap()
	}
	if len(addrs) > maxAddrs {
		addrs = addrs[:maxAddrs]
	}
	switch {
	case err != nil || len(addrs) == 0:
		return result(surfaceFinding(ruleUnresolved, titleUnresolved, fixUnresolved, name, finding.ReachableUnknown), 0)
	case inScope(addrs, allow):
		live, dials := e.live(ctx, guard, addrs[0])
		reach := finding.ReachableUnknown
		if live {
			reach = finding.ReachableYes
		}
		return result(surfaceFinding(ruleInScope, titleInScope, fixInScope, name, reach), dials)
	default:
		// Outside the scope: reported, never dialled.
		return result(surfaceFinding(ruleOutOfScope, titleOutOfScope, fixOutOfScope, name, finding.ReachableUnknown), 0)
	}
}

// live opens one connection to the host through the guard and reports whether
// it answers. The guard refuses an address outside the scope before any packet
// leaves, so dials is 0 for such an address and the connection is never made.
func (e *Engine) live(ctx context.Context, guard egress.DialFunc, addr netip.Addr) (ok bool, dials int) {
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	conn, err := guard(ctx, "tcp", net.JoinHostPort(addr.String(), strconv.Itoa(e.port)))
	if errors.Is(err, egress.ErrOutOfScope) {
		return false, 0
	}
	if err != nil {
		return false, 1 // a connection was made and failed or timed out: not live
	}
	_ = conn.Close()
	return true, 1
}

// inScope reports whether every address of a discovered name is inside the
// run's scope. It fails closed: a name with no address, or one that resolves
// to any address outside the scope, is not in scope, so a reach is refused.
func inScope(addrs []netip.Addr, allow []netip.Prefix) bool {
	if len(addrs) == 0 || len(allow) == 0 {
		return false
	}
	for _, a := range addrs {
		a = a.Unmap()
		ok := false
		for _, p := range allow {
			if p.Contains(a) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// surfaceFinding builds the finding for one discovered asset. The name is the
// finding's location; the title and the fix are fixed text. A zero finding
// (an ID error, impossible for the domain kind) is caught by result.
func surfaceFinding(rule, title, fix, name string, reach finding.Reachable) finding.Finding {
	id, err := finding.ID(finding.KindDomain, rule, name, "")
	if err != nil {
		return finding.Finding{}
	}
	return finding.Finding{
		ID: id, Kind: finding.KindDomain, Rule: rule,
		Severity: finding.SeverityInfo, Confidence: finding.ConfidenceHigh,
		Engines:   []string{Name},
		Locations: []finding.Location{{URL: "dns://" + name}},
		Title:     title, Fix: fix, Reachable: reach, Status: finding.StatusNew,
	}
}

// result wraps a built finding and the dials made into a nameResult.
func result(f finding.Finding, dials int) nameResult {
	if err := errOf(f); err != nil {
		return nameResult{err: err}
	}
	return nameResult{finding: f, set: true, dials: dials}
}

// errOf is non-nil when surfaceFinding returned a zero finding (an ID error,
// which cannot happen for the domain kind but is handled rather than ignored).
func errOf(f finding.Finding) error {
	if f.ID == "" {
		return errors.New("surface engine: a finding could not be built")
	}
	return nil
}

// normalName lowercases a host name and drops a trailing dot, so the same name
// written two ways is one asset.
func normalName(s string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
}
