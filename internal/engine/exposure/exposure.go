// Package exposure is the first engine of the red team: it looks at a host
// from the outside and reports services that should not be reachable, above
// all those that answer without a login. It is written for cops.
//
// # What it sends
//
// It tries a short, fixed list of ports (see probes), each with one
// connection and one harmless request that only asks the service what it
// is. A port that gives no clear answer may speak TLS, so it may get a second
// connection with the same question over TLS; the certificate is not
// checked. It never sends a
// user name or a password, never reads data the service holds, never
// changes anything and never asks a second question to get further. The proof of "no login" is that the service answered a
// question it would have refused. Port 9100 (node_exporter) is left out on
// purpose: it is also the raw port of printers, which would print the
// question. A MySQL server counts a connection that ends after its greeting
// as a connection error, and may block a machine that makes very many.
// RabbitMQ writes a warning about the closed connection to its log.
//
// # What it reports
//
//   - SERVICE-no-login: the service answered without a login;
//   - SERVICE-reachable: the service is there and may ask for a login, but
//     a data store or an admin port has no business being reachable;
//   - unknown-service: the port is open and the answer is not one the
//     engine knows, or is none at all.
//
// A login is shown to be missing only for Docker, Redis, Kong, Prometheus,
// Kafka, Elasticsearch, MongoDB and the kubelet. All others are reported as
// reachable, also when they have no login: for etcd the proof would read
// keys, for MinIO it would need the name of a bucket, and a web console
// shows its sign-in page either way.
//
// The severity depends on the address:
//
//	                  no login   reachable
//	from the internet critical   high
//	a private address high       medium
//	this machine      medium     info
//
// Services that are often open on purpose or show a login page stop at
// medium: Grafana, Argo CD, Keycloak, SonarQube, MinIO and Prometheus, also
// Prometheus without a login. Portainer and the RabbitMQ page stop at high.
// The confidence is medium where another program could give the same answer:
// a Grafana health page and a kubelet that only says "Unauthorized".
//
// # What it does not see
//
// Only the listed ports over TCP, from where cops runs: a firewall may
// answer another network differently. A port that gives no answer at all is
// counted as no_answer. When no port of an address answers, a firewall that
// drops and a host that is down look the same: its ports are counted as
// not_seen, as is a port this machine has no way to, and a gate does not
// pass on that. A service that wants a client certificate is unknown, as is
// MongoDB before 3.6 and Keycloak before 17. A console behind a web server
// on port 443 is not looked for. An open kubelet that reports itself as not
// healthy is unknown, and so is a Grafana that hides its version.
//
// The caller decides whether the host may be touched. This package only
// keeps to the host it is given.
package exposure

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/sgnd/cops/internal/engine"
	"github.com/sgnd/cops/internal/finding"
)

// Name is the engine's name in a finding and a report.
const Name = "exposure"

const (
	dialTimeout  = 3 * time.Second
	probeTimeout = 5 * time.Second // the request and its answer
	maxAddresses = 8               // addresses of one name that are looked at
)

// The scan's errors. They are fixed text: no host, no answer.
var (
	errResolve  = fmt.Errorf("exposure engine: the host name does not resolve: %w", engine.ErrNoTarget)
	errLoopback = errors.New("exposure engine: the host is not this machine")
	// errOutOfScope stops a connection to an address the run's egress scope
	// does not allow. It is returned before any packet leaves, so a bug or a
	// redirect cannot reach a host the person did not permit.
	errOutOfScope = errors.New("exposure engine: the address is outside the allowed egress scope")
)

// loopbackPrefixes is the egress scope of a run against this machine.
var loopbackPrefixes = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("::1/128"),
}

// Config is how the engine is set up. It also fixes the egress scope: the
// addresses a run may reach. The default is no scope, which reaches nothing,
// so a caller that forgets to set one fails closed.
type Config struct {
	// OnlyLoopback refuses a host with any address that is not this
	// machine's own loopback address, whatever its name says, and scopes
	// egress to the loopback ranges.
	OnlyLoopback bool
	// ScopeToTarget scopes egress to exactly the addresses the target
	// resolves to for this run: a probe may reach those and nothing else.
	// It is for a one-off run a person confirmed at the terminal.
	ScopeToTarget bool
	// Allow is the egress scope of a saved, scoped permission: the addresses
	// and ranges a check may reach. A resolved address outside it is not
	// probed, and no request is made to it.
	Allow []netip.Prefix
}

// Engine is the exposure engine. It is safe for use by several goroutines
// at once.
type Engine struct {
	onlyLoopback  bool
	scopeToTarget bool
	allow         []netip.Prefix
	probes        []probe
	dial          dialFunc
	resolve       func(ctx context.Context, host string) ([]netip.Addr, error)
}

// New returns the engine.
func New(cfg Config) *Engine {
	return &Engine{
		onlyLoopback:  cfg.OnlyLoopback,
		scopeToTarget: cfg.ScopeToTarget,
		allow:         cfg.Allow,
		probes:        probes,
		dial:          dial,
		resolve:       resolve,
	}
}

// Ports are the ports the engine tries, in order.
func Ports() []int {
	ps := make([]int, len(probes))
	for i, p := range probes {
		ps[i] = p.port
	}
	return ps
}

// Spec says the engine checks the service kind, over the network.
func (e *Engine) Spec() engine.Spec {
	return engine.Spec{Name: Name, Kinds: []finding.Kind{finding.KindService}, Network: true}
}

type dialFunc func(ctx context.Context, network, address string) (net.Conn, error)

func dial(ctx context.Context, network, address string) (net.Conn, error) {
	d := net.Dialer{Timeout: dialTimeout}
	return d.DialContext(ctx, network, address)
}

// runAllow is the egress scope of one run. A run against this machine reaches
// the loopback ranges; a one-off run reaches exactly the target's resolved
// addresses; a saved permission reaches its own scope. Nothing configured
// reaches nothing.
func (e *Engine) runAllow(addrs []netip.Addr) []netip.Prefix {
	switch {
	case e.onlyLoopback:
		return loopbackPrefixes
	case e.scopeToTarget:
		ps := make([]netip.Prefix, 0, len(addrs))
		for _, a := range addrs {
			a = a.Unmap()
			ps = append(ps, netip.PrefixFrom(a, a.BitLen()))
		}
		return ps
	default:
		return e.allow
	}
}

// guardedDial wraps base so a connection is made only to an address inside
// allow. It is the egress allow list enforced in the binary: the check runs
// before any packet leaves, and an address outside the scope is refused
// without a dial, so a template, a redirect or a bug cannot reach it.
func guardedDial(base dialFunc, allow []netip.Prefix) dialFunc {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return nil, errOutOfScope
		}
		a, err := netip.ParseAddr(host)
		if err != nil {
			return nil, errOutOfScope // a probe dials a literal address; a name is not one
		}
		a = a.Unmap()
		for _, p := range allow {
			if p.Contains(a) {
				return base(ctx, network, address)
			}
		}
		return nil, errOutOfScope
	}
}

func resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a}, nil
	}
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// Run looks at the host named by t.Root.
func (e *Engine) Run(ctx context.Context, t engine.Target) (engine.Result, error) {
	addrs, err := e.resolve(ctx, t.Root)
	if err != nil || len(addrs) == 0 {
		return engine.Result{}, errResolve
	}
	for i, a := range addrs {
		addrs[i] = a.Unmap()
		if e.onlyLoopback && !addrs[i].IsLoopback() {
			return engine.Result{}, errLoopback
		}
	}
	counts := map[engine.Count]int{}
	if n := len(addrs) - maxAddresses; n > 0 {
		counts[engine.CountCapped] = n
		addrs = addrs[:maxAddresses]
	}
	// The egress scope of this run. Every dial goes through the guard, so a
	// probe can reach only an address the scope allows, whatever address it
	// was handed.
	gdial := guardedDial(e.dial, e.runAllow(addrs))
	var fs []finding.Finding
	for _, a := range addrs {
		silentHere := 0
		for _, p := range e.probes {
			if err := ctx.Err(); err != nil {
				return engine.Result{}, err
			}
			s, svc, dials := p.look(ctx, gdial, t.Root, a)
			counts[engine.CountRequests] += dials
			if err := ctx.Err(); err != nil {
				return engine.Result{}, err // cut short, so "closed" may be untrue
			}
			switch s {
			case silent:
				counts[engine.CountNoAnswer]++
				silentHere++
			case noRoute:
				counts[engine.CountNotSeen]++
			}
			f, ok, err := judge(svc, p.port, a, s)
			if err != nil {
				return engine.Result{}, err
			}
			if ok {
				fs = append(fs, f)
			}
		}
		if silentHere == len(e.probes) {
			counts[engine.CountNotSeen] += silentHere
		}
	}
	return engine.Result{Findings: fs, Counts: counts}, nil
}

// judge makes the finding for what a probe saw at an address, if there is
// one. Its text is fixed: nothing the service sent is in it.
func judge(svc service, port int, a netip.Addr, s state) (finding.Finding, bool, error) {
	var rule, title, fix string
	var sev finding.Severity
	conf := finding.ConfidenceHigh
	n := nearness(a)
	switch s {
	case noLogin:
		rule, title = svc.name+"-no-login", svc.title+" answers without a login"
		fix = "close the port to everyone who does not need it, then turn on the login of the service; treat it as already visited and check it for changes"
		sev = [...]finding.Severity{finding.SeverityMedium, finding.SeverityHigh, finding.SeverityCritical}[n]
		sev = min(sev, svc.most)
	case reachable:
		rule, title = svc.name+"-reachable", svc.title+" can be reached"
		fix = "let only the machines that use it reach the port, with a firewall rule or a private network"
		sev = [...]finding.Severity{finding.SeverityInfo, finding.SeverityMedium, finding.SeverityHigh}[n]
		sev = min(sev, svc.most)
	case unknown:
		rule, title = "unknown-service", "an open port did not answer as a service cops knows"
		fix = "find out what listens on the port and close it if nobody needs it"
		sev, conf = finding.SeverityInfo, finding.ConfidenceLow
	default:
		return finding.Finding{}, false, nil
	}
	if svc.guess && s != unknown {
		conf = finding.ConfidenceMedium
	}
	where := net.JoinHostPort(a.String(), strconv.Itoa(port))
	id, err := finding.ID(finding.KindService, rule, where, "")
	if err != nil {
		return finding.Finding{}, false, err
	}
	return finding.Finding{
		ID: id, Kind: finding.KindService, Rule: rule, Severity: sev, Confidence: conf,
		Engines: []string{Name}, CWE: cweOf(s), Locations: []finding.Location{{URL: "tcp://" + where}},
		Title: title, Fix: fix, Reachable: finding.ReachableYes, Status: finding.StatusNew,
	}, true, nil
}

func cweOf(s state) string {
	switch s {
	case noLogin:
		return "CWE-306" // missing authentication for a critical function
	case reachable:
		return "CWE-668" // exposure of a resource to the wrong sphere
	}
	return ""
}

// Where an address is, seen from this machine.
const (
	here     = iota // loopback
	private         // a private, link-local or carrier-grade NAT range
	internet        // everything else
)

var sharedRange = netip.MustParsePrefix("100.64.0.0/10")

func nearness(a netip.Addr) int {
	switch {
	case a.IsLoopback():
		return here
	case a.IsPrivate(), a.IsLinkLocalUnicast(), sharedRange.Contains(a):
		return private
	}
	return internet
}
