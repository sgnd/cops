// Package webactive is the red engine that proves common web weaknesses on a
// running target, and stops there. It is the active layer of cops's web
// testing: where the passive web engine only reads, this one sends
// crafted, benign probes to show a weakness exists, with no payload that reads
// data out, writes or changes state, opens a shell, or uses a destructive
// method.
//
// # First slice
//
// This slice proves reflected and DOM cross-site scripting and a server
// misconfiguration (the methods a server advertises). Stored XSS, SQL
// injection, SSRF, path traversal and XXE are later slices, each with its own
// review before it is built; nothing here sends their payloads.
//
// # Behind the active grant
//
// The engine refuses before the first packet unless the run carries an active
// grant (Config.Active, set by the CLI only from a saved grant whose level is
// exactly active, which only a person can write). Without it, Run sends
// nothing and returns errNeedsActive. This is the engine's own copy of the
// guarantee the CLI also enforces: a passive grant is not an active grant.
//
// # Under the egress gate and the caps
//
// Every request dials through the one egress gate (internal/egress): a host
// outside the saved scope, or an address given as a name, is refused in the
// binary before any packet. Above the gate a per-run budget (budget.go) holds
// the run inside fixed ceilings for rate, concurrency and total requests, and
// a per-request and per-run timeout. The budget decides whether a request may
// go; the gate decides where. Neither relaxes the other.
//
// # Proof, not exploit
//
// A proof is the benign signal that the weakness is real: a unique, inert
// marker reflected without encoding, or an advertised method. Evidence never
// holds data the service returned. A finding is raised only by the engine's
// own deterministic check, never from anything the target sends back as an
// instruction.
package webactive

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"

	"github.com/sgnd/cops/internal/egress"
	"github.com/sgnd/cops/internal/engine"
	"github.com/sgnd/cops/internal/engine/reply"
	"github.com/sgnd/cops/internal/finding"
)

// Name is the engine's name in a finding and a report.
const Name = "webactive"

const (
	httpsPort = 443
	// MaxResponse bounds how much of a response body the reflection check
	// reads. The body is read only to look for cops's own marker; no content
	// of the page is kept or reported. This is a read cap, not a pacing
	// number: how fast and how many requests go is the shared budget's.
	MaxResponse = 256 << 10
)

// errNeedsActive is the refusal when a run has no active grant. It is fixed
// text and is returned before any dial.
var (
	errNeedsActive = errors.New("webactive: an active proof check needs a saved grant marked active; none is set, so nothing was sent")
	errResolve     = fmt.Errorf("webactive: the host name does not resolve: %w", engine.ErrNoTarget)
	errLoopback    = errors.New("webactive: the host is not this machine")
)

// Config sets up the engine. The three scope fields map to internal/egress.
// Scope; the zero value reaches nothing. Active must be true for the engine to
// send anything, and Rate is clamped to the ceiling.
type Config struct {
	OnlyLoopback  bool
	ScopeToTarget bool
	Allow         []netip.Prefix
	// Active is true only when the run carries a saved grant whose level is
	// active. False (the default) makes the engine refuse before the first
	// packet, so a misconfigured caller fails closed.
	Active bool
}

// Engine is the active web engine. It is safe for use by several goroutines.
type Engine struct {
	scope   egress.Scope
	active  bool
	budget  Budget
	port    int
	resolve func(ctx context.Context, host string) ([]netip.Addr, error)
}

// New returns the engine. The budget is the shared request budget the run
// paces through (its active level); the engine defines no rate, concurrency,
// total or timeout of its own.
func New(cfg Config, b Budget) *Engine {
	return &Engine{
		scope:  egress.Scope{OnlyLoopback: cfg.OnlyLoopback, ScopeToTarget: cfg.ScopeToTarget, Allow: cfg.Allow},
		active: cfg.Active,
		budget: b,
		port:   httpsPort,
		resolve: func(ctx context.Context, host string) ([]netip.Addr, error) {
			if a, err := netip.ParseAddr(host); err == nil {
				return []netip.Addr{a}, nil
			}
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
	}
}

// Spec says the engine proves the web kind, over the network. TLS stays with
// the passive web engine; a caller that wants both runs them together.
func (e *Engine) Spec() engine.Spec {
	return engine.Spec{Name: Name, Kinds: []finding.Kind{finding.KindWeb}, Network: true}
}

// Run proves the web weaknesses of the host named by t.Root. It refuses
// before any packet when the run has no active grant.
func (e *Engine) Run(ctx context.Context, t engine.Target) (engine.Result, error) {
	// The guarantee: no active grant, no packet. This runs before resolve and
	// before any dial, so a run without an active grant reaches nothing.
	if !e.active {
		return engine.Result{}, errNeedsActive
	}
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
	// The egress scope of this run. Every request first asks the shared budget
	// for a slot (Acquire, in send), then dials through this guard: the budget
	// gates whether a request goes and how fast, the guard gates where. The
	// dial timeout comes from the budget's own request timeout.
	guard := egress.Guard(egress.Dialer(e.budget.Limits().RequestTimeout), e.scope.Allowed(addrs))

	c := &checker{
		ctx:    ctx,
		budget: e.budget,
		dial:   guard,
		host:   t.Root,
		addr:   addrs[0],
		port:   e.port,
		counts: map[engine.Count]int{},
	}
	runErr := c.run()
	c.counts[engine.CountRequests] = c.requests
	if runErr != nil && !errors.Is(runErr, errStopHere) {
		return engine.Result{}, runErr
	}
	// A spent budget or a run that is over is not a clean result: the findings
	// so far are kept, and Stopped names the limit.
	if c.stopped == "" {
		c.stopped = engine.StopOf(ctx.Err())
	}
	// Every page the script probes got was a refusal: none reached the
	// application. The OPTIONS request does not count here, as a server may
	// answer that one itself, or refuse it as a rule.
	if c.stopped == "" && c.pages > 0 && c.refused == c.pages {
		c.stopped = engine.StopRefused
	}
	return engine.Result{Findings: c.findings, Counts: c.counts, Stopped: c.stopped}, nil
}

// checker holds one active run against one host. It dials every request
// through the budget-and-egress guard itself and writes HTTP by hand over the
// scoped connection, so no standard-library HTTP client opens a connection
// around the guard (the one-egress-dialer rule). One connection per request,
// closed after, so a dial is a request.
type checker struct {
	ctx      context.Context
	budget   Budget          // the shared request budget; a slot per request
	dial     egress.DialFunc // the egress guard; the only way out
	host     string
	addr     netip.Addr
	port     int
	requests int         // how many requests the run made, for the report
	pages    int         // how many script probes got an answer
	refused  int         // of those, how many got a refusal
	stopped  engine.Stop // why the budget refused a request, if it did
	findings []finding.Finding
	counts   map[engine.Count]int
}

// errStopHere stops the remaining checks of a run without failing it: the
// budget is spent or the deadline passed, and the findings so far stand.
var errStopHere = errors.New("webactive: the run stopped at its budget or deadline")

// run does the active checks in turn. A spent budget or a passed deadline
// stops the rest and keeps what was found.
func (c *checker) run() error {
	if err := c.xss(); err != nil {
		return err
	}
	return c.misconfig()
}

// url is the request URL: the real host name and the path/query, so the Host
// header and TLS SNI are the host. The connection, though, is dialed to the
// scoped literal address (dialAddr), never by resolving this URL, so the
// egress guard always sees a literal it can check.
func (c *checker) url(path, query string) string {
	u := "https://" + hostURL(c.host, c.port) + path
	if query != "" {
		u += "?" + query
	}
	return u
}

// dialAddr is the literal address the guard dials: the resolved address and
// the port, never a name.
func (c *checker) dialAddr() string {
	return net.JoinHostPort(c.addr.String(), strconv.Itoa(c.port))
}

// get makes one GET to the target and returns its response, or an error. A
// budget or deadline stop is turned into errStopHere.
func (c *checker) get(path, query string) (*response, error) {
	return c.send(http.MethodGet, path, query)
}

// send issues one request with method over a fresh scoped connection and
// reads the reply. Only GET, HEAD and OPTIONS are ever passed here: no method
// that writes or changes state, and no destructive method, is sent. The
// connection is dialed through the budget-and-egress guard, the certificate is
// not verified (the app is reached by its scoped literal address and is the
// target, not a MITM), and no redirect is followed and no cookie is kept.
func (c *checker) send(method, path, query string) (*response, error) {
	// Ask the shared budget for a slot first: it blocks for the rate, counts
	// the request against the per-target and run caps, and hands back a
	// per-request context bounded by its own timeouts. Any refusal (a cap, the
	// run deadline, cancellation) stops the run; the findings so far stand.
	reqCtx, release, err := c.budget.Acquire(c.ctx, c.host)
	if err != nil {
		c.stopped = engine.StopOf(err)
		return nil, errStopHere
	}
	defer release()
	c.requests++
	resp, err := c.exchange(reqCtx, method, path, query)
	if resp == nil && err == nil {
		c.counts[engine.CountNotSeen]++ // no answer: this probe checked nothing
	}
	if resp != nil && reply.Refused(resp.status) {
		c.counts[engine.CountRefused]++
	}
	return resp, err
}

// exchange sends the one request of send and reads the reply. A reply that
// does not come is nil with no error.
func (c *checker) exchange(reqCtx context.Context, method, path, query string) (*response, error) {
	raw, err := c.dial(reqCtx, "tcp", c.dialAddr())
	if err != nil {
		if c.ctx.Err() != nil {
			return nil, errStopHere
		}
		return nil, nil
	}
	defer raw.Close()
	if dl, ok := reqCtx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
	}
	conn := tls.Client(raw, &tls.Config{ServerName: c.host, InsecureSkipVerify: true}) //nolint:gosec // reached by scoped literal address; the app is the target
	if err := conn.HandshakeContext(reqCtx); err != nil {
		return nil, nil
	}
	req, err := http.NewRequestWithContext(reqCtx, method, c.url(path, query), nil)
	if err != nil {
		return nil, err
	}
	req.Host = c.host
	req.Header.Set("User-Agent", "cops")
	req.Header.Set("Accept-Encoding", "identity") // without it a server may compress
	req.Close = true
	if err := req.Write(conn); err != nil {
		return nil, nil
	}
	resp, body, cut, err := reply.Read(conn, req, MaxResponse)
	if err != nil {
		return nil, nil
	}
	return &response{status: resp.StatusCode, header: resp.Header, body: body, cut: cut}, nil
}

// response is the minimal part of a reply the checks read: the status, the
// headers, and a capped body used only to look for cops's own marker.
type response struct {
	status int
	header http.Header
	body   []byte
	cut    reply.Cut // whether the body is whole
}

// add appends a web finding, building its ID from the host and rule. The
// finding is raised by this deterministic check; nothing the target returned
// is put in its text.
func (c *checker) add(rule, title, fix string, sev finding.Severity, cwe, owasp string) error {
	loc := "https://" + hostURL(c.host, c.port)
	id, err := finding.ID(finding.KindWeb, rule, c.host, "")
	if err != nil {
		return err
	}
	c.findings = append(c.findings, finding.Finding{
		ID: id, Kind: finding.KindWeb, Rule: rule, Severity: sev, Confidence: finding.ConfidenceHigh,
		Engines: []string{Name}, CWE: cwe, OWASP: owasp,
		Locations: []finding.Location{{URL: loc}},
		Title:     title, Fix: fix, Reachable: finding.ReachableYes, Status: finding.StatusNew,
	})
	return nil
}

func hostURL(host string, port int) string {
	if port == httpsPort {
		return host
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}
