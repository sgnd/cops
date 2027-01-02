package template

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sgnd/cops/internal/egress"
	"github.com/sgnd/cops/internal/engine"
	"github.com/sgnd/cops/internal/engine/reply"
	"github.com/sgnd/cops/internal/engine/weburl"
	"github.com/sgnd/cops/internal/finding"
	"github.com/sgnd/cops/internal/ratebudget"
)

// Name is the engine's name in a finding and a report.
const Name = "template"

const (
	dialTimeout = 5 * time.Second
	httpsPort   = 443
	dnsPort     = 53
)

// MaxResponse is how much of a response is read, with its headers. The rest is
// not judged, and Count "cut" says so when nothing was found before it.
const MaxResponse = 1 << 20

// acquirer is the slice of ratebudget.Budget this engine uses: one slot per
// outbound request, from the one shared budget. The engine never paces or
// counts its own requests (internal/ratebudget.TestOnlyRateBudgetPaces proves
// it); it asks the budget before every request and releases the slot after.
type acquirer interface {
	Acquire(ctx context.Context, target string) (context.Context, func(), error)
}

// newTemplateBudget builds the shared budget at the template level, lowering
// the rate to userRate when a person passed --rate (it may only slow a run).
func newTemplateBudget(userRate float64) (acquirer, error) {
	return ratebudget.NewWithRate(ratebudget.Template, userRate)
}

var (
	errResolve  = fmt.Errorf("template engine: the host name does not resolve: %w", engine.ErrNoTarget)
	errLoopback = errors.New("template engine: the host is not this machine")
)

// Config sets the engine up: the templates to run, the egress scope to keep
// to, whether a person is present (scripted templates need one), whether the
// caller is an agent (an agent never runs a scripted template), the verifier
// for a scripted template's signature, and a person's --rate (which may only
// lower the shared budget's rate). The zero scope reaches nothing, so a caller
// that forgets to set one fails closed; how fast and how much a run sends is
// the shared budget's to decide (internal/ratebudget), never this engine's.
type Config struct {
	Templates []*Template

	OnlyLoopback  bool
	ScopeToTarget bool
	Allow         []netip.Prefix

	Person bool                 // a person is at the terminal
	Agent  bool                 // the caller is an agent; a scripted template is always refused
	Verify func(*Template) bool // verifies a scripted template's signature; nil refuses every scripted template

	Rate float64 // a person's --rate; 0 uses the level ceiling, and it may only lower the rate
}

// Engine runs templates against one host at a time. It is safe for use by
// several goroutines at once; each Run acquires its slots from a fresh budget.
type Engine struct {
	templates []*Template
	scope     egress.Scope
	person    bool
	agent     bool
	verify    func(*Template) bool
	rate      float64
	newBudget func(userRate float64) (acquirer, error)

	port    int
	dnsPort int
	scheme  string
	dial    egress.DialFunc
	resolve func(ctx context.Context, host string) ([]netip.Addr, error)
}

// New returns the engine.
func New(cfg Config) *Engine {
	return &Engine{
		templates: cfg.Templates,
		scope:     egress.Scope{OnlyLoopback: cfg.OnlyLoopback, ScopeToTarget: cfg.ScopeToTarget, Allow: cfg.Allow},
		person:    cfg.Person,
		agent:     cfg.Agent,
		verify:    cfg.Verify,
		rate:      cfg.Rate,
		newBudget: newTemplateBudget,
		port:      httpsPort,
		dnsPort:   dnsPort,
		scheme:    "https",
		dial:      egress.Dialer(dialTimeout),
		resolve:   resolve,
	}
}

// Spec says the engine covers the kinds its templates check, over the
// network, so it is not named under a kind it does nothing for. With no
// template it names every kind it can check.
func (e *Engine) Spec() engine.Spec {
	all := []finding.Kind{finding.KindWeb, finding.KindTLS, finding.KindService}
	var ks []finding.Kind
	for _, k := range all {
		if slices.ContainsFunc(e.templates, func(t *Template) bool { return slices.Contains(t.Kinds(), k) }) {
			ks = append(ks, k)
		}
	}
	if len(ks) == 0 {
		ks = all
	}
	return engine.Spec{Name: Name, Kinds: ks, Network: true}
}

func resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a}, nil
	}
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// Run runs the templates against the host named by t.Root, and of each only
// the requests of a kind in t.Kinds. A run that stops at a limit keeps its
// findings and names the limit in Result.Stopped.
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
	b, err := e.newBudget(e.rate)
	if err != nil {
		return engine.Result{}, err
	}
	r := &run{
		ctx:     ctx,
		guard:   egress.Guard(e.dial, e.scope.Allowed(addrs)),
		host:    t.Root,
		kinds:   t.Kinds,
		addr:    addrs[0],
		port:    e.port,
		dnsPort: e.dnsPort,
		scheme:  e.scheme,
		eng:     e,
		budget:  b,
		found:   map[string]*finding.Finding{},
		counts:  map[engine.Count]int{},
	}
	for _, tmpl := range e.templates {
		if err := r.runTemplate(tmpl); err != nil {
			return engine.Result{}, err
		}
		if r.stopped != "" || ctx.Err() != nil {
			break
		}
	}
	if r.stopped == "" {
		r.stopped = engine.StopOf(ctx.Err()) // the last request may have been cut short
	}
	// Every page was a refusal that answered no template: none saw the
	// application. With 403 pages that may be answers, the report decides.
	forbidden := false
	if r.stopped == "" && r.pages > 0 && r.blocked+r.forbidden == r.pages {
		if forbidden = r.forbidden > 0; !forbidden {
			r.stopped = engine.StopRefused
		}
	}
	return engine.Result{Findings: r.findings(), Counts: r.counts, Stopped: r.stopped, Forbidden: forbidden}, nil
}

// run holds one Run against one host. The shared budget (internal/ratebudget)
// bounds how fast and how much it sends; the run never paces itself.
type run struct {
	ctx     context.Context
	guard   egress.DialFunc
	host    string
	kinds   []finding.Kind // the kinds asked for: a request of another kind is not sent
	addr    netip.Addr
	port    int
	dnsPort int
	scheme  string
	eng     *Engine
	budget  acquirer
	pages   int // how many http requests got an answer
	blocked int // of those, how many got a refusal that is no answer to the template
	// forbidden is how many got a 403 that is an answer only when the
	// application was seen elsewhere in the run.
	forbidden int
	stopped   engine.Stop // why the budget refused a request: no more requests this run
	found     map[string]*finding.Finding
	counts    map[engine.Count]int
}

func (r *run) findings() []finding.Finding {
	out := make([]finding.Finding, 0, len(r.found))
	for _, f := range r.found {
		out = append(out, *f)
	}
	return out
}

// runTemplate runs one template's protocols. A scripted template is refused
// unless a person is present and its signature verifies; an agent never runs
// one. A refused template is counted, never run. A protocol whose kind was not
// asked for (--only, --skip) sends nothing.
func (r *run) runTemplate(t *Template) error {
	if t.Scripted {
		if !r.scriptedAllowed(t) {
			r.counts[engine.CountUnsupported]++
			return nil
		}
	}
	v := baseVars(r.scheme, r.host, r.port)
	if slices.Contains(r.kinds, finding.KindWeb) {
		for i := range t.HTTP {
			if err := r.runHTTP(t, &t.HTTP[i], v); err != nil {
				return err
			}
		}
	}
	if slices.Contains(r.kinds, finding.KindService) {
		for i := range t.TCP {
			if err := r.runTCP(t, &t.TCP[i], v); err != nil {
				return err
			}
		}
	}
	if slices.Contains(r.kinds, finding.KindTLS) {
		for i := range t.SSL {
			if err := r.runSSL(t, &t.SSL[i], v); err != nil {
				return err
			}
		}
	}
	if slices.Contains(r.kinds, finding.KindService) {
		for i := range t.DNS {
			if err := r.runDNS(t, &t.DNS[i], v); err != nil {
				return err
			}
		}
	}
	return nil
}

// scriptedAllowed reports whether a scripted or browser template may run: a
// person must be present, the caller must not be an agent, and the signature
// must verify. With no verifier, none runs, so the engine fails closed.
func (r *run) scriptedAllowed(t *Template) bool {
	return r.eng.person && !r.eng.agent && r.eng.verify != nil && r.eng.verify(t)
}

// acquire asks the shared budget for one request slot to the target. ok is
// false when the budget refuses (a per-target or run-wide cap, the run
// deadline, or a run that is over): the run then stops making requests. The caller must call release
// when the request finishes.
func (r *run) acquire() (context.Context, func(), bool) {
	reqCtx, release, err := r.budget.Acquire(r.ctx, r.host)
	if err != nil {
		r.stopped = engine.StopOf(err)
		return nil, nil, false
	}
	return reqCtx, release, true
}

// runHTTP sends each path of an http request and records a finding when the
// matchers hold.
func (r *run) runHTTP(t *Template, req *HTTPRequest, v vars) error {
	for _, raw := range req.Paths {
		if r.stopped != "" || r.ctx.Err() != nil {
			return nil
		}
		urlStr, ok := interpolate(raw, v)
		if !ok {
			r.counts[engine.CountUnsupported]++
			continue
		}
		path, host, ok := requestPath(urlStr, r.host, r.scheme, r.port)
		if !ok {
			// A path that aims at another host is never sent: the engine dials
			// only the one granted address.
			r.counts[engine.CountUnsupported]++
			continue
		}
		reqCtx, release, ok := r.acquire()
		if !ok {
			return nil
		}
		resp, reached := r.sendHTTP(reqCtx, req, path, host, v)
		release()
		r.counts[engine.CountRequests]++
		if !reached {
			r.counts[engine.CountNotSeen]++
			continue
		}
		r.pages++
		if reply.Refused(resp.Status) {
			r.counts[engine.CountRefused]++
		}
		said := judge(req.MatchersCondition, req.Matchers, resp)
		if reply.Refused(resp.Status) {
			answers := said == yes || answersStatus(req.Matchers, resp.Status)
			switch {
			case !answers:
				r.blocked++
			case resp.Status == http.StatusForbidden:
				r.forbidden++ // a filter in front of the site answers so too
			}
		}
		switch said {
		case unsure:
			// Nothing in the part that was read, and the rest was not, or
			// the body is compressed.
			switch resp.Cut {
			case reply.TooLong:
				r.counts[engine.CountCut]++
			case reply.Compressed:
				r.counts[engine.CountCompressed]++
				r.counts[engine.CountNotSeen]++
			default:
				r.counts[engine.CountNotSeen]++
			}
		case yes:
			r.record(t, finding.KindWeb, req.Matchers, req.Extractors, resp, r.scheme+"://"+weburl.HostPort(host, r.port)+path, path)
			if req.StopAtFirstMatch {
				return nil
			}
		}
	}
	return nil
}

// answersStatus reports whether a refusal with this status is an answer to a
// request with these matchers. One that reads the status asks whether a door is
// open, and 401 or 403 says that it is closed. A 429 or a 5xx says neither.
func answersStatus(ms []Matcher, status int) bool {
	return (status == http.StatusUnauthorized || status == http.StatusForbidden) &&
		slices.ContainsFunc(ms, func(m Matcher) bool { return m.Type == "status" })
}

// sendHTTP opens one guarded TLS connection to the resolved address, sends
// one request and reads the response, bounded. The certificate is not
// trusted here: this is an outside check reading what the server returns, not
// a trust decision. A redirect is read for its headers and never followed.
func (r *run) sendHTTP(ctx context.Context, req *HTTPRequest, path, host string, v vars) (response, bool) {
	// Defence in depth: parse already refuses a state-changing method
	// (ErrDisallowedMethod), but never open a connection for one that slips
	// through. A template reads; it never writes.
	if !httpMethodAllowed(req.Method) {
		return response{}, false
	}
	raw, err := r.guard(ctx, "tcp", net.JoinHostPort(r.addr.String(), strconv.Itoa(r.port)))
	if err != nil {
		return response{}, false
	}
	defer raw.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
	}
	conn := tls.Client(raw, &tls.Config{ServerName: host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}) //nolint:gosec // outside check reads the response; it never trusts the certificate
	if err := conn.HandshakeContext(ctx); err != nil {
		return response{}, false
	}
	httpReq, err := http.NewRequestWithContext(ctx, req.Method, r.scheme+"://"+weburl.Host(host)+path, nil)
	if err != nil {
		return response{}, false
	}
	httpReq.Header.Set("User-Agent", "cops")
	httpReq.Header.Set("Accept-Encoding", "identity") // without it a server may compress
	for k, val := range req.Headers {
		if iv, ok := interpolate(val, v); ok {
			httpReq.Header.Set(k, iv)
		}
	}
	httpReq.Close = true
	if err := httpReq.Write(conn); err != nil {
		return response{}, false
	}
	resp, body, cut, err := reply.Read(conn, httpReq, MaxResponse)
	if err != nil {
		return response{}, false
	}
	var hdr strings.Builder
	_ = resp.Header.Write(&hdr)
	return response{Status: resp.StatusCode, Header: []byte(hdr.String()), Body: body, Cut: cut}, true
}

// runTCP sends the inputs of a tcp request over one guarded connection and
// matches the reply. It is one request, however many inputs it has.
func (r *run) runTCP(t *Template, req *NetRequest, v vars) error {
	if r.stopped != "" || r.ctx.Err() != nil {
		return nil
	}
	reqCtx, release, ok := r.acquire()
	if !ok {
		return nil
	}
	resp, reached := r.sendTCP(reqCtx, req, v)
	release()
	r.counts[engine.CountRequests]++
	if !reached {
		r.counts[engine.CountNotSeen]++
		return nil
	}
	if matches(req.MatchersCondition, req.Matchers, resp) {
		r.record(t, finding.KindService, req.Matchers, req.Extractors, resp, r.scheme+"://"+weburl.HostPort(r.host, r.port), "tcp")
	}
	return nil
}

// sendTCP dials the resolved address through the guard, writes the inputs and
// reads the reply, bounded.
func (r *run) sendTCP(ctx context.Context, req *NetRequest, v vars) (response, bool) {
	conn, err := r.guard(ctx, "tcp", net.JoinHostPort(r.addr.String(), strconv.Itoa(r.port)))
	if err != nil {
		return response{}, false
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	for _, in := range req.Inputs {
		payload := in
		if iv, ok := interpolate(in, v); ok {
			payload = iv
		}
		if _, err := conn.Write([]byte(payload)); err != nil {
			return response{}, false
		}
	}
	buf, _ := io.ReadAll(io.LimitReader(conn, MaxResponse))
	if len(buf) == 0 {
		return response{}, false
	}
	return response{Body: buf}, true
}

// runDNS asks for the names of a dns request, one after the other, and matches
// their replies together. Each question is a request of its own to the budget,
// as each path of an http request is. When a name got no reply, the body is
// Broken: a match stands, and without one the name counts as not seen.
func (r *run) runDNS(t *Template, req *NetRequest, v vars) error {
	resp := response{Cut: reply.Whole}
	silent := 0 // the questions with no reply
	for _, in := range req.Inputs {
		if r.stopped != "" || r.ctx.Err() != nil {
			resp.Cut = reply.Broken
			break
		}
		name, ok := interpolate(in, v)
		id := newDNSID()
		query := dnsQuery(id, name)
		if !ok || query == nil {
			r.counts[engine.CountUnsupported]++
			resp.Cut = reply.Broken
			continue
		}
		reqCtx, release, ok := r.acquire()
		if !ok {
			resp.Cut = reply.Broken
			break
		}
		msg, reached := r.sendDNS(reqCtx, id, query)
		release()
		r.counts[engine.CountRequests]++
		if !reached {
			silent++
			resp.Cut = reply.Broken
			continue
		}
		resp.Body = append(resp.Body, msg...)
	}
	said := unsure
	if len(resp.Body) > 0 {
		said = judge(req.MatchersCondition, req.Matchers, resp)
	}
	switch said {
	case unsure:
		r.counts[engine.CountNotSeen] += silent
	case yes:
		r.record(t, finding.KindService, req.Matchers, req.Extractors, resp, r.scheme+"://"+weburl.HostPort(r.host, r.port), "dns")
	}
	return nil
}

// sendDNS dials the resolved address over udp through the guard, sends one
// question and reads until its reply comes, or to the deadline. A datagram
// that is no reply to it counts for nothing.
func (r *run) sendDNS(ctx context.Context, id uint16, query []byte) ([]byte, bool) {
	conn, err := r.guard(ctx, "udp", net.JoinHostPort(r.addr.String(), strconv.Itoa(r.dnsPort)))
	if err != nil {
		return nil, false
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if _, err := conn.Write(query); err != nil {
		return nil, false
	}
	buf := make([]byte, maxDatagram) // a smaller one would cut a reply without a word
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, false
		}
		if got, ok := dnsReplyID(buf[:n]); ok && got == id {
			buf[0], buf[1] = 0, 0 // the ID is random: no matcher may hit it by chance
			return buf[:n], true
		}
	}
}

// runSSL does the TLS handshake through the guard and matches against the
// certificate and the negotiated parameters, written as text.
func (r *run) runSSL(t *Template, req *SSLRequest, v vars) error {
	if r.stopped != "" || r.ctx.Err() != nil {
		return nil
	}
	reqCtx, release, ok := r.acquire()
	if !ok {
		return nil
	}
	resp, reached := r.sendSSL(reqCtx)
	release()
	r.counts[engine.CountRequests]++
	if !reached {
		r.counts[engine.CountNotSeen]++
		return nil
	}
	if matches(req.MatchersCondition, req.Matchers, resp) {
		r.record(t, finding.KindTLS, req.Matchers, req.Extractors, resp, r.scheme+"://"+weburl.HostPort(r.host, r.port), "ssl")
	}
	return nil
}

func (r *run) sendSSL(ctx context.Context) (response, bool) {
	raw, err := r.guard(ctx, "tcp", net.JoinHostPort(r.addr.String(), strconv.Itoa(r.port)))
	if err != nil {
		return response{}, false
	}
	defer raw.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
	}
	conn := tls.Client(raw, &tls.Config{ServerName: r.host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}) //nolint:gosec // outside check reads the certificate; it never trusts it
	if err := conn.HandshakeContext(ctx); err != nil {
		return response{}, false
	}
	return response{Body: []byte(tlsStateText(conn.ConnectionState()))}, true
}

// tlsStateText renders the negotiated TLS parameters and the leaf certificate
// as text a template's matchers can read.
func tlsStateText(st tls.ConnectionState) string {
	var b strings.Builder
	fmt.Fprintf(&b, "version: %x\ncipher: %x\n", st.Version, st.CipherSuite)
	if len(st.PeerCertificates) > 0 {
		c := st.PeerCertificates[0]
		fmt.Fprintf(&b, "subject: %s\nissuer: %s\n", c.Subject, c.Issuer)
		for _, n := range c.DNSNames {
			fmt.Fprintf(&b, "dns: %s\n", n)
		}
		fmt.Fprintf(&b, "not_after: %s\n", c.NotAfter.UTC().Format(time.RFC3339))
	}
	return b.String()
}

// record builds, or merges into, the finding for a matched template. The
// extracted values that are shown reach the title, so a person sees what the
// template found; a template is data, so the title is the template's own
// name, never anything the engine ran.
func (r *run) record(t *Template, kind finding.Kind, ms []Matcher, exs []Extractor, resp response, locURL, locKey string) {
	shown, _ := extract(exs, resp)
	id, err := finding.ID(kind, t.ID, r.host, string(kind)+":"+locKey)
	if err != nil {
		return
	}
	if f, ok := r.found[id]; ok {
		f.Locations = append(f.Locations, finding.Location{URL: locURL})
		return
	}
	sev := finding.SeverityUnrated
	if s, err := finding.ParseSeverity(t.Info.Severity); err == nil {
		sev = s
	}
	title := t.Info.Name
	if title == "" {
		title = t.ID
	}
	if len(shown) > 0 {
		title += " [found: " + strings.Join(shown, ", ") + "]"
	}
	r.found[id] = &finding.Finding{
		ID: id, Kind: kind, Rule: t.ID, Severity: sev, Confidence: finding.ConfidenceMedium,
		Engines: []string{Name}, CVE: t.Info.CVE, CWE: t.Info.CWE, OWASP: t.Info.OWASP,
		Locations: []finding.Location{{URL: locURL}},
		Title:     title, Reachable: finding.ReachableYes, Status: finding.StatusNew,
	}
}

// requestPath reads the path and query of an interpolated URL, and the host
// it names, refusing a URL whose scheme, host or port is not the target's: the
// engine dials only the one granted address and port, so a template cannot aim
// it elsewhere. An IPv6 address may stand with or without its brackets, as
// {{BaseURL}} has them and {{Host}} does not.
func requestPath(urlStr, host, scheme string, port int) (path, named string, ok bool) {
	s := urlStr
	if i := strings.Index(s, "://"); i >= 0 {
		if !strings.EqualFold(s[:i], scheme) {
			return "", "", false
		}
		s = s[i+3:]
	} else {
		// A bare path (no scheme or host) is taken as-is against the target.
		if !strings.HasPrefix(urlStr, "/") {
			return "", "", false
		}
		return urlStr, host, true
	}
	slash := strings.IndexByte(s, '/')
	hostport := s
	path = "/"
	if slash >= 0 {
		hostport = s[:slash]
		path = s[slash:]
	}
	h := strings.TrimSuffix(hostport, ":"+strconv.Itoa(port))
	for _, own := range []string{host, weburl.Host(host)} {
		// The whole text first: an IPv6 address can end as the port does.
		if strings.EqualFold(hostport, own) || strings.EqualFold(h, own) {
			return path, host, true
		}
	}
	return "", "", false
}
