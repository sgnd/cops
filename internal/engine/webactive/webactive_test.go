package webactive

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sgnd/cops/internal/egress"
	"github.com/sgnd/cops/internal/engine"
	"github.com/sgnd/cops/internal/finding"
	"github.com/sgnd/cops/internal/ratebudget"
)

// testBudget is a stand-in for the shared request budget (internal/ratebudget):
// it holds its own small numbers so the engine can be tested with a tiny cap.
// The engine itself defines none; it takes whatever the budget hands it. Its
// Acquire has the same signature as *ratebudget.Budget's.
// As the real one does, it ends the context of a request when its slot is given
// back.
type testBudget struct {
	max      int
	count    atomic.Int64 // how often it was asked
	released atomic.Int64 // how many slots were given back
}

var errTestSpent = errors.New("test budget spent")

func newTestBudget(max int) *testBudget { return &testBudget{max: max} }

func (b *testBudget) Acquire(ctx context.Context, _ string) (context.Context, func(), error) {
	if int(b.count.Add(1)) > b.max {
		return nil, func() {}, errTestSpent
	}
	ctx, cancel := context.WithTimeout(ctx, b.Limits().RequestTimeout)
	return ctx, func() { cancel(); b.released.Add(1) }, nil
}

func (b *testBudget) Limits() ratebudget.Limits {
	return ratebudget.Limits{
		Rate: 5, Concurrency: 4, PerTarget: b.max, RunTotal: b.max,
		RequestTimeout: 5 * time.Second, RunWallClock: time.Minute,
	}
}

// --- the no-grant guarantee: refuse before the first packet ---

// An active run with no active-level grant sends nothing: the engine refuses
// before it resolves or dials, and the dialer is handed zero connections.
func TestNoActiveGrantSendsNothing(t *testing.T) {
	var dials atomic.Int64
	e := New(Config{OnlyLoopback: true, Active: false}, newTestBudget(100))
	e.resolve = countingResolve(t, &dials) // would count any dial attempt
	res, err := e.Run(context.Background(), engine.Target{Root: "127.0.0.1", Kinds: webKind})
	if err != errNeedsActive {
		t.Fatalf("a run without an active grant: err = %v, want errNeedsActive", err)
	}
	if len(res.Findings) != 0 {
		t.Errorf("findings without an active grant: %v", res.Findings)
	}
	if n := dials.Load(); n != 0 {
		t.Errorf("the engine resolved/dialed %d times without an active grant; it must send nothing", n)
	}
}

// countingResolve counts each call and then fails, so any attempt to reach the
// target past the no-grant guard is seen.
func countingResolve(t *testing.T, n *atomic.Int64) func(context.Context, string) ([]netip.Addr, error) {
	return func(context.Context, string) ([]netip.Addr, error) {
		n.Add(1)
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
}

// --- the egress gate still bounds an active run ---

// An active run against a host outside the saved scope never reaches it: the
// egress guard refuses the dial, so the server accepts zero connections.
func TestActiveRunRefusesUngrantedHost(t *testing.T) {
	srv, port, accepted := tlsServer(t, reflectHandler)
	defer srv.Close()
	// The scope allows a documentation range, not loopback, so 127.0.0.1 is out.
	e := newEngine(t, Config{Allow: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}, Active: true}, newTestBudget(100), port)
	res, err := e.Run(context.Background(), engine.Target{Root: "127.0.0.1", Kinds: webKind})
	if len(res.Findings) != 0 {
		t.Errorf("findings against an ungranted host: %v", res.Findings)
	}
	// One connection that fails does not end the run: each probe is tried, and
	// counted as not seen.
	if want := len(probeParams) + 1; err != nil || res.Stopped != "" || res.Counts[engine.CountRequests] != want || res.Counts[engine.CountNotSeen] != want {
		t.Errorf("counts %v, stopped %q, %v; want %d requests, all not_seen", res.Counts, res.Stopped, err, want)
	}
	if n := accepted.Load(); n != 0 {
		t.Errorf("the ungranted host was reached %d times", n)
	}
}

// --- reflected XSS is proven against a known reflection ---

// A page that reflects the request parameter verbatim is proven as reflected
// XSS; a page that encodes it is not.
func TestReflectedXSSProven(t *testing.T) {
	srv, port, _ := tlsServer(t, reflectHandler)
	defer srv.Close()
	b := newTestBudget(100)
	e := newEngine(t, Config{OnlyLoopback: true, Active: true}, b, port)
	res, err := e.Run(context.Background(), engine.Target{Root: "127.0.0.1", Kinds: webKind})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !has(res, "web-xss-reflected") {
		t.Fatalf("a reflecting page was not proven as reflected XSS: %v", rules(res))
	}
	if asked, released := b.count.Load(), b.released.Load(); asked != int64(len(probeParams)+1) || released != asked {
		t.Errorf("%d slots taken and %d given back, want %d of each", asked, released, len(probeParams)+1)
	}
	id, err := finding.ID(finding.KindWeb, "web-xss-reflected", "127.0.0.1", "")
	if err != nil {
		t.Fatal(err)
	}
	if f := res.Findings[0]; f.ID != id || len(f.Locations) != 1 || f.Locations[0].URL != "https://127.0.0.1:"+strconv.Itoa(port) {
		t.Errorf("finding %s at %+v, want %s at the host and port", f.ID, f.Locations, id)
	}
	for _, f := range res.Findings {
		if f.Kind != finding.KindWeb || f.Confidence != finding.ConfidenceHigh || f.CWE == "" || f.OWASP == "" ||
			len(f.Engines) != 1 || f.Engines[0] != Name || f.Status != finding.StatusNew {
			t.Errorf("finding is not well formed: %+v", f)
		}
	}
}

// A page that HTML-encodes the parameter is safe: the marker comes back
// encoded, so there is no finding.
func TestEncodedReflectionIsNotAFinding(t *testing.T) {
	srv, port, _ := tlsServer(t, encodeHandler)
	defer srv.Close()
	e := newEngine(t, Config{OnlyLoopback: true, Active: true}, newTestBudget(100), port)
	res, err := e.Run(context.Background(), engine.Target{Root: "127.0.0.1", Kinds: webKind})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if has(res, "web-xss-reflected") || has(res, "web-xss-dom") {
		t.Errorf("an encoded reflection was wrongly flagged: %v", rules(res))
	}
}

// A page that reflects the parameter inside a <script> block is proven as a
// DOM/script-sink XSS.
func TestDOMXSSProven(t *testing.T) {
	srv, port, _ := tlsServer(t, scriptReflectHandler)
	defer srv.Close()
	e := newEngine(t, Config{OnlyLoopback: true, Active: true}, newTestBudget(100), port)
	res, err := e.Run(context.Background(), engine.Target{Root: "127.0.0.1", Kinds: webKind})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !has(res, "web-xss-dom") {
		t.Errorf("a script-context reflection was not proven as DOM XSS: %v", rules(res))
	}
}

// --- the kill switch stops the run at its budget ---

// A run against a server with a tiny budget stops when the budget is spent,
// and never sends more requests than the budget allows.
func TestBudgetStopsTheRun(t *testing.T) {
	srv, port, accepted := tlsServer(t, reflectHandler)
	defer srv.Close()
	b := newTestBudget(1) // one request, then the kill switch
	e := newEngine(t, Config{OnlyLoopback: true, Active: true}, b, port)
	res, err := e.Run(context.Background(), engine.Target{Root: "127.0.0.1", Kinds: webKind})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if n := accepted.Load(); n > 1 {
		t.Errorf("the server was reached %d times on a budget of 1", n)
	}
	// What the one request showed is kept, the stop is named, and the request
	// that was refused is not counted.
	if !has(res, "web-xss-reflected") || res.Stopped != engine.StopBudget || res.Counts[engine.CountRequests] != 1 {
		t.Errorf("findings %v, stopped %q, counts %v", rules(res), res.Stopped, res.Counts)
	}
	if n := b.count.Load(); n != 2 {
		t.Errorf("the budget was asked %d times, want 2: a run that was refused does not ask again", n)
	}
	// Six probes and one OPTIONS request: a budget of exactly that is no stop.
	e = newEngine(t, Config{OnlyLoopback: true, Active: true}, newTestBudget(len(probeParams)+1), port)
	if res, err = e.Run(context.Background(), engine.Target{Root: "127.0.0.1", Kinds: webKind}); err != nil || res.Stopped != "" {
		t.Errorf("a budget that is enough: stopped %q, %v", res.Stopped, err)
	}
}

// An active run that is over keeps no clean face: it names the reason.
func TestACanceledActiveRunSaysSo(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	b := newTestBudget(100)
	e := newEngine(t, Config{OnlyLoopback: true, Active: true}, b, 1)
	cancel()
	res, err := e.Run(ctx, engine.Target{Root: "127.0.0.1", Kinds: webKind})
	if err != nil || res.Stopped != engine.StopCanceled {
		t.Errorf("stopped %q, %v; want %q", res.Stopped, err, engine.StopCanceled)
	}
	if n := b.count.Load(); n != 1 || res.Counts[engine.CountNotSeen] != 0 {
		t.Errorf("the budget was asked %d times, counts %v; want one request, and none not_seen", n, res.Counts)
	}
}

// --- the "never" column, proven by test ---

// The probe set contains no executing payload: no <script> that runs, no event
// handler, no javascript: URL, no cookie or document read, no network call.
// The marker is an inert unknown element.
func TestProbesNeverExecute(t *testing.T) {
	m := newMarker()
	banned := []string{"<script", "javascript:", "onerror", "onload", "onmouseover", "document.cookie",
		"document.", "fetch(", "xmlhttprequest", "alert(", "eval(", "window.", "="}
	for _, p := range probeParams {
		val := p + "=" + m.probe
		low := strings.ToLower(val)
		for _, b := range banned {
			// '=' appears as the query separator; the probe VALUE must not add one.
			if b == "=" {
				if strings.Contains(strings.ToLower(m.probe), "=") {
					t.Errorf("the marker contains '=', which could form an attribute: %q", m.probe)
				}
				continue
			}
			if strings.Contains(low, b) {
				t.Errorf("probe %q contains the banned token %q", val, b)
			}
		}
	}
	// The marker is only an unknown element with a token inside: angle brackets
	// and cops's token, nothing more.
	if !strings.HasPrefix(m.probe, "<cops") || !strings.HasSuffix(m.probe, ">") || strings.ContainsAny(m.probe, " \"'/;") {
		t.Errorf("the marker is not the inert element it must be: %q", m.probe)
	}
}

// The engine only ever sends GET, HEAD or OPTIONS: never a method that writes,
// changes state, or is destructive. The server records every method it sees.
func TestOnlySafeMethodsAreSent(t *testing.T) {
	var methods sync.Map
	h := func(w http.ResponseWriter, r *http.Request) {
		methods.Store(r.Method, true)
		reflectHandler(w, r)
	}
	srv, port, _ := tlsServer(t, h)
	defer srv.Close()
	e := newEngine(t, Config{OnlyLoopback: true, Active: true}, newTestBudget(100), port)
	if _, err := e.Run(context.Background(), engine.Target{Root: "127.0.0.1", Kinds: webKind}); err != nil {
		t.Fatalf("Run: %v", err)
	}
	methods.Range(func(k, _ any) bool {
		switch k.(string) {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
		default:
			t.Errorf("the engine sent a method that is not GET/HEAD/OPTIONS: %q", k)
		}
		return true
	})
}

// No probe writes or persists anything: the engine sends no request body, so
// nothing can be stored on the target in this slice.
func TestNoRequestCarriesABody(t *testing.T) {
	var sawBody atomic.Bool
	h := func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > 0 {
			sawBody.Store(true)
		}
		reflectHandler(w, r)
	}
	srv, port, _ := tlsServer(t, h)
	defer srv.Close()
	e := newEngine(t, Config{OnlyLoopback: true, Active: true}, newTestBudget(100), port)
	if _, err := e.Run(context.Background(), engine.Target{Root: "127.0.0.1", Kinds: webKind}); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if sawBody.Load() {
		t.Error("a probe carried a request body; this slice writes nothing")
	}
}

// Evidence holds no data the service returned: a finding's location is the URL
// only, and its text is the engine's own fixed text, never the response body.
func TestEvidenceHoldsNoReturnedData(t *testing.T) {
	const secret = "TOP-SECRET-PAGE-DATA-" + "9f3c" // in parts, so this file holds no whole value
	h := func(w http.ResponseWriter, r *http.Request) {
		// A page that both reflects the marker and holds secret data.
		q := r.URL.Query()
		for _, p := range probeParams {
			if v := q.Get(p); v != "" {
				_, _ = w.Write([]byte("<html>" + v + " " + secret + "</html>"))
				return
			}
		}
		_, _ = w.Write([]byte(secret))
	}
	srv, port, _ := tlsServer(t, h)
	defer srv.Close()
	e := newEngine(t, Config{OnlyLoopback: true, Active: true}, newTestBudget(100), port)
	res, err := e.Run(context.Background(), engine.Target{Root: "127.0.0.1", Kinds: webKind})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	for _, f := range res.Findings {
		blob := f.Title + " " + f.Fix
		for _, l := range f.Locations {
			blob += " " + l.URL + " " + l.File
		}
		if strings.Contains(blob, secret) {
			t.Errorf("a finding carried data the service returned: %+v", f)
		}
	}
}

// --- helpers ---

var webKind = []finding.Kind{finding.KindWeb}

func newEngine(t *testing.T, cfg Config, b Budget, port int) *Engine {
	t.Helper()
	e := New(cfg, b)
	e.port = port
	return e
}

func has(res engine.Result, rule string) bool {
	for _, f := range res.Findings {
		if f.Rule == rule {
			return true
		}
	}
	return false
}

func rules(res engine.Result) []string {
	var rs []string
	for _, f := range res.Findings {
		rs = append(rs, f.Rule)
	}
	return rs
}

// reflectHandler echoes any probe parameter straight into the HTML body: a
// vulnerable, reflecting page.
func reflectHandler(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	for _, p := range probeParams {
		if v := q.Get(p); v != "" {
			_, _ = w.Write([]byte("<html><body>you searched for " + v + "</body></html>"))
			return
		}
	}
	_, _ = w.Write([]byte("<html><body>home</body></html>"))
}

// encodeHandler reflects the parameter but HTML-encodes it: a safe page.
func encodeHandler(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	for _, p := range probeParams {
		if v := q.Get(p); v != "" {
			enc := strings.NewReplacer("<", "&lt;", ">", "&gt;").Replace(v)
			_, _ = w.Write([]byte("<html><body>you searched for " + enc + "</body></html>"))
			return
		}
	}
	_, _ = w.Write([]byte("<html><body>home</body></html>"))
}

// scriptReflectHandler reflects the parameter inside a <script> block.
func scriptReflectHandler(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	for _, p := range probeParams {
		if v := q.Get(p); v != "" {
			_, _ = w.Write([]byte("<html><script>var x = " + v + ";</script></html>"))
			return
		}
	}
	_, _ = w.Write([]byte("<html>home</html>"))
}

// tlsServer starts an HTTPS test server on loopback whose listener counts
// accepted connections, so a test can prove how many times the host was
// reached.
func tlsServer(t *testing.T, h http.HandlerFunc) (*httptest.Server, int, *atomic.Int64) {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	accepted := &atomic.Int64{}
	srv.Listener = countingListener{srv.Listener, accepted}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, srv.Listener.Addr().(*net.TCPAddr).Port, accepted
}

type countingListener struct {
	net.Listener
	n *atomic.Int64
}

func (c countingListener) Accept() (net.Conn, error) {
	conn, err := c.Listener.Accept()
	if err == nil {
		c.n.Add(1)
	}
	return conn, err
}

// A site that answers a plain request and drops every probe was not checked:
// each probe with no answer is counted.
func TestDroppedProbesAreNotSeen(t *testing.T) {
	_, port, _ := tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.RawQuery == "" {
			_, _ = w.Write([]byte("home"))
			return
		}
		panic(http.ErrAbortHandler)
	})
	e := newEngine(t, Config{OnlyLoopback: true, Active: true}, newTestBudget(100), port)
	res, err := e.Run(context.Background(), engine.Target{Root: "127.0.0.1", Kinds: webKind})
	if want := len(probeParams) + 1; err != nil || res.Stopped != "" || res.Counts[engine.CountNotSeen] != want || res.Counts[engine.CountRequests] != want {
		t.Errorf("counts = %v, stopped %q, %v; want %d requests, all not_seen", res.Counts, res.Stopped, err, want)
	}
}

// A body that was cut and does not hold the marker is no clean answer: one
// that broke off is not_seen, one that is too long is cut. A marker in the
// part that was read stands.
func TestACutBodyIsNoCleanAnswer(t *testing.T) {
	n := len(probeParams)
	for _, tt := range []struct {
		name          string
		reflect       bool
		length        int // the Content-Length; the handler sends all of it only when it is long
		long          bool
		notSeen, cuts int
	}{
		{"broken", false, 1000, false, n, 0},
		{"broken, with the marker", true, 1000, false, 0, 0},
		{"too long", false, MaxResponse + 1, true, 0, n},
		{"too long, with the marker", true, MaxResponse + 1, true, 0, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, port, _ := tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					return
				}
				body := "hello"
				if tt.reflect {
					for _, p := range probeParams {
						body += r.URL.Query().Get(p)
					}
				}
				if tt.long {
					body += strings.Repeat("a", tt.length-len(body))
				}
				w.Header().Set("Content-Length", strconv.Itoa(tt.length))
				_, _ = w.Write([]byte(body))
			})
			e := newEngine(t, Config{OnlyLoopback: true, Active: true}, newTestBudget(100), port)
			res, err := e.Run(context.Background(), engine.Target{Root: "127.0.0.1", Kinds: webKind})
			if err != nil || res.Counts[engine.CountNotSeen] != tt.notSeen || res.Counts[engine.CountCut] != tt.cuts || has(res, "web-xss-reflected") != tt.reflect {
				t.Errorf("counts %v, findings %v, %v", res.Counts, rules(res), err)
			}
		})
	}
}

// Script probes that only ever got a refusal tested nothing, whatever the
// OPTIONS request got. One page of the application among them is a test, and
// the refusals are counted.
func TestProbesThatAreAllRefusedAreNoTest(t *testing.T) {
	n := len(probeParams)
	for _, tt := range []struct {
		name           string
		probe, options int  // the status for each
		oneOpen        bool // the first parameter gets the page
		refused        int
		stopped        engine.Stop
	}{
		{"open", 200, 200, false, 0, ""},
		{"not found", 404, 405, false, 0, ""},
		{"sign-in", 401, 401, false, n + 1, engine.StopRefused},
		{"a filter that lets OPTIONS through", 403, 204, false, n, engine.StopRefused},
		{"a rate limit after the first page", 429, 429, true, n, ""},
		{"a proxy with nothing behind it", 503, 503, false, n + 1, engine.StopRefused},
		{"only OPTIONS refused", 200, 403, false, 1, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, port, _ := tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodOptions:
					w.WriteHeader(tt.options)
				case tt.oneOpen && r.URL.Query().Has(probeParams[0]):
					w.WriteHeader(http.StatusOK)
				default:
					w.WriteHeader(tt.probe)
				}
			})
			e := newEngine(t, Config{OnlyLoopback: true, Active: true}, newTestBudget(100), port)
			res, err := e.Run(context.Background(), engine.Target{Root: "127.0.0.1", Kinds: webKind})
			if err != nil || res.Counts[engine.CountRefused] != tt.refused || res.Stopped != tt.stopped || res.Counts[engine.CountRequests] != n+1 {
				t.Errorf("counts %v, stopped %q, %v; want refused %d and stopped %q", res.Counts, res.Stopped, err, tt.refused, tt.stopped)
			}
		})
	}
}

// A run that stopped at a limit names the limit, also when it was refused
// until then.
func TestALimitIsNamedBeforeTheRefusals(t *testing.T) {
	_, port, _ := tlsServer(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) })
	e := newEngine(t, Config{OnlyLoopback: true, Active: true}, newTestBudget(2), port)
	res, err := e.Run(context.Background(), engine.Target{Root: "127.0.0.1", Kinds: webKind})
	if err != nil || res.Stopped != engine.StopBudget || res.Counts[engine.CountRefused] != 2 {
		t.Errorf("counts %v, stopped %q, %v", res.Counts, res.Stopped, err)
	}
}

// A page compressed though a plain one was asked for is not read, so its probes
// are not_seen, and counted as compressed.
func TestACompressedPageIsNotSeen(t *testing.T) {
	var other atomic.Int64 // requests that do not ask for a plain page
	_, port, _ := tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept-Encoding") != "identity" {
			other.Add(1)
		}
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write([]byte("packed"))
	})
	e := newEngine(t, Config{OnlyLoopback: true, Active: true}, newTestBudget(100), port)
	res, err := e.Run(context.Background(), engine.Target{Root: "127.0.0.1", Kinds: webKind})
	if err != nil || res.Counts[engine.CountNotSeen] != len(probeParams) || res.Counts[engine.CountCompressed] != len(probeParams) || res.Counts[engine.CountCut] != 0 {
		t.Errorf("counts = %v, %v; want %d not_seen and compressed", res.Counts, err, len(probeParams))
	}
	if n := other.Load(); n != 0 {
		t.Errorf("%d requests do not ask for a plain page", n)
	}
}

// The engine checks the web kind, over the network.
func TestSpec(t *testing.T) {
	s := New(Config{}, newTestBudget(1)).Spec()
	if s.Name != Name || !s.Network || !slices.Equal(s.Kinds, webKind) {
		t.Errorf("spec = %+v", s)
	}
}

// An address is taken as it is. No name is an error, and not the address zero.
func TestResolveAnAddressOrNothing(t *testing.T) {
	resolve := New(Config{}, newTestBudget(1)).resolve
	for _, host := range []string{"127.0.0.1", "::1"} {
		addrs, err := resolve(context.Background(), host)
		if err != nil || !slices.Equal(addrs, []netip.Addr{netip.MustParseAddr(host)}) {
			t.Errorf("resolve(%s) = %v, %v", host, addrs, err)
		}
	}
	addrs, err := resolve(context.Background(), "")
	var notFound *net.DNSError
	if len(addrs) != 0 || !errors.As(err, &notFound) {
		t.Errorf("resolve of no name = %v, %v; want no address and a DNS error", addrs, err)
	}
}

// A run that cannot start says why and sends nothing.
func TestARunThatCannotStartSendsNothing(t *testing.T) {
	here, public := netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("203.0.113.9")
	errOther := errors.New("other")
	for _, tt := range []struct {
		name   string
		addrs  []netip.Addr
		lookup error
		want   error
	}{
		{"the lookup fails", nil, errOther, errResolve},
		{"the lookup fails and gives an address", []netip.Addr{here}, errOther, errResolve},
		{"no address", []netip.Addr{}, nil, errResolve},
		{"a second address that is not this machine", []netip.Addr{here, public}, nil, errLoopback},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, port, accepted := tlsServer(t, reflectHandler)
			b := newTestBudget(100)
			e := newEngine(t, Config{OnlyLoopback: true, Active: true}, b, port)
			e.resolve = func(context.Context, string) ([]netip.Addr, error) { return tt.addrs, tt.lookup }
			res, err := e.Run(context.Background(), engine.Target{Root: "host.example", Kinds: webKind})
			if err != tt.want || b.count.Load() != 0 || accepted.Load() != 0 || res.Counts != nil {
				t.Errorf("Run = %+v, %v, asked the budget %d times; want %v and never", res, err, b.count.Load(), tt.want)
			}
		})
	}
}

// Every request names the host and Cops and asks for the connection to be
// closed. Only the script probes have a query.
func TestTheRequestsAsTheyAreSent(t *testing.T) {
	var mu sync.Mutex
	var got []string
	_, port, _ := tlsServer(t, func(_ http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		// The marker is another one in every run.
		uri, _, _ := strings.Cut(r.RequestURI, "%3Ccops")
		got = append(got, strings.Join([]string{r.Method, uri, r.Host, r.UserAgent(), strconv.FormatBool(r.Close)}, " "))
	})
	e := newEngine(t, Config{OnlyLoopback: true, Active: true}, newTestBudget(100), port)
	if _, err := e.Run(context.Background(), engine.Target{Root: "127.0.0.1", Kinds: webKind}); err != nil {
		t.Fatalf("Run: %v", err)
	}
	var want []string
	for _, p := range probeParams {
		want = append(want, "GET /?"+p+"= 127.0.0.1 cops true")
	}
	want = append(want, "OPTIONS / 127.0.0.1 cops true")
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(got, want) {
		t.Errorf("requests = %q, want %q", got, want)
	}
}

// A host name that makes no URL is an error of the run, and no clean result.
func TestAHostThatMakesNoURLIsAnError(t *testing.T) {
	_, port, _ := tlsServer(t, reflectHandler)
	e := newEngine(t, Config{OnlyLoopback: true, Active: true}, newTestBudget(100), port)
	e.resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	res, err := e.Run(context.Background(), engine.Target{Root: "bad host", Kinds: webKind})
	var bad *url.Error
	if !errors.As(err, &bad) || res.Counts != nil {
		t.Errorf("Run = %+v, %v; want the error of the URL alone", res, err)
	}
}

// endedConn is a connection whose other side has closed it.
type endedConn struct {
	net.Conn // nil: a method that is not below is not expected
	deadline time.Time
	closed   bool
}

func (c *endedConn) Read([]byte) (int, error)      { return 0, io.EOF }
func (c *endedConn) Write(p []byte) (int, error)   { return len(p), nil }
func (c *endedConn) SetDeadline(t time.Time) error { c.deadline = t; return nil }
func (c *endedConn) Close() error                  { c.closed = true; return nil }

// checkerWith is a checker whose connections come from dial.
func checkerWith(ctx context.Context, host string, dial egress.DialFunc) *checker {
	return &checker{ctx: ctx, dial: dial, host: host, addr: netip.MustParseAddr("127.0.0.1"), port: httpsPort, counts: map[engine.Count]int{}}
}

// A connection has the deadline of its request and is closed. One that ends
// in the handshake is no answer and no error, whatever the host is called.
func TestAnEndedConnectionIsNoAnswer(t *testing.T) {
	deadline := time.Now().Add(time.Hour)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	conn := &endedConn{}
	c := checkerWith(ctx, "bad host", func(context.Context, string, string) (net.Conn, error) { return conn, nil })
	resp, err := c.exchange(ctx, http.MethodGet, "/", "")
	if resp != nil || err != nil {
		t.Errorf("exchange = %+v, %v; want no answer and no error", resp, err)
	}
	if !conn.closed || !conn.deadline.Equal(deadline) {
		t.Errorf("closed %v, deadline %v; want it closed, and %v", conn.closed, conn.deadline, deadline)
	}
}

// silentConn takes what is written and never answers.
type silentConn struct {
	net.Conn // nil: a method that is not below is not expected
	wrote    func()
	closed   chan struct{}
	once     sync.Once
}

func (c *silentConn) Read([]byte) (int, error)    { <-c.closed; return 0, net.ErrClosed }
func (c *silentConn) Write(p []byte) (int, error) { c.wrote(); return len(p), nil }
func (c *silentConn) Close() error                { c.once.Do(func() { close(c.closed) }); return nil }

// A request that is canceled while a host is silent in the handshake ends at
// once: it has no deadline here.
func TestACanceledHandshakeEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	conn := &silentConn{wrote: cancel, closed: make(chan struct{})}
	t.Cleanup(func() { _ = conn.Close() })
	c := checkerWith(ctx, "127.0.0.1", func(context.Context, string, string) (net.Conn, error) { return conn, nil })
	done := make(chan struct{})
	go func() {
		defer close(done)
		if resp, err := c.exchange(ctx, http.MethodGet, "/", ""); resp != nil || err != nil {
			t.Errorf("exchange = %+v, %v; want no answer and no error", resp, err)
		}
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the request still waits for the host")
	}
}

// muteConn fails to write a record of application data, after a handshake
// that went well. With TLS 1.2 the type of a record can be seen.
type muteConn struct{ net.Conn }

func (c muteConn) Write(p []byte) (int, error) {
	const applicationData = 23
	if len(p) > 0 && p[0] == applicationData {
		return 0, errors.New("closed")
	}
	return c.Conn.Write(p)
}

// What a host says before the request could be sent is no answer to it.
func TestAnAnswerToNoRequestIsNone(t *testing.T) {
	srv, _, _ := tlsServer(t, reflectHandler) // for its certificate
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	conf := &tls.Config{Certificates: srv.TLS.Certificates, MaxVersion: tls.VersionTLS12}
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		_, _ = io.WriteString(tls.Server(conn, conf), "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx")
		_ = conn.Close()
	}()
	c := checkerWith(context.Background(), "127.0.0.1", func(ctx context.Context, network, _ string) (net.Conn, error) {
		conn, err := egress.Dialer(5*time.Second)(ctx, network, l.Addr().String())
		return muteConn{conn}, err
	})
	if resp, err := c.exchange(context.Background(), http.MethodGet, "/", ""); resp != nil || err != nil {
		t.Errorf("exchange = %+v, %v; want no answer and no error", resp, err)
	}
}

// An IPv6 address gets the same requests as any other, and a finding names it
// as a URL does.
func TestAnIPv6AddressIsProbed(t *testing.T) {
	l, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skipf("this system has no address ::1: %v", err)
	}
	var mu sync.Mutex
	var hosts []string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hosts = append(hosts, r.Host)
		mu.Unlock()
		reflectHandler(w, r)
	}))
	_ = srv.Listener.Close()
	srv.Listener = l
	srv.StartTLS()
	t.Cleanup(srv.Close)
	c := checkerWith(context.Background(), "::1", func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != "[::1]:443" {
			t.Errorf("connects to %s, want [::1]:443", address)
		}
		return egress.Dialer(5*time.Second)(ctx, network, l.Addr().String()) // a test cannot listen on 443
	})
	c.addr, c.budget = netip.MustParseAddr("::1"), newTestBudget(100)
	if err := c.run(); err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(c.findings) != 1 || c.findings[0].Rule != "web-xss-reflected" || c.findings[0].Locations[0].URL != "https://[::1]" {
		t.Errorf("findings = %+v, want the reflection at https://[::1]", c.findings)
	}
	mu.Lock()
	defer mu.Unlock()
	if want := slices.Repeat([]string{"[::1]"}, len(probeParams)+1); !slices.Equal(hosts, want) {
		t.Errorf("hosts = %q, want %q", hosts, want)
	}
}
