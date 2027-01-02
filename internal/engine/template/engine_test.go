package template

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sgnd/cops/internal/engine"
	"github.com/sgnd/cops/internal/finding"
	"github.com/sgnd/cops/internal/ratebudget"
)

// serveTLS starts a loopback HTTPS server with a self-signed certificate and
// the given handler. It returns the port and a counter of accepted
// connections, so a test can prove a host was or was not reached.
func serveTLS(t *testing.T, h http.Handler) (int, *atomic.Int32) {
	t.Helper()
	cert := selfSigned(t)
	base, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	n := &atomic.Int32{}
	l := tls.NewListener(countConns{base, n}, &tls.Config{Certificates: []tls.Certificate{cert}})
	srv := &http.Server{Handler: h}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	return base.Addr().(*net.TCPAddr).Port, n
}

type countConns struct {
	net.Listener
	n *atomic.Int32
}

func (c countConns) Accept() (net.Conn, error) {
	conn, err := c.Listener.Accept()
	if err == nil {
		c.n.Add(1)
	}
	return conn, err
}

func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func mustParse(t *testing.T, data string) *Template {
	t.Helper()
	tmpl, err := Parse([]byte(data))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return tmpl
}

func runOn(t *testing.T, e *Engine, port int, host string) engine.Result {
	t.Helper()
	e.port = port
	res, err := e.Run(context.Background(), engine.Target{Root: host, Kinds: []finding.Kind{finding.KindWeb, finding.KindTLS, finding.KindService}})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return res
}

func hasRule(res engine.Result, rule string) *finding.Finding {
	for i := range res.Findings {
		if res.Findings[i].Rule == rule {
			return &res.Findings[i]
		}
	}
	return nil
}

// The http protocol with word, status and regex matchers against a local
// fixture: the matched template becomes one web finding, with the severity
// from info.severity and the request routed through the egress guard.
func TestHTTPMatchersAgainstFixture(t *testing.T) {
	port, accepted := serveTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin" {
			w.WriteHeader(200)
			_, _ = w.Write([]byte("welcome to the admin panel v1.4"))
			return
		}
		w.WriteHeader(404)
	}))
	e := New(Config{OnlyLoopback: true, Templates: []*Template{mustParse(t, httpTmpl)}})
	res := runOn(t, e, port, "127.0.0.1")
	if accepted.Load() == 0 {
		t.Fatal("the fixture was never reached")
	}
	f := hasRule(res, "missing-admin-page")
	if f == nil {
		t.Fatalf("the matched template gave no finding: %+v", res.Findings)
	}
	if f.Kind != finding.KindWeb || f.Severity != finding.SeverityMedium {
		t.Errorf("finding kind/severity = %s/%s", f.Kind, f.Severity)
	}
	if f.CWE != "CWE-200" || f.CVE != "CVE-2020-0001" {
		t.Errorf("finding classification = cwe %q cve %q", f.CWE, f.CVE)
	}
	if len(f.Locations) != 1 || f.Locations[0].URL == "" {
		t.Errorf("finding location = %+v", f.Locations)
	}
}

// A request whose matchers do not all hit (status-and-word, with the word
// absent) gives no finding: the condition is honoured.
func TestHTTPNoMatchGivesNoFinding(t *testing.T) {
	port, _ := serveTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("nothing to see here"))
	}))
	e := New(Config{OnlyLoopback: true, Templates: []*Template{mustParse(t, httpTmpl)}})
	res := runOn(t, e, port, "127.0.0.1")
	if hasRule(res, "missing-admin-page") != nil {
		t.Errorf("a template matched when its word was absent: %+v", res.Findings)
	}
}

// An extractor pulls a value from the response; the value reaches the finding
// so a person sees what the template found.
func TestExtractorPullsValue(t *testing.T) {
	port, _ := serveTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("admin panel v1.4"))
	}))
	e := New(Config{OnlyLoopback: true, Templates: []*Template{mustParse(t, httpTmpl)}})
	res := runOn(t, e, port, "127.0.0.1")
	f := hasRule(res, "missing-admin-page")
	if f == nil {
		t.Fatalf("no finding: %+v", res.Findings)
	}
	if want := "v1.4"; !contains(f.Title, want) {
		t.Errorf("the extracted value %q is not in the finding title %q", want, f.Title)
	}
}

// Every request goes through the egress guard: a template aimed at a host the
// scope does not allow is never dialled, and the run says it could not see it.
func TestOutOfScopeHostIsNeverDialled(t *testing.T) {
	port, accepted := serveTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("admin panel v1"))
	}))
	// The scope allows a documentation range, not loopback, so 127.0.0.1 is out.
	e := New(Config{Allow: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}, Templates: []*Template{mustParse(t, httpTmpl)}})
	res := runOn(t, e, port, "127.0.0.1")
	if n := accepted.Load(); n != 0 {
		t.Errorf("an out-of-scope host was reached %d times", n)
	}
	if hasRule(res, "missing-admin-page") != nil {
		t.Error("a finding against an out-of-scope host")
	}
	if res.Counts[engine.CountNotSeen] == 0 {
		t.Errorf("a blocked egress is not counted as not seen: %v", res.Counts)
	}
}

// A scripted (headless) template is refused when no person and no verified
// signature allow it: it is not run, and no connection is made for it.
func TestScriptedTemplateRefusedWithoutPersonAndSignature(t *testing.T) {
	headless := mustParse(t, "id: browser\ninfo:\n  name: x\n  severity: info\nheadless:\n  - steps:\n      - action: navigate\n        args:\n          url: \"{{BaseURL}}\"\n")
	port, accepted := serveTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	e := New(Config{OnlyLoopback: true, Templates: []*Template{headless}})
	res := runOn(t, e, port, "127.0.0.1")
	if accepted.Load() != 0 {
		t.Errorf("a scripted template reached the host %d times", accepted.Load())
	}
	if res.Counts[engine.CountUnsupported] == 0 {
		t.Errorf("a refused scripted template is not counted: %v", res.Counts)
	}
	// An agent can never run one, even with a person flag set.
	e = New(Config{OnlyLoopback: true, Person: true, Agent: true, Templates: []*Template{headless}})
	if n := serveAndRun(t, e); n != 0 {
		t.Errorf("an agent ran a scripted template; host reached %d times", n)
	}
}

func serveAndRun(t *testing.T, e *Engine) int32 {
	t.Helper()
	port, accepted := serveTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	runOn(t, e, port, "127.0.0.1")
	return accepted.Load()
}

// fakeBudget stands in for the shared budget: it grants a fixed number of
// slots, then refuses, so a test can prove the run stops when the budget is
// spent without waiting on the real rate.
type fakeBudget struct {
	limit int
	n     int
}

func (f *fakeBudget) Acquire(ctx context.Context, target string) (context.Context, func(), error) {
	if f.n >= f.limit {
		return nil, func() {}, errors.New("budget reached")
	}
	f.n++
	return ctx, func() {}, nil
}

// When the shared budget refuses a request, the run stops at once: it never
// sends past the budget, so a template set cannot be turned into a flood
// (guard G7). The pacing and counting belong to internal/ratebudget, not this
// engine.
func TestRunStopsWhenBudgetRefuses(t *testing.T) {
	var hits atomic.Int32
	port, _ := serveTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(404)
	}))
	// A template with many paths; the budget stops the run after five.
	many := "id: flood\ninfo:\n  name: x\n  severity: info\nhttp:\n  - method: GET\n    path:\n"
	for i := 0; i < 50; i++ {
		many += "      - \"{{BaseURL}}/p" + string(rune('a'+i%26)) + string(rune('0'+i%10)) + "\"\n"
	}
	many += "    matchers:\n      - type: status\n        status: [200]\n"
	e := New(Config{OnlyLoopback: true, Templates: []*Template{mustParse(t, many)}})
	e.newBudget = func(float64) (acquirer, error) { return &fakeBudget{limit: 5}, nil }
	res := runOn(t, e, port, "127.0.0.1")
	if hits.Load() > 5 {
		t.Errorf("the run made %d requests, past the budget of 5", hits.Load())
	}
	if res.Counts[engine.CountRequests] != 5 {
		t.Errorf("requests counted = %d, want the 5 the budget let through", res.Counts[engine.CountRequests])
	}
	if res.Stopped != engine.StopBudget {
		t.Errorf("stopped = %q, want %q", res.Stopped, engine.StopBudget)
	}
}

// errBudget lets left requests through, then refuses with err.
type errBudget struct {
	left int
	err  error
}

func (b *errBudget) Acquire(ctx context.Context, _ string) (context.Context, func(), error) {
	if b.left == 0 {
		return nil, func() {}, b.err
	}
	b.left--
	return ctx, func() {}, nil
}

// A run that stops at a limit keeps what it found and names the limit. One
// that needs no more than the budget gives has no stop.
func TestAStoppedRunKeepsItsFindingsAndNamesTheLimit(t *testing.T) {
	port, _ := serveTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("admin panel v1.4"))
	}))
	two := []*Template{mustParse(t, httpTmpl), mustParse(t, strings.Replace(httpTmpl, "missing-admin-page", "second", 1))}
	for _, tt := range []struct {
		name string
		left int
		err  error
		want engine.Stop
	}{
		{"cap for one host", 1, ratebudget.ErrTargetBudget, engine.StopTarget},
		{"cap for the run", 1, ratebudget.ErrRunBudget, engine.StopRun},
		{"deadline of the run", 1, ratebudget.ErrRunDeadline, engine.StopDeadline},
		{"canceled", 1, context.Canceled, engine.StopCanceled},
		{"enough", 2, ratebudget.ErrTargetBudget, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := New(Config{OnlyLoopback: true, Templates: two})
			e.newBudget = func(float64) (acquirer, error) { return &errBudget{tt.left, tt.err}, nil }
			res := runOn(t, e, port, "127.0.0.1")
			if res.Stopped != tt.want || hasRule(res, "missing-admin-page") == nil || res.Counts[engine.CountRequests] != tt.left {
				t.Errorf("stopped %q, findings %d, counts %v; want %q, the first finding and %d requests", res.Stopped, len(res.Findings), res.Counts, tt.want, tt.left)
			}
		})
	}
}

// The rate of the Config is the rate the budget is made with.
func TestRateReachesTheBudget(t *testing.T) {
	e := New(Config{OnlyLoopback: true, Rate: 2, Templates: []*Template{mustParse(t, httpTmpl)}})
	var got float64
	e.newBudget = func(rate float64) (acquirer, error) {
		got = rate
		return &errBudget{0, ratebudget.ErrTargetBudget}, nil
	}
	runOn(t, e, 1, "127.0.0.1")
	if got != 2 {
		t.Errorf("the budget was made with rate %v, want 2", got)
	}
}

// Each protocol is sent when its kind is asked for, and not when it is left
// out; the engine names only the kinds its templates check.
func TestEachProtocolFollowsItsKind(t *testing.T) {
	const head, match = "id: x\ninfo:\n  name: x\n  severity: info\n", "    matchers:\n      - type: word\n        words:\n          - \"x\"\n"
	all := []finding.Kind{finding.KindWeb, finding.KindTLS, finding.KindService}
	for _, tt := range []struct {
		name, body string
		kind       finding.Kind
	}{
		{"tcp", "tcp:\n  - inputs:\n      - data: \"hello\"\n" + match, finding.KindService},
		{"dns", "dns:\n  - name:\n      - \"example.test\"\n" + match, finding.KindService},
		{"ssl", "ssl:\n  - matchers:\n      - type: word\n        words:\n          - \"x\"\n", finding.KindTLS},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := New(Config{OnlyLoopback: true, Templates: []*Template{mustParse(t, head+tt.body)}})
			dials := 0
			e.dial = func(context.Context, string, string) (net.Conn, error) { dials++; return nil, errors.New("refused") }
			others := slices.DeleteFunc(slices.Clone(all), func(k finding.Kind) bool { return k == tt.kind })
			for _, ask := range []struct {
				kinds []finding.Kind
				want  int
			}{{others, 0}, {[]finding.Kind{tt.kind}, 1}} {
				dials = 0
				res, err := e.Run(context.Background(), engine.Target{Root: "127.0.0.1", Kinds: ask.kinds})
				if err != nil || dials != ask.want || res.Counts[engine.CountRequests] != ask.want {
					t.Errorf("asked %v: %d dials, counts %v, err %v; want %d", ask.kinds, dials, res.Counts, err, ask.want)
				}
			}
			if ks := e.Spec().Kinds; !slices.Equal(ks, []finding.Kind{tt.kind}) {
				t.Errorf("the engine names the kinds %v, want only %s", ks, tt.kind)
			}
		})
	}
}

// Only the requests of a kind that was asked for are sent: with --skip web, an
// http template reaches nothing.
func TestOnlyAskedKindsAreSent(t *testing.T) {
	port, accepted := serveTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	e := New(Config{OnlyLoopback: true, Templates: []*Template{mustParse(t, httpTmpl)}})
	e.port = port
	res, err := e.Run(context.Background(), engine.Target{Root: "127.0.0.1", Kinds: []finding.Kind{finding.KindTLS, finding.KindService}})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if n := accepted.Load(); n != 0 || res.Counts[engine.CountRequests] != 0 {
		t.Errorf("an http template reached the host %d times, counted %d, with the web kind left out", n, res.Counts[engine.CountRequests])
	}
}

func TestSpecCoversWebTLSAndService(t *testing.T) {
	s := New(Config{}).Spec()
	if s.Name != Name || !s.Network {
		t.Errorf("spec = %+v", s)
	}
	want := map[finding.Kind]bool{finding.KindWeb: true, finding.KindTLS: true, finding.KindService: true}
	for _, k := range s.Kinds {
		delete(want, k)
	}
	if len(want) != 0 {
		t.Errorf("spec kinds = %v, missing %v", s.Kinds, want)
	}
}

func contains(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

// A body that was cut is judged on the part that was read: a match there
// stands, and no match is counted, not taken for a clean answer. A negative
// matcher finds nothing in a cut body either.
func TestACutBodyIsNoCleanAnswer(t *testing.T) {
	negative := strings.Replace(httpTmpl, "        part: body\n        words:", "        part: body\n        negative: true\n        words:", 1)
	for _, tt := range []struct {
		name, tmpl, body string
		long, found      bool
		count            engine.Count
	}{
		{"broken", httpTmpl, "hello", false, false, engine.CountNotSeen},
		{"broken, with a match", httpTmpl, "admin panel v1", false, true, ""},
		{"broken, negative", negative, "hello", false, false, engine.CountNotSeen},
		{"broken, negative, with the word", negative, "admin panel v1", false, false, ""},
		{"too long", httpTmpl, "hello", true, false, engine.CountCut},
		{"too long, with a match", httpTmpl, "admin panel v1 ", true, true, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			port, _ := serveTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, length := tt.body, 1000
				if tt.long {
					length = MaxResponse + 1
					body += strings.Repeat("a", length-len(body))
				}
				w.Header().Set("Content-Length", strconv.Itoa(length))
				_, _ = w.Write([]byte(body))
			}))
			res := runOn(t, New(Config{OnlyLoopback: true, Templates: []*Template{mustParse(t, tt.tmpl)}}), port, "127.0.0.1")
			if got := hasRule(res, "missing-admin-page") != nil; got != tt.found {
				t.Errorf("finding = %v, want %v", got, tt.found)
			}
			for _, c := range []engine.Count{engine.CountNotSeen, engine.CountCut} {
				want := 0
				if c == tt.count {
					want = 1
				}
				if res.Counts[c] != want {
					t.Errorf("%s = %d, want %d", c, res.Counts[c], want)
				}
			}
		})
	}
}

// A run in which every page was a refusal tested nothing, unless the refusal
// answers the template: it matched, or it is a 401 or 403 and the template reads
// the status. When only a 403 answers, the engine hands that over, as it may be
// a filter in front of the site. Every refusal is counted.
func TestARunThatIsRefusedByEveryPage(t *testing.T) {
	const (
		open   = "      - type: status\n        status:\n          - 200\n"
		closed = "      - type: status\n        status:\n          - 401\n"
		absent = "      - type: word\n        words:\n          - \"admin panel\"\n"
		there  = "      - type: word\n        words:\n          - \"page of\"\n"
	)
	for _, tt := range []struct {
		name, matcher string
		a, b          int // the status of each page
		refused       int
		found         bool
		stopped       engine.Stop
		forbidden     bool
	}{
		{"none", absent, 200, 404, 0, false, "", false},
		{"one", absent, 200, 403, 1, false, "", false},
		{"all, by a sign-in and a filter", absent, 401, 403, 2, false, engine.StopRefused, false},
		{"all, by a limit and an error", open, 429, 503, 2, false, engine.StopRefused, false},
		{"a sign-in everywhere, for a template that reads the status", open, 401, 401, 2, false, "", false},
		{"a sign-in beside a 403", open, 401, 403, 2, false, "", false},
		{"a 403 everywhere, for a template that reads the status", open, 403, 403, 2, false, "", true},
		{"a 403 beside a page", open, 403, 404, 1, false, "", false},
		{"a 403 beside a limit", open, 403, 429, 2, false, "", true},
		{"a match on a 403", there, 403, 403, 2, true, "", true},
		{"a match on a status", closed, 401, 503, 2, true, "", false},
		{"a match on a word", there, 503, 503, 2, true, "", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tmpl := "id: two\ninfo:\n  name: two\n  severity: info\nhttp:\n  - path:\n      - \"{{BaseURL}}/a\"\n      - \"{{BaseURL}}/b\"\n    matchers:\n" + tt.matcher
			port, _ := serveTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				status := tt.b
				if r.URL.Path == "/a" {
					status = tt.a
				}
				w.WriteHeader(status)
				_, _ = w.Write([]byte("page of the host"))
			}))
			e := withBudget(&stepBudget{}, mustParse(t, tmpl)) // the real one waits between the two requests
			res := runOn(t, e, port, "127.0.0.1")
			if res.Counts[engine.CountRefused] != tt.refused || res.Stopped != tt.stopped || res.Forbidden != tt.forbidden || (hasRule(res, "two") != nil) != tt.found {
				t.Errorf("counts %v, stopped %q, forbidden %v, findings %d; want refused %d, stopped %q and forbidden %v", res.Counts, res.Stopped, res.Forbidden, len(res.Findings), tt.refused, tt.stopped, tt.forbidden)
			}
		})
	}
}

// A body compressed though a plain one was asked for is not read: no match in
// it is not_seen, and counted as compressed. A matcher that needs only the status is sure of its answer.
func TestACompressedBodyIsNotSeen(t *testing.T) {
	status := "id: s\ninfo:\n  name: s\n  severity: info\nhttp:\n  - path:\n      - \"{{BaseURL}}/\"\n    matchers:\n      - type: status\n        status:\n          - 200\n"
	for _, tt := range []struct {
		name, tmpl, rule string
		notSeen          int
		found            bool
	}{
		{"a word", httpTmpl, "missing-admin-page", 1, false},
		{"the status", status, "s", 0, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			port, _ := serveTLS(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Encoding", "gzip")
				_, _ = w.Write([]byte("packed"))
			}))
			res := runOn(t, New(Config{OnlyLoopback: true, Templates: []*Template{mustParse(t, tt.tmpl)}}), port, "127.0.0.1")
			if res.Counts[engine.CountNotSeen] != tt.notSeen || res.Counts[engine.CountCompressed] != tt.notSeen || res.Counts[engine.CountCut] != 0 || (hasRule(res, tt.rule) != nil) != tt.found {
				t.Errorf("counts %v, findings %d; want not_seen %d and found %v", res.Counts, len(res.Findings), tt.notSeen, tt.found)
			}
		})
	}
}

// A template asks for a plain page. A header it sets itself wins.
func TestATemplateAsksForAPlainPage(t *testing.T) {
	const head, match = "id: p\ninfo:\n  name: p\n  severity: info\nhttp:\n  - path:\n      - \"{{BaseURL}}/\"\n", "    matchers:\n      - type: status\n        status:\n          - 200\n"
	for _, tt := range []struct{ name, headers, want string }{
		{"no header of its own", "", "identity"},
		{"its own header", "    headers:\n      accept-encoding: IDENTITY\n", "IDENTITY"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := make(chan []string, 1)
			port, _ := serveTLS(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got <- r.Header.Values("Accept-Encoding") }))
			runOn(t, New(Config{OnlyLoopback: true, Templates: []*Template{mustParse(t, head+tt.headers+match)}}), port, "127.0.0.1")
			select {
			case v := <-got:
				if !slices.Equal(v, []string{tt.want}) {
					t.Errorf("Accept-Encoding = %q, want %q alone", v, tt.want)
				}
			default:
				t.Fatal("the host got no request")
			}
		})
	}
}

var allKinds = []finding.Kind{finding.KindWeb, finding.KindTLS, finding.KindService}

// oneRequest is one request of each protocol, without its matchers.
var oneRequest = map[string]string{
	"http": "  - path:\n      - \"{{BaseURL}}/a\"\n",
	"tcp":  "  - inputs:\n      - data: \"q\"\n",
	"dns":  "  - name:\n      - \"a.example\"\n",
	"ssl":  "  - id: s\n",
}

// requestsOf is a template with n equal requests of one protocol.
func requestsOf(t *testing.T, proto string, n int, match string) *Template {
	t.Helper()
	return mustParse(t, keysHead+proto+":\n"+strings.Repeat(oneRequest[proto]+match, n))
}

// stepBudget refuses one request and grants all others, also later ones,
// which no real budget does: it shows whether a run that was refused asks
// again.
type stepBudget struct {
	refuse   int       // the request to refuse, counted from 1; 0 is none
	deadline time.Time // of every request, when it is set
	done     func()    // is called when a request gives its slot back

	asked, held int
}

func (b *stepBudget) Acquire(ctx context.Context, _ string) (context.Context, func(), error) {
	b.asked++
	if b.asked == b.refuse {
		return nil, func() {}, ratebudget.ErrTargetBudget
	}
	cancel := func() {}
	if !b.deadline.IsZero() {
		ctx, cancel = context.WithDeadline(ctx, b.deadline)
	}
	b.held++
	return ctx, func() {
		cancel()
		b.held--
		if b.done != nil {
			b.done()
		}
	}, nil
}

// withBudget is an engine for this machine with b as its budget.
func withBudget(b acquirer, tmpls ...*Template) *Engine {
	e := New(Config{OnlyLoopback: true, Templates: tmpls})
	e.newBudget = func(float64) (acquirer, error) { return b, nil }
	return e
}

// fakeConn is a connection that gives reply and then ends.
type fakeConn struct {
	net.Conn // nil: a method that is not below is not expected
	reply    io.Reader
	writeErr error

	wrote    bytes.Buffer
	deadline time.Time
	closed   bool
}

func (c *fakeConn) Read(p []byte) (int, error) { return c.reply.Read(p) }

func (c *fakeConn) Write(p []byte) (int, error) {
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	return c.wrote.Write(p)
}

func (c *fakeConn) SetDeadline(t time.Time) error { c.deadline = t; return nil }

func (c *fakeConn) Close() error { c.closed = true; return nil }

// The budget of a run has the limits of the template level, and a rate that a
// person asked for. A host that does not take a connection is left after five
// seconds.
func TestTheLimitsOfARun(t *testing.T) {
	b, err := newTemplateBudget(2)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := ratebudget.LimitsFor(ratebudget.Template)
	want.Rate = 2
	if got := b.(*ratebudget.Budget).Limits(); got != want {
		t.Errorf("limits = %+v, want %+v", got, want)
	}
	if got := dialTimeout.Milliseconds(); got != 5000 {
		t.Errorf("a dial may take %d ms, want 5000", got)
	}
}

// An address is taken as it is. No name is an error, and not the address zero.
func TestResolveAnAddressOrNothing(t *testing.T) {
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

// A run that cannot start says why and connects to nothing.
func TestARunThatCannotStartSendsNothing(t *testing.T) {
	here, public := netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("203.0.113.9")
	errOther := errors.New("other")
	for _, tt := range []struct {
		name      string
		addrs     []netip.Addr
		lookup    error
		newBudget error
		want      error
	}{
		{"the lookup fails", nil, errOther, nil, errResolve},
		{"the lookup fails and gives an address", []netip.Addr{here}, errOther, nil, errResolve},
		{"no address", []netip.Addr{}, nil, nil, errResolve},
		{"a second address that is not this machine", []netip.Addr{here, public}, nil, nil, errLoopback},
		{"no budget", []netip.Addr{here}, nil, errOther, errOther},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := New(Config{OnlyLoopback: true, Templates: []*Template{requestsOf(t, "http", 1, keysMatch)}})
			e.resolve = func(context.Context, string) ([]netip.Addr, error) { return tt.addrs, tt.lookup }
			e.newBudget = func(float64) (acquirer, error) {
				if tt.newBudget != nil {
					return nil, tt.newBudget
				}
				return &stepBudget{}, nil
			}
			dials := 0
			e.dial = func(context.Context, string, string) (net.Conn, error) { dials++; return nil, errOther }
			res, err := e.Run(context.Background(), engine.Target{Root: "host.example", Kinds: allKinds})
			if err != tt.want || dials != 0 || res.Counts != nil {
				t.Errorf("Run = %+v, %v after %d dials; want %v and none", res, err, dials, tt.want)
			}
		})
	}
}

// Every protocol connects to the first address of the host, written as IPv4
// where it is one, and to its own port.
func TestWhereEachProtocolConnects(t *testing.T) {
	for proto, want := range map[string]string{
		"http": "tcp 127.0.0.1:443", "tcp": "tcp 127.0.0.1:443", "ssl": "tcp 127.0.0.1:443", "dns": "udp 127.0.0.1:53",
	} {
		t.Run(proto, func(t *testing.T) {
			e := withBudget(&stepBudget{}, requestsOf(t, proto, 1, keysMatch))
			e.resolve = func(context.Context, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("::ffff:127.0.0.1"), netip.MustParseAddr("127.0.0.2")}, nil
			}
			var got []string
			e.dial = func(_ context.Context, network, address string) (net.Conn, error) {
				got = append(got, network+" "+address)
				return nil, errors.New("refused")
			}
			if _, err := e.Run(context.Background(), engine.Target{Root: "host.example", Kinds: allKinds}); err != nil || !slices.Equal(got, []string{want}) {
				t.Errorf("connected to %q, %v; want %q", got, err, want)
			}
		})
	}
}

// A run that stopped sends nothing more, though a request of the same
// template is left and its budget would grant it. It looks at no further
// template either.
func TestAStoppedRunSendsNothingMore(t *testing.T) {
	scripted := mustParse(t, keysHead+"headless: []\n")
	for proto := range oneRequest {
		for _, tt := range []struct {
			name         string
			refuse       int
			cancel       bool // the run is canceled when the first request ends
			asked, dials int
			want         engine.Stop
		}{
			{"refused", 1, false, 1, 0, engine.StopTarget},
			{"canceled", 0, true, 1, 1, engine.StopCanceled},
		} {
			t.Run(proto+", "+tt.name, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				b := &stepBudget{refuse: tt.refuse}
				if tt.cancel {
					b.done = cancel
				}
				e := withBudget(b, requestsOf(t, proto, 2, keysMatch), scripted)
				dials, looked := 0, 0
				e.dial = func(context.Context, string, string) (net.Conn, error) { dials++; return nil, errors.New("refused") }
				e.person, e.verify = true, func(*Template) bool { looked++; return false }
				res, err := e.Run(ctx, engine.Target{Root: "127.0.0.1", Kinds: allKinds})
				if err != nil || res.Stopped != tt.want || b.asked != tt.asked || dials != tt.dials || res.Counts[engine.CountRequests] != tt.dials {
					t.Errorf("stopped %q, %v, asked the budget %d times, %d dials, counts %v; want %q, %d and %d", res.Stopped, err, b.asked, dials, res.Counts, tt.want, tt.asked, tt.dials)
				}
				if looked != 0 || res.Counts[engine.CountUnsupported] != 0 {
					t.Errorf("the next template was looked at %d times, counts %v", looked, res.Counts)
				}
			})
		}
	}
}

// Every request of a template is sent. One with no answer is counted as not
// seen: it finds nothing, also with a matcher that holds when a word is
// absent, and it is no refusal. Each connection has the deadline of its
// request and is closed, and each slot of the budget is given back.
func TestNoAnswerIsNoResult(t *testing.T) {
	deadline := time.Now().Add(time.Hour)
	for proto := range oneRequest {
		for _, tt := range []struct {
			name string
			conn func() *fakeConn
		}{
			{"no connection", nil},
			{"no reply", func() *fakeConn { return &fakeConn{reply: strings.NewReader("")} }},
			{"nothing could be sent", func() *fakeConn {
				return &fakeConn{reply: strings.NewReader("y"), writeErr: errors.New("closed")}
			}},
		} {
			t.Run(proto+", "+tt.name, func(t *testing.T) {
				b := &stepBudget{deadline: deadline}
				e := withBudget(b, requestsOf(t, proto, 2, keysMatch+"        negative: true\n"))
				var conns []*fakeConn
				e.dial = func(context.Context, string, string) (net.Conn, error) {
					if tt.conn == nil {
						return nil, errors.New("refused")
					}
					conns = append(conns, tt.conn())
					return conns[len(conns)-1], nil
				}
				res, err := e.Run(context.Background(), engine.Target{Root: "127.0.0.1", Kinds: allKinds})
				if err != nil || len(res.Findings) != 0 || res.Stopped != "" || res.Counts[engine.CountRequests] != 2 || res.Counts[engine.CountNotSeen] != 2 {
					t.Errorf("%d findings, stopped %q, counts %v, %v; want 2 requests, both not seen", len(res.Findings), res.Stopped, res.Counts, err)
				}
				if b.asked != 2 || b.held != 0 {
					t.Errorf("the budget was asked %d times and %d slots were not given back; want 2 and 0", b.asked, b.held)
				}
				if tt.conn != nil && len(conns) != 2 {
					t.Errorf("%d connections, want 2", len(conns))
				}
				for _, c := range conns {
					if !c.closed || !c.deadline.Equal(deadline) {
						t.Errorf("closed %v, deadline %v; want it closed, and %v", c.closed, c.deadline, deadline)
					}
				}
			})
		}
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

// A run that is canceled while a host is silent in the handshake ends at once:
// its request has no deadline here.
func TestACanceledHandshakeEnds(t *testing.T) {
	for _, proto := range []string{"http", "ssl"} {
		t.Run(proto, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			conn := &silentConn{wrote: cancel, closed: make(chan struct{})}
			t.Cleanup(func() { _ = conn.Close() })
			e := withBudget(&stepBudget{}, requestsOf(t, proto, 1, keysMatch))
			e.dial = func(context.Context, string, string) (net.Conn, error) { return conn, nil }
			done := make(chan engine.Result, 1)
			go func() {
				res, _ := e.Run(ctx, engine.Target{Root: "127.0.0.1", Kinds: allKinds})
				done <- res
			}()
			select {
			case res := <-done:
				if res.Stopped != engine.StopCanceled || res.Counts[engine.CountNotSeen] != 1 {
					t.Errorf("stopped %q, counts %v; want %q and one not seen", res.Stopped, res.Counts, engine.StopCanceled)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the run still waits for the host")
			}
		})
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
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	conf := &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}, MaxVersion: tls.VersionTLS12}
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			_, _ = io.WriteString(tls.Server(conn, conf), "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx")
			_ = conn.Close()
		}
	}()
	e := withBudget(&stepBudget{}, requestsOf(t, "http", 1, keysMatch))
	dial := e.dial
	e.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(ctx, network, address)
		return muteConn{conn}, err
	}
	res := runOn(t, e, l.Addr().(*net.TCPAddr).Port, "127.0.0.1")
	if len(res.Findings) != 0 || res.Counts[engine.CountNotSeen] != 1 {
		t.Errorf("%d findings, counts %v; want none and one not seen", len(res.Findings), res.Counts)
	}
}

// A host that takes the request and closes gave no answer.
func TestAClosedConnectionIsNoAnswer(t *testing.T) {
	port, accepted := serveTLS(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }))
	res := runOn(t, withBudget(&stepBudget{}, requestsOf(t, "http", 1, keysMatch+"        negative: true\n")), port, "127.0.0.1")
	if accepted.Load() != 1 || len(res.Findings) != 0 || res.Counts[engine.CountNotSeen] != 1 {
		t.Errorf("%d connections, %d findings, counts %v; want one, none and one not seen", accepted.Load(), len(res.Findings), res.Counts)
	}
}

// A scripted template runs, with the requests the engine can send, only when a
// person is there, no agent calls, and its signature verifies.
func TestScriptedTemplateNeedsAPersonAndASignature(t *testing.T) {
	scripted := mustParse(t, keysHead+"headless: []\nhttp:\n"+oneRequest["http"]+keysMatch)
	good, bad := func(got *Template) bool { return got == scripted }, func(*Template) bool { return false }
	for _, tt := range []struct {
		name          string
		person, agent bool
		verify        func(*Template) bool
		runs          bool
	}{
		{"a person and a signature", true, false, good, true},
		{"no person", false, false, good, false},
		{"an agent", true, true, good, false},
		{"an agent and no person", false, true, good, false},
		{"a wrong signature", true, false, bad, false},
		{"nothing that verifies", true, false, nil, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := withBudget(&stepBudget{}, scripted)
			e.person, e.agent, e.verify = tt.person, tt.agent, tt.verify
			dials := 0
			e.dial = func(context.Context, string, string) (net.Conn, error) { dials++; return nil, errors.New("refused") }
			res := runOn(t, e, 443, "127.0.0.1")
			sent, unsupported := 0, 1
			if tt.runs {
				sent, unsupported = 1, 0
			}
			if dials != sent || res.Counts[engine.CountRequests] != sent || res.Counts[engine.CountUnsupported] != unsupported {
				t.Errorf("%d dials, counts %v; want %d requests and %d unsupported", dials, res.Counts, sent, unsupported)
			}
		})
	}
}

// What the engine cannot send as it is written is left out and counted, and
// the paths after it are still sent. The parser refuses most of these; the
// engine does not count on it.
func TestAPathThatCannotBeSentIsLeftOut(t *testing.T) {
	ok := []Matcher{{Type: "status", Status: []int{http.StatusOK}}}
	for _, tt := range []struct {
		name                 string
		req                  HTTPRequest
		got                  []string // what the host was asked
		unsupported, notSeen int
	}{
		{"an unknown variable", HTTPRequest{Method: "GET", Paths: []string{"{{BaseURL}}/{{nope}}", "/a"}, Matchers: ok}, []string{"GET /a"}, 1, 0},
		{"another host", HTTPRequest{Method: "GET", Paths: []string{"https://other.example/", "/a"}, Matchers: ok}, []string{"GET /a"}, 1, 0},
		{"a broken escape", HTTPRequest{Method: "GET", Paths: []string{"/%zz", "/a"}, Matchers: ok}, []string{"GET /a"}, 0, 1},
		{"a method that writes", HTTPRequest{Method: "POST", Paths: []string{"/a"}, Matchers: ok}, nil, 0, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			asked := make(chan string, len(tt.req.Paths))
			port, accepted := serveTLS(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { asked <- r.Method + " " + r.RequestURI }))
			res := runOn(t, withBudget(&stepBudget{}, &Template{ID: "k", HTTP: []HTTPRequest{tt.req}}), port, "127.0.0.1")
			var got []string
			for len(asked) > 0 {
				got = append(got, <-asked)
			}
			if !slices.Equal(got, tt.got) || len(res.Findings) != len(tt.got) || res.Counts[engine.CountUnsupported] != tt.unsupported || res.Counts[engine.CountNotSeen] != tt.notSeen {
				t.Errorf("the host was asked %q, %d findings, counts %v; want %q, unsupported %d and not seen %d", got, len(res.Findings), res.Counts, tt.got, tt.unsupported, tt.notSeen)
			}
			if tt.got == nil && accepted.Load() != 0 {
				t.Errorf("the host got %d connections, want none", accepted.Load())
			}
		})
	}
}

// A request names the host and Cops, asks for the connection to be closed, and
// has the headers of the template with their variables filled in.
func TestARequestAsItIsSent(t *testing.T) {
	type request struct {
		uri, host, agent, own string
		closes                bool
	}
	got := make(chan request, 1)
	port, _ := serveTLS(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got <- request{r.RequestURI, r.Host, r.UserAgent(), r.Header.Get("X-A"), r.Close}
	}))
	tmpl := mustParse(t, keysHead+"http:\n  - path:\n      - \"{{BaseURL}}/a?b=c\"\n    headers:\n      X-A: \"to {{Host}}\"\n"+keysMatch)
	runOn(t, withBudget(&stepBudget{}, tmpl), port, "127.0.0.1")
	select {
	case r := <-got:
		if want := (request{"/a?b=c", "127.0.0.1", "cops", "to 127.0.0.1", true}); r != want {
			t.Errorf("request = %+v, want %+v", r, want)
		}
	default:
		t.Fatal("the host got no request")
	}
}

// With stop-at-first-match the paths after the first match are not sent.
func TestStopAtFirstMatch(t *testing.T) {
	for _, tt := range []struct {
		name               string
		stop               bool
		missing            string // the path that gives no match
		requests, findings int
	}{
		{"stops at the first", true, "", 1, 1},
		{"stops at the second", true, "/a", 2, 1},
		{"does not stop", false, "", 3, 3},
	} {
		t.Run(tt.name, func(t *testing.T) {
			port, _ := serveTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == tt.missing {
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			tmpl := mustParse(t, keysHead+"http:\n  - path: [\"/a\", \"/b\", \"/c\"]\n    stop-at-first-match: "+strconv.FormatBool(tt.stop)+
				"\n    matchers:\n      - type: status\n        status: [200]\n")
			res := runOn(t, withBudget(&stepBudget{}, tmpl), port, "127.0.0.1")
			if res.Counts[engine.CountRequests] != tt.requests || len(res.Findings) != tt.findings {
				t.Errorf("%d requests and %d findings, want %d and %d", res.Counts[engine.CountRequests], len(res.Findings), tt.requests, tt.findings)
			}
		})
	}
}

// A limit is the reason a run stopped, also when every page until then was a
// refusal.
func TestALimitIsNamedBeforeTheRefusals(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusServiceUnavailable} {
		port, _ := serveTLS(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
		tmpl := requestsOf(t, "http", 2, "    matchers:\n      - type: status\n        status: [200]\n")
		res := runOn(t, withBudget(&stepBudget{refuse: 2}, tmpl), port, "127.0.0.1")
		if res.Stopped != engine.StopTarget || res.Forbidden || res.Counts[engine.CountRefused] != 1 {
			t.Errorf("%d: stopped %q, forbidden %v, counts %v; want %q", status, res.Stopped, res.Forbidden, res.Counts, engine.StopTarget)
		}
	}
}

// A refusal whose page cannot be read answers nothing.
func TestARefusalThatCannotBeReadIsNoAnswer(t *testing.T) {
	port, _ := serveTLS(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("packed"))
	}))
	res := runOn(t, withBudget(&stepBudget{}, requestsOf(t, "http", 1, keysMatch)), port, "127.0.0.1")
	if res.Stopped != engine.StopRefused || res.Counts[engine.CountCompressed] != 1 {
		t.Errorf("stopped %q, counts %v; want %q", res.Stopped, res.Counts, engine.StopRefused)
	}
}

// Only 401 and 403 say that a door is closed, and only to a template that
// reads the status.
func TestAnswersStatus(t *testing.T) {
	word, regex, status := Matcher{Type: "word"}, Matcher{Type: "regex"}, Matcher{Type: "status"}
	for code, want := range map[int]bool{400: false, 401: true, 402: false, 403: true, 404: false, 429: false, 503: false} {
		if got := answersStatus([]Matcher{word, status}, code); got != want {
			t.Errorf("%d, with a matcher of the status: %v, want %v", code, got, want)
		}
		if answersStatus([]Matcher{word, regex}, code) {
			t.Errorf("%d answers a template that does not read the status", code)
		}
	}
}

// The headers of an answer can be matched and extracted.
func TestHeadersOfAnAnswerAreRead(t *testing.T) {
	port, _ := serveTLS(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("X-Made-By", "fixture") }))
	tmpl := mustParse(t, keysHTTP+"    matchers:\n      - type: word\n        part: header\n        words: [\"X-Made-By: fixture\"]\n    extractors:\n      - type: kval\n        kval: [\"x_made_by\"]\n")
	f := hasRule(runOn(t, withBudget(&stepBudget{}, tmpl), port, "127.0.0.1"), "k")
	if f == nil || f.Title != "k [found: fixture]" {
		t.Errorf("finding = %+v, want one that names the header", f)
	}
}

// A finding has the ID, the title, the severity and the places of what was
// matched. The same page twice is one finding with two places.
func TestAFindingSaysWhatMatchedAndWhere(t *testing.T) {
	port, _ := serveTLS(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("admin panel v1.4")) }))
	at := "https://127.0.0.1:" + strconv.Itoa(port)
	const match = "    matchers:\n      - type: word\n        words: [\"admin\"]\n"
	for _, tt := range []struct {
		name, tmpl, rule, path, title string
		severity                      finding.Severity
		places                        []string
	}{
		{"with an extracted value", httpTmpl, "missing-admin-page", "/admin", "Admin page exposed [found: v1.4]", finding.SeverityMedium, []string{at + "/admin"}},
		{"with no name and an unknown severity", "id: bare\ninfo:\n  severity: odd\nhttp:\n" + oneRequest["http"] + match, "bare", "/a", "bare", finding.SeverityUnrated, []string{at + "/a"}},
		{"the same page twice", keysHead + "http:\n" + strings.Repeat(oneRequest["http"]+match, 2), "k", "/a", "k", finding.SeverityInfo, []string{at + "/a", at + "/a"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			res := runOn(t, withBudget(&stepBudget{}, mustParse(t, tt.tmpl)), port, "127.0.0.1")
			if len(res.Findings) != 1 {
				t.Fatalf("%d findings, want 1", len(res.Findings))
			}
			f := res.Findings[0]
			id, err := finding.ID(finding.KindWeb, tt.rule, "127.0.0.1", "web:"+tt.path)
			if err != nil {
				t.Fatal(err)
			}
			var places []string
			for _, l := range f.Locations {
				places = append(places, l.URL)
			}
			if f.ID != id || f.Rule != tt.rule || f.Title != tt.title || f.Severity != tt.severity || !slices.Equal(places, tt.places) {
				t.Errorf("finding = %+v; want ID %s, title %q, severity %v and places %q", f, id, tt.title, tt.severity, tt.places)
			}
		})
	}
	// A kind whose ID is made elsewhere gives no finding, not one without an ID.
	r := &run{found: map[string]*finding.Finding{}}
	r.record(&Template{ID: "k"}, finding.KindSecret, nil, nil, response{}, "", "")
	if len(r.found) != 0 {
		t.Errorf("a finding without an ID: %v", r.found)
	}
}

// A URL is sent only when its scheme, host and port are those of the target.
func TestRequestPath(t *testing.T) {
	for _, tt := range []struct {
		url, path, host string
		ok              bool
	}{
		{"/a?b=c", "/a?b=c", "h.example", true},
		{"a", "", "", false},
		{"", "", "", false},
		{"https://h.example", "/", "h.example", true},
		{"https://h.example/a", "/a", "h.example", true},
		{"HTTPS://H.Example/a", "/a", "h.example", true},
		{"https://h.example:443/a", "/a", "h.example", true},
		{"https://h.example:22/a", "", "", false},
		{"https://h.example:8443/a", "", "", false},
		{"https://h.example:/a", "", "", false},
		{"http://h.example/a", "", "", false},
		{"https://a.example/a", "", "", false},
		{"https://z.example/a", "", "", false},
		{"https:///a", "", "", false},
		{"://h.example/a", "", "", false},
	} {
		path, host, ok := requestPath(tt.url, "h.example", "https", 443)
		if path != tt.path || host != tt.host || ok != tt.ok {
			t.Errorf("requestPath(%q) = %q, %q, %v; want %q, %q, %v", tt.url, path, host, ok, tt.path, tt.host, tt.ok)
		}
	}
}

// An IPv6 address is the target with and without its brackets, and nothing
// else is, also when its end looks like the port.
func TestRequestPathOfAnIPv6Address(t *testing.T) {
	for _, tt := range []struct {
		host, url string
		ok        bool
	}{
		{"2001:db8::1", "https://[2001:db8::1]/a", true},
		{"2001:db8::1", "https://[2001:DB8::1]:443/a", true},
		{"2001:db8::1", "https://2001:db8::1/a", true},
		{"2001:db8::1", "https://2001:db8::1:443/a", true},
		{"2001:db8::443", "https://[2001:db8::443]/a", true},
		{"2001:db8::443", "https://2001:db8::443/a", true},
		{"2001:db8::1", "https://[2001:db8::1]:8443/a", false},
		{"2001:db8::1", "https://[2001:db8::2]/a", false},
		{"2001:db8::1", "https://2001:db8::2/a", false},
		{"2001:db8::1", "https://[2001:db8::1/a", false},
		{"h.example", "https://[h.example]/a", false},
	} {
		path, host, ok := requestPath(tt.url, tt.host, "https", 443)
		if ok != tt.ok || ok && (path != "/a" || host != tt.host) {
			t.Errorf("requestPath(%q) for %s = %q, %q, %v; want %v", tt.url, tt.host, path, host, ok, tt.ok)
		}
	}
}

// A template sends the same requests to an IPv6 address as to any other.
func TestAnIPv6AddressGetsEveryPath(t *testing.T) {
	const paths = `["{{BaseURL}}/a", "{{RootURL}}/b", "https://{{Hostname}}/c", "https://{{Host}}/d", "https://{{Host}}:{{Port}}/e", "/f"]`
	tmpl := mustParse(t, keysHead+"http:\n  - path: "+paths+"\n    matchers:\n      - type: status\n        status: [200]\n")
	for host, want := range map[string]struct{ header, place string }{
		"127.0.0.1": {"127.0.0.1", "https://127.0.0.1"},
		"::1":       {"[::1]", "https://[::1]"},
	} {
		for _, port := range []int{443, 8443} {
			asked := make(chan string, 6)
			fixture, _ := serveTLS(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { asked <- r.Host + r.RequestURI }))
			e := withBudget(&stepBudget{}, tmpl)
			// Not every machine has ::1, so the fixture stands in for it.
			dial, address := e.dial, net.JoinHostPort(host, strconv.Itoa(port))
			e.dial = func(ctx context.Context, network, got string) (net.Conn, error) {
				if got != address {
					t.Errorf("connects to %s, want %s", got, address)
				}
				return dial(ctx, network, "127.0.0.1:"+strconv.Itoa(fixture))
			}
			res := runOn(t, e, port, host)
			place := want.place
			if port != 443 {
				place += ":" + strconv.Itoa(port)
			}
			var got, places, wantGot, wantPlaces []string
			for len(asked) > 0 {
				got = append(got, <-asked)
			}
			for _, f := range res.Findings {
				places = append(places, f.Locations[0].URL)
			}
			slices.Sort(places)
			for _, path := range []string{"/a", "/b", "/c", "/d", "/e", "/f"} {
				wantGot, wantPlaces = append(wantGot, want.header+path), append(wantPlaces, place+path)
			}
			if !slices.Equal(got, wantGot) || !slices.Equal(places, wantPlaces) || res.Counts[engine.CountUnsupported] != 0 || res.Counts[engine.CountNotSeen] != 0 {
				t.Errorf("%s port %d: asked %q, places %q, counts %v; want %q and %q", host, port, got, places, res.Counts, wantGot, wantPlaces)
			}
		}
	}
}

// The port stands in a place only when it is not the one of HTTPS.
func TestHostURL(t *testing.T) {
	for _, tt := range []struct {
		host string
		port int
		want string
	}{
		{"h.example", 443, "h.example"}, {"h.example", 80, "h.example:80"}, {"h.example", 8443, "h.example:8443"}, {"::1", 443, "[::1]"}, {"::1", 8443, "[::1]:8443"},
	} {
		if got := hostURL(tt.host, tt.port); got != tt.want {
			t.Errorf("hostURL(%s, %d) = %s, want %s", tt.host, tt.port, got, tt.want)
		}
	}
}
