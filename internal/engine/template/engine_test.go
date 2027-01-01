package template

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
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
			res := runOn(t, New(Config{OnlyLoopback: true, Templates: []*Template{mustParse(t, tmpl)}}), port, "127.0.0.1")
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
