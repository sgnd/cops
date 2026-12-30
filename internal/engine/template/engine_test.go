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
	"sync/atomic"
	"testing"
	"time"

	"github.com/sgnd/cops/internal/engine"
	"github.com/sgnd/cops/internal/finding"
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
	if res.Counts[engine.CountRequests] > 5 {
		t.Errorf("requests counted = %d, past the budget", res.Counts[engine.CountRequests])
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
