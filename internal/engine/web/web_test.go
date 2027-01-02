package web

import (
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
	"sync/atomic"
	"testing"
	"time"

	"github.com/sgnd/cops/internal/egress"
	"github.com/sgnd/cops/internal/engine"
	"github.com/sgnd/cops/internal/finding"
)

// A web check against a host the scope does not allow is refused by the
// egress guard: no connection reaches the host, and the kind is left
// incomplete so it never looks clean.
func TestGateRefusesUngrantedHost(t *testing.T) {
	port, accepted := serve(t, baseConfig(t, validCert(t)), ok200(nil))
	// The scope allows a documentation range, not loopback, so the resolved
	// 127.0.0.1 is outside it.
	e := New(Config{Allow: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}})
	res := run(t, e, "127.0.0.1", port)
	if len(res.Findings) != 0 {
		t.Errorf("findings against an ungranted host: %v", res.Findings)
	}
	if n := accepted.Load(); n != 0 {
		t.Errorf("the host was reached %d times; a web check must not reach an ungranted host", n)
	}
	if res.Counts[engine.CountNotSeen] == 0 {
		t.Errorf("a blocked egress is not counted as not seen: %v", res.Counts)
	}
}

// With this machine's loopback scope, a web check does reach a loopback
// server, so the gate lets through what it should.
func TestLoopbackScopeReachesTheServer(t *testing.T) {
	port, accepted := serve(t, baseConfig(t, validCert(t)), ok200(nil))
	e := New(Config{OnlyLoopback: true})
	run(t, e, "127.0.0.1", port)
	if accepted.Load() == 0 {
		t.Error("the loopback server was never reached")
	}
}

// OnlyLoopback refuses a host that is not this machine, before any connection.
func TestOnlyLoopbackRefusesAnotherMachine(t *testing.T) {
	e := New(Config{OnlyLoopback: true})
	e.port = 1
	if _, err := e.Run(context.Background(), engine.Target{Root: "203.0.113.7", Kinds: bothKinds}); err != errLoopback {
		t.Errorf("Run of another machine = %v, want errLoopback", err)
	}
}

// A response that sets every security header and a strong CSP gives no web
// finding; a weak protocol is not reported when the server speaks only 1.2+.
func TestCleanResponseHasNoWebFinding(t *testing.T) {
	cfg := baseConfig(t, validCert(t))
	cfg.MinVersion = tls.VersionTLS12
	headers := http.Header{
		"Strict-Transport-Security": {"max-age=31536000; includeSubDomains"},
		"X-Content-Type-Options":    {"nosniff"},
		"X-Frame-Options":           {"DENY"},
		"Referrer-Policy":           {"strict-origin-when-cross-origin"},
		"Permissions-Policy":        {"geolocation=()"},
		"Content-Security-Policy":   {"default-src 'self'; script-src 'self'"},
	}
	port, _ := serve(t, cfg, ok200(headers))
	res := run(t, New(Config{OnlyLoopback: true}), "127.0.0.1", port)
	if has(res, "web-missing-hsts") || has(res, "web-missing-csp") || has(res, "web-weak-csp") ||
		has(res, "web-missing-frame-options") || has(res, "web-missing-content-type-options") ||
		has(res, "web-missing-referrer-policy") || has(res, "web-missing-permissions-policy") {
		t.Errorf("a clean response still has a web finding: %v", rules(res))
	}
	if has(res, "tls-weak-protocol") {
		t.Errorf("a TLS 1.2+ server is reported as weak protocol: %v", rules(res))
	}
}

// An interim answer stands before the final one, and has none of its headers.
func TestAnInterimAnswerIsPassedOver(t *testing.T) {
	port, _ := serve(t, baseConfig(t, validCert(t)), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.WriteHeader(http.StatusForbidden)
	}))
	res := run(t, New(Config{OnlyLoopback: true}), "127.0.0.1", port)
	if has(res, "web-missing-referrer-policy") || res.Counts[engine.CountRefused] != 1 || res.Counts[engine.CountUnreadable] != 0 {
		t.Errorf("the final answer was not judged: %v, counts %v", rules(res), res.Counts)
	}
}

// A bare response (no security headers, no CSP) gives a finding for each
// missing header and the missing policy.
func TestMissingHeadersAreFound(t *testing.T) {
	port, _ := serve(t, baseConfig(t, validCert(t)), ok200(nil))
	res := run(t, New(Config{OnlyLoopback: true}), "127.0.0.1", port)
	for _, rule := range []string{
		"web-missing-hsts", "web-missing-content-type-options", "web-missing-frame-options",
		"web-missing-referrer-policy", "web-missing-permissions-policy", "web-missing-csp",
	} {
		if !has(res, rule) {
			t.Errorf("a bare response lacks the finding %s: %v", rule, rules(res))
		}
	}
	for _, f := range res.Findings {
		if f.Kind == finding.KindWeb {
			if f.Reachable != finding.ReachableYes || len(f.Locations) != 1 || f.Locations[0].URL == "" || f.OWASP == "" || f.CWE == "" {
				t.Errorf("web finding is not well formed: %+v", f)
			}
		}
	}
}

// A weak CSP (unsafe-inline) is reported even when the header is present.
func TestWeakCSPIsFound(t *testing.T) {
	headers := http.Header{"Content-Security-Policy": {"default-src 'self'; script-src 'self' 'unsafe-inline'"}}
	port, _ := serve(t, baseConfig(t, validCert(t)), ok200(headers))
	res := run(t, New(Config{OnlyLoopback: true}), "127.0.0.1", port)
	if !has(res, "web-weak-csp") || has(res, "web-missing-csp") {
		t.Errorf("a weak CSP was not reported as weak: %v", rules(res))
	}
}

// An expired certificate is a TLS finding; a valid-window but self-signed one
// is untrusted; one ending soon is reported as such.
func TestCertificateFindings(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		name                string
		notBefore, notAfter time.Time
		want, absent        string
	}{
		{"expired", now.Add(-48 * time.Hour), now.Add(-24 * time.Hour), "tls-cert-expired", "tls-cert-untrusted"},
		{"not yet valid", now.Add(24 * time.Hour), now.Add(240 * time.Hour), "tls-cert-not-yet-valid", "tls-cert-expired"},
		{"untrusted", now.Add(-24 * time.Hour), now.Add(240 * 24 * time.Hour), "tls-cert-untrusted", "tls-cert-expired"},
		{"expiring soon", now.Add(-24 * time.Hour), now.Add(10 * 24 * time.Hour), "tls-cert-expiring-soon", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			port, _ := serve(t, baseConfig(t, cert(t, tt.notBefore, tt.notAfter)), ok200(nil))
			e := New(Config{OnlyLoopback: true})
			e.now = func() time.Time { return now }
			res := run(t, e, "127.0.0.1", port)
			if !has(res, tt.want) {
				t.Errorf("want %s, got %v", tt.want, rules(res))
			}
			if tt.absent != "" && has(res, tt.absent) {
				t.Errorf("did not want %s, got %v", tt.absent, rules(res))
			}
		})
	}
}

// A server that still speaks TLS 1.1, even when it prefers 1.3, is caught by
// the capped probe.
func TestWeakProtocolProbe(t *testing.T) {
	cfg := baseConfig(t, validCert(t))
	cfg.MinVersion = tls.VersionTLS10
	cfg.MaxVersion = tls.VersionTLS13
	port, _ := serve(t, cfg, ok200(nil))
	res := run(t, New(Config{OnlyLoopback: true}), "127.0.0.1", port)
	if !has(res, "tls-weak-protocol") {
		t.Errorf("a server that accepts TLS 1.1 was not flagged: %v", rules(res))
	}
}

// A server that accepts a weak cipher is caught by the cipher probe.
func TestWeakCipherProbe(t *testing.T) {
	cfg := baseConfig(t, validCert(t))
	cfg.MinVersion = tls.VersionTLS10
	cfg.MaxVersion = tls.VersionTLS12
	// A strong cipher for the main handshake, plus a weak one the probe can
	// elicit, as a server that still allows an old cipher would have.
	cfg.CipherSuites = []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
	}
	port, _ := serve(t, cfg, ok200(nil))
	res := run(t, New(Config{OnlyLoopback: true}), "127.0.0.1", port)
	if !has(res, "tls-weak-cipher") {
		t.Errorf("a server that accepts a weak cipher was not flagged: %v", rules(res))
	}
}

// A page that refuses is counted, so its headers are not taken for those of
// the application. They are still judged, and the check is complete.
func TestAPageThatRefusesIsCounted(t *testing.T) {
	for status, want := range map[int]int{200: 0, 404: 0, 401: 1, 403: 1, 429: 1, 500: 1, 503: 1} {
		port, _ := serve(t, baseConfig(t, validCert(t)), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
		res := run(t, New(Config{OnlyLoopback: true}), "127.0.0.1", port)
		if res.Counts[engine.CountRefused] != want || res.Counts[engine.CountUnreadable] != 0 || res.Stopped != "" || !has(res, "web-missing-csp") {
			t.Errorf("status %d: counts %v, stopped %q, findings %v; want refused %d", status, res.Counts, res.Stopped, rules(res), want)
		}
	}
}

// An offer of an old version or of a weak cipher that gets no answer is
// counted, and the check stays complete. A refusal, by an alert, by ending the
// connection or by picking a version that was not offered, is an answer and is
// not counted.
func TestAnOfferWithoutAnAnswerIsCounted(t *testing.T) {
	// The main offer goes up to TLS 1.3, that of the weak ciphers up to 1.2,
	// that of the old versions up to 1.1.
	old := func(h *tls.ClientHelloInfo) bool { return !slices.Contains(h.SupportedVersions, tls.VersionTLS12) }
	weak := func(h *tls.ClientHelloInfo) bool {
		return !old(h) && !slices.Contains(h.SupportedVersions, tls.VersionTLS13)
	}
	hold := make(chan struct{})
	silent := func(*tls.ClientHelloInfo) { <-hold }
	refuse := func(*tls.ClientHelloInfo) {}
	hangUp := func(h *tls.ClientHelloInfo) { _ = h.Conn.Close() }
	reset := func(h *tls.ClientHelloInfo) {
		if c, ok := h.Conn.(*net.TCPConn); ok {
			_ = c.SetLinger(0) // the close then sends a reset
		}
		_ = h.Conn.Close()
	}
	// A server hello with a version that was not offered: 3.minor, no session,
	// one cipher, no extension.
	picks := func(minor byte) func(*tls.ClientHelloInfo) {
		return func(h *tls.ClientHelloInfo) {
			hello := append([]byte{22, 3, 3, 0, 42, 2, 0, 0, 38, 3, minor}, make([]byte, 32)...)
			_, _ = h.Conn.Write(append(hello, 0, 0xc0, 0x2b, 0))
		}
	}
	for _, tt := range []struct {
		name            string
		at              func(*tls.ClientHelloInfo) bool
		do              func(*tls.ClientHelloInfo)
		oldTLS, ciphers int
	}{
		{"silent to an old version", old, silent, 1, 0},
		{"silent to a weak cipher", weak, silent, 0, 1},
		{"refuses an old version", old, refuse, 0, 0},
		{"refuses a weak cipher", weak, refuse, 0, 0},
		{"hangs up on an old version", old, hangUp, 0, 0},
		{"hangs up on a weak cipher", weak, hangUp, 0, 0},
		{"resets an old version", old, reset, 0, 0},
		{"resets a weak cipher", weak, reset, 0, 0},
		{"picks TLS 1.2 for an old version", old, picks(3), 0, 0},
		{"picks TLS 1.3 for a weak cipher", weak, picks(4), 0, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := baseConfig(t, validCert(t))
			cfg.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
				if tt.at(h) {
					tt.do(h)
					return nil, errors.New("not this offer")
				}
				return nil, nil
			}
			port, _ := serve(t, cfg, ok200(nil))
			e := New(Config{OnlyLoopback: true})
			dial := e.dial
			e.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
				conn, err := dial(ctx, network, address)
				if err != nil {
					return nil, err
				}
				return hastyConn{conn}, nil
			}
			res := run(t, e, "127.0.0.1", port)
			if res.Counts[engine.CountOldTLS] != tt.oldTLS || res.Counts[engine.CountWeakCipher] != tt.ciphers || res.Counts[engine.CountNotSeen] != 0 {
				t.Errorf("counts = %v, want old versions %d, weak ciphers %d", res.Counts, tt.oldTLS, tt.ciphers)
			}
			if has(res, "tls-weak-protocol") || has(res, "tls-weak-cipher") {
				t.Errorf("an offer that was not accepted is a finding: %v", rules(res))
			}
		})
	}
	close(hold)
}

// An offer whose connection cannot be made was never put to the host.
func TestAnOfferThatIsNotMadeIsCounted(t *testing.T) {
	port, _ := serve(t, baseConfig(t, validCert(t)), ok200(nil))
	e := New(Config{OnlyLoopback: true})
	dial, n := e.dial, 0
	e.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		if n++; n > 1 { // the main connection is the first
			return nil, errors.New("no route to host")
		}
		return dial(ctx, network, address)
	}
	res := run(t, e, "127.0.0.1", port)
	if res.Counts[engine.CountOldTLS] != 1 || res.Counts[engine.CountWeakCipher] != 1 || res.Counts[engine.CountNotSeen] != 0 {
		t.Errorf("counts = %v, want both offers counted", res.Counts)
	}
}

// --- helpers ---

var bothKinds = []finding.Kind{finding.KindWeb, finding.KindTLS}

func run(t *testing.T, e *Engine, root string, port int) engine.Result {
	t.Helper()
	e.port = port
	res, err := e.Run(context.Background(), engine.Target{Root: root, Kinds: bothKinds})
	if err != nil {
		t.Fatalf("Run(%s) error: %v", root, err)
	}
	return res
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

func ok200(h http.Header) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		for k, vs := range h {
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(http.StatusOK)
	}
}

// countingListener records how many connections were accepted, to prove an
// ungranted host is never reached.
type countingListener struct {
	net.Listener
	n *atomic.Int32
}

func (c countingListener) Accept() (net.Conn, error) {
	conn, err := c.Listener.Accept()
	if err == nil {
		c.n.Add(1)
	}
	return conn, err
}

func serve(t *testing.T, cfg *tls.Config, h http.Handler) (int, *atomic.Int32) {
	t.Helper()
	base, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return serveOn(t, base, cfg, h)
}

func serveOn(t *testing.T, base net.Listener, cfg *tls.Config, h http.Handler) (int, *atomic.Int32) {
	t.Helper()
	n := &atomic.Int32{}
	l := tls.NewListener(countingListener{base, n}, cfg)
	srv := &http.Server{Handler: h}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	return base.Addr().(*net.TCPAddr).Port, n
}

func baseConfig(t *testing.T, c tls.Certificate) *tls.Config {
	t.Helper()
	return &tls.Config{Certificates: []tls.Certificate{c}}
}

func validCert(t *testing.T) tls.Certificate {
	return cert(t, time.Now().Add(-time.Hour), time.Now().Add(365*24*time.Hour))
}

func cert(t *testing.T, notBefore, notAfter time.Time) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// hastyConn gives up on its peer after a second, so a test need not wait for
// the timeout of the check.
type hastyConn struct{ net.Conn }

func (c hastyConn) SetDeadline(time.Time) error {
	return c.Conn.SetDeadline(time.Now().Add(time.Second))
}

// A host that takes the request and never answers it leaves the web kind
// incomplete: its headers were not checked.
func TestHeadersThatDoNotComeAreCounted(t *testing.T) {
	hold := make(chan struct{})
	port, _ := serve(t, baseConfig(t, validCert(t)), http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-hold }))
	t.Cleanup(func() { close(hold) })
	e := New(Config{OnlyLoopback: true})
	e.port = port
	dial := e.dial
	e.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return hastyConn{conn}, nil
	}
	res, err := e.Run(context.Background(), engine.Target{Root: "127.0.0.1", Kinds: []finding.Kind{finding.KindWeb}})
	if err != nil || res.Counts[engine.CountUnreadable] != 1 {
		t.Errorf("counts = %v, %v; want unreadable 1", res.Counts, err)
	}
}

// So does a host that closes the connection in place of its headers.
func TestHeadersOfAClosedConnectionAreCounted(t *testing.T) {
	port, _ := serve(t, baseConfig(t, validCert(t)), http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }))
	if res := run(t, New(Config{OnlyLoopback: true}), "127.0.0.1", port); res.Counts[engine.CountUnreadable] != 1 {
		t.Errorf("counts = %v, want unreadable 1", res.Counts)
	}
}

// A host with no way to it was not checked. One that refuses the connection
// has no HTTPS there.
func TestAHostWithNoWayToItIsNotSeen(t *testing.T) {
	for _, tt := range []struct {
		name string
		err  error
		want engine.Count
	}{
		{"no route", errors.New("no route to host"), engine.CountNotSeen},
		{"refused", egress.ConnRefused, engine.CountNoAnswer},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := New(Config{OnlyLoopback: true})
			e.dial = func(context.Context, string, string) (net.Conn, error) { return nil, tt.err }
			if res := run(t, e, "127.0.0.1", 443); res.Counts[tt.want] != 1 || res.Counts[engine.CountNotSeen]+res.Counts[engine.CountNoAnswer] != 1 {
				t.Errorf("counts = %v, want %s 1", res.Counts, tt.want)
			}
		})
	}
}

// A host that breaks off the TLS handshake has HTTPS, and nothing of it was
// checked. Only an answer that is not TLS shows that there is none.
func TestABrokenHandshakeIsNotSeen(t *testing.T) {
	for _, tt := range []struct {
		name, answer string
		want         engine.Count
	}{
		{"a TLS alert", "\x15\x03\x03\x00\x02\x02\x70", engine.CountNotSeen}, // fatal, unrecognized name
		{"closed without an answer", "", engine.CountNotSeen},
		{"not TLS", "HTTP/1.0 400 Bad Request\r\n\r\n", engine.CountNoAnswer},
	} {
		t.Run(tt.name, func(t *testing.T) {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = l.Close() })
			go func() {
				for {
					conn, err := l.Accept()
					if err != nil {
						return
					}
					_, _ = conn.Read(make([]byte, 4096))
					_, _ = conn.Write([]byte(tt.answer))
					_ = conn.(*net.TCPConn).CloseWrite()
					_, _ = io.Copy(io.Discard, conn) // until the client closes, so no reset overtakes the answer
					_ = conn.Close()
				}
			}()
			res := run(t, New(Config{OnlyLoopback: true}), "127.0.0.1", l.Addr().(*net.TCPAddr).Port)
			if res.Counts[tt.want] != 1 || res.Counts[engine.CountNotSeen]+res.Counts[engine.CountNoAnswer] != 1 {
				t.Errorf("counts = %v, want %s 1", res.Counts, tt.want)
			}
		})
	}
}

// The page of an IPv6 address is read as any other, and a finding names the
// address as a URL does.
func TestThePageOfAnIPv6AddressIsRead(t *testing.T) {
	l, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skipf("this system has no address ::1: %v", err)
	}
	hosts := make(chan string, 1)
	serveOn(t, l, baseConfig(t, validCert(t)), http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { hosts <- r.Host }))
	e := New(Config{OnlyLoopback: true})
	dial := e.dial
	e.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != "[::1]:443" {
			t.Errorf("connects to %s, want [::1]:443", address)
		}
		return dial(ctx, network, l.Addr().String()) // a test cannot listen on 443
	}
	res := run(t, e, "::1", 443)
	if res.Counts[engine.CountUnreadable] != 0 || !has(res, "web-missing-csp") || !has(res, "tls-cert-untrusted") {
		t.Fatalf("findings %v, counts %v; want those of the page and of the certificate", rules(res), res.Counts)
	}
	if host := <-hosts; host != "[::1]" {
		t.Errorf("the page was asked of %s, want [::1]", host)
	}
	for _, f := range res.Findings {
		if f.Locations[0].URL != "https://[::1]" {
			t.Errorf("%s is at %s, want https://[::1]", f.Rule, f.Locations[0].URL)
		}
	}
}
