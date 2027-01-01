package template

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/cops/internal/engine"
	"github.com/sgnd/cops/internal/finding"
)

// A tcp template sends its input over a guarded connection and matches the
// banner the service returns: the match becomes one service finding.
func TestTCPMatchAgainstFixture(t *testing.T) {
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
			buf := make([]byte, 16)
			_, _ = conn.Read(buf)
			_, _ = conn.Write([]byte("SSH-2.0-OpenSSH_7.4 banner"))
			_ = conn.Close()
		}
	}()
	tcpTmpl := "id: ssh-banner\ninfo:\n  name: SSH banner\n  severity: info\ntcp:\n  - inputs:\n      - data: \"hello\\r\\n\"\n    matchers:\n      - type: word\n        words:\n          - \"OpenSSH\"\n"
	e := New(Config{OnlyLoopback: true, Templates: []*Template{mustParse(t, tcpTmpl)}})
	port := l.Addr().(*net.TCPAddr).Port
	res := runOn(t, e, port, "127.0.0.1")
	f := hasRule(res, "ssh-banner")
	if f == nil {
		t.Fatalf("the tcp template gave no finding: %+v", res.Findings)
	}
	if f.Kind != finding.KindService {
		t.Errorf("tcp finding kind = %s, want service", f.Kind)
	}
}

// An ssl template matches against the certificate the host presents: the
// handshake goes through the guard and the match becomes a tls finding.
func TestSSLMatchAgainstCertificate(t *testing.T) {
	port, accepted := serveTLS(t, nil)
	sslTmpl := "id: cert-cn\ninfo:\n  name: Certificate CN\n  severity: info\nssl:\n  - matchers:\n      - type: word\n        words:\n          - \"localhost\"\n"
	e := New(Config{OnlyLoopback: true, Templates: []*Template{mustParse(t, sslTmpl)}})
	res := runOn(t, e, port, "127.0.0.1")
	if accepted.Load() == 0 {
		t.Fatal("the TLS host was never reached")
	}
	f := hasRule(res, "cert-cn")
	if f == nil {
		t.Fatalf("the ssl template gave no finding: %+v", res.Findings)
	}
	if f.Kind != finding.KindTLS {
		t.Errorf("ssl finding kind = %s, want tls", f.Kind)
	}
}

// oneReply ends after the first reply. A UDP connection has no end, so the
// engine reads on until the deadline of the request, which takes ten seconds.
type oneReply struct {
	net.Conn
	read bool
}

func (c *oneReply) Read(p []byte) (int, error) {
	if c.read {
		return 0, io.EOF
	}
	c.read = true
	return c.Conn.Read(p)
}

// A dns template sends its query over a guarded UDP connection and matches the
// reply bytes. The query goes to the engine's dns port, overridden here so the
// test needs no privilege.
func TestDNSMatchGuarded(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n == 0 {
				continue
			}
			// A canned reply that holds a word the template matches.
			_, _ = pc.WriteTo([]byte("ANSWER cops-dns-reply"), addr)
		}
	}()
	dnsTmpl := "id: dns-answer\ninfo:\n  name: DNS answer\n  severity: info\ndns:\n  - name:\n      - \"example.test\"\n    matchers:\n      - type: word\n        words:\n          - \"cops-dns-reply\"\n"
	e := New(Config{OnlyLoopback: true, Templates: []*Template{mustParse(t, dnsTmpl)}})
	port := pc.LocalAddr().(*net.UDPAddr).Port
	e.dnsPort = port
	e.port = port // unused by dns, but set for completeness
	dial := e.dial
	e.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(ctx, network, address)
		return &oneReply{Conn: conn}, err
	}
	res, err := e.Run(context.Background(), engine.Target{Root: "127.0.0.1", Kinds: []finding.Kind{finding.KindService}})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if hasRule(res, "dns-answer") == nil {
		t.Fatalf("the dns template gave no finding: %+v", res.Findings)
	}
}

// A tcp template sends its inputs as they are, in order and with their
// variables filled in; a dns template sends a question for its name. A reply
// is a finding only when the matchers hold, and no finding is not "not seen".
func TestWhatANetRequestSendsAndFinds(t *testing.T) {
	const question = "\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x07example\x00\x00\x01\x00\x01"
	for _, tt := range []struct{ name, tmpl, sent string }{
		{"tcp", keysHead + "tcp:\n  - inputs:\n      - data: \"to {{Host}}\\r\\n\"\n      - data: \"end\"\n" + keysMatch, "to 127.0.0.1\r\nend"},
		{"dns", keysDNS + keysMatch, question},
	} {
		for reply, findings := range map[string]int{"x": 1, "y": 0} {
			t.Run(tt.name+", "+reply, func(t *testing.T) {
				conn := &fakeConn{reply: strings.NewReader(reply)}
				e := withBudget(&stepBudget{}, mustParse(t, tt.tmpl))
				e.dial = func(context.Context, string, string) (net.Conn, error) { return conn, nil }
				res := runOn(t, e, 8443, "127.0.0.1")
				if got := conn.wrote.String(); got != tt.sent {
					t.Errorf("sent %q, want %q", got, tt.sent)
				}
				if len(res.Findings) != findings || res.Counts[engine.CountNotSeen] != 0 || res.Counts[engine.CountRequests] != 1 {
					t.Fatalf("%d findings, counts %v; want %d, and one request that was seen", len(res.Findings), res.Counts, findings)
				}
				if findings == 1 {
					wantPlace(t, res.Findings[0], "https://127.0.0.1:8443")
				}
			})
		}
	}
}

// An ssl template finds nothing in a certificate without its word.
func TestSSLMatchesOnlyItsWord(t *testing.T) {
	port, _ := serveTLS(t, nil)
	for word, findings := range map[string]int{"dns: localhost": 1, "dns: other": 0} {
		tmpl := mustParse(t, keysSSL+"    matchers:\n      - type: word\n        words:\n          - \""+word+"\"\n")
		res := runOn(t, withBudget(&stepBudget{}, tmpl), port, "127.0.0.1")
		if len(res.Findings) != findings || res.Counts[engine.CountNotSeen] != 0 || res.Counts[engine.CountRequests] != 1 {
			t.Fatalf("%s: %d findings, counts %v; want %d, and one request that was seen", word, len(res.Findings), res.Counts, findings)
		}
		if findings == 1 {
			wantPlace(t, res.Findings[0], "https://127.0.0.1:"+strconv.Itoa(port))
		}
	}
}

func wantPlace(t *testing.T, f finding.Finding, url string) {
	t.Helper()
	if len(f.Locations) != 1 || f.Locations[0].URL != url {
		t.Errorf("places = %+v, want %s alone", f.Locations, url)
	}
}

// The text that an ssl template is matched against, with and without a
// certificate.
func TestTLSStateText(t *testing.T) {
	st := tls.ConnectionState{Version: tls.VersionTLS12, CipherSuite: tls.TLS_AES_128_GCM_SHA256}
	const head = "version: 303\ncipher: 1301\n"
	if got := tlsStateText(st); got != head {
		t.Errorf("without a certificate: %q, want %q", got, head)
	}
	st.PeerCertificates = []*x509.Certificate{{
		Subject:  pkix.Name{CommonName: "h.example"},
		Issuer:   pkix.Name{CommonName: "an issuer"},
		DNSNames: []string{"h.example", "www.h.example"},
		NotAfter: time.Date(2030, 1, 2, 5, 4, 5, 0, time.FixedZone("", 2*60*60)),
	}}
	want := head + "subject: CN=h.example\nissuer: CN=an issuer\ndns: h.example\ndns: www.h.example\nnot_after: 2030-01-02T03:04:05Z\n"
	if got := tlsStateText(st); got != want {
		t.Errorf("with a certificate: %q, want %q", got, want)
	}
}
