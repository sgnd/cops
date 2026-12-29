package template

import (
	"context"
	"net"
	"testing"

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
	res, err := e.Run(context.Background(), engine.Target{Root: "127.0.0.1", Kinds: []finding.Kind{finding.KindService}})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if hasRule(res, "dns-answer") == nil {
		t.Fatalf("the dns template gave no finding: %+v", res.Findings)
	}
}
