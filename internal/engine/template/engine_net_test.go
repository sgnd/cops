package template

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"net"
	"os"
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

// A dns template sends its query over a guarded UDP connection and matches the
// reply bytes, without waiting for more than the one reply. The query goes to the engine's dns port, overridden here so the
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
			// A reply that holds a word the template matches.
			_, _ = pc.WriteTo(dnsReply(buf[:n], "cops-dns-reply"), addr)
		}
	}()
	dnsTmpl := "id: dns-answer\ninfo:\n  name: DNS answer\n  severity: info\ndns:\n  - name:\n      - \"example.test\"\n    matchers:\n      - type: word\n        words:\n          - \"cops-dns-reply\"\n"
	e := New(Config{OnlyLoopback: true, Templates: []*Template{mustParse(t, dnsTmpl)}})
	port := pc.LocalAddr().(*net.UDPAddr).Port
	e.dnsPort = port
	e.port = port // unused by dns, but set for completeness
	start := time.Now()
	res, err := e.Run(context.Background(), engine.Target{Root: "127.0.0.1", Kinds: []finding.Kind{finding.KindService}})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	// The budget gives a request ten seconds, and the reply comes at once.
	if took := time.Since(start); took > 8*time.Second {
		t.Errorf("the run took %v, so it waited after the reply", took)
	}
	if hasRule(res, "dns-answer") == nil {
		t.Fatalf("the dns template gave no finding: %+v", res.Findings)
	}
}

// A tcp template sends its inputs as they are, in order and with their
// variables filled in. A reply is a finding only when the matchers hold, and
// no finding is not "not seen".
func TestTCPSendsItsInputsAndMatchesTheReply(t *testing.T) {
	tmpl := mustParse(t, keysHead+"tcp:\n  - inputs:\n      - data: \"to {{Host}}\\r\\n\"\n      - data: \"end\"\n"+keysMatch)
	for reply, findings := range map[string]int{"x": 1, "y": 0} {
		t.Run(reply, func(t *testing.T) {
			conn := &fakeConn{reply: strings.NewReader(reply)}
			e := withBudget(&stepBudget{}, tmpl)
			e.dial = func(context.Context, string, string) (net.Conn, error) { return conn, nil }
			res := runOn(t, e, 8443, "127.0.0.1")
			if got, want := conn.wrote.String(), "to 127.0.0.1\r\nend"; got != want {
				t.Errorf("sent %q, want %q", got, want)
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

// dnsReply is a reply to question, with text at its end.
func dnsReply(question []byte, text string) []byte {
	r := append(bytes.Clone(question), text...)
	r[2] |= 0x80
	return r
}

// dnsConn is a UDP connection. When the first read comes, answer says which
// datagrams arrive for the questions sent until then. After them the deadline
// passes.
type dnsConn struct {
	net.Conn  // nil: a method that is not below is not expected
	answer    func(questions [][]byte) [][]byte
	questions [][]byte
	replies   [][]byte
	answered  bool
	waited    bool // a read came when no datagram was left
}

func (c *dnsConn) Write(p []byte) (int, error) {
	c.questions = append(c.questions, bytes.Clone(p))
	return len(p), nil
}

func (c *dnsConn) Read(p []byte) (int, error) {
	if !c.answered {
		c.answered, c.replies = true, c.answer(c.questions)
	}
	if len(c.replies) == 0 {
		c.waited = true
		return 0, os.ErrDeadlineExceeded
	}
	n := copy(p, c.replies[0]) // what does not fit is lost, as with UDP
	c.replies = c.replies[1:]
	return n, nil
}

func (c *dnsConn) SetDeadline(time.Time) error { return nil }
func (c *dnsConn) Close() error                { return nil }

// runDNS runs one dns template against a host that answers with answer.
func runDNS(t *testing.T, tmpl *Template, answer func([][]byte) [][]byte) (engine.Result, *dnsConn) {
	t.Helper()
	conn := &dnsConn{answer: answer}
	e := withBudget(&stepBudget{}, tmpl)
	e.dial = func(context.Context, string, string) (net.Conn, error) { return conn, nil }
	return runOn(t, e, 8443, "127.0.0.1"), conn
}

// A dns request ends when each of its names has a reply, and no sooner. Only a
// reply with the ID of a question that is still open counts. With a name left
// at the deadline, what was found stands, and nothing found is not seen.
func TestDNSWaitsForOneReplyToEachName(t *testing.T) {
	const mark = "cops-mark"
	const names = "dns:\n  - name: [\"a.example\", \"b.example\"]\n    matchers:\n      - type: word\n        words: [\"" + mark + "\"]\n"
	const without = names + "        negative: true\n"
	otherID := func(q [][]byte, msg []byte) []byte {
		msg = bytes.Clone(msg)
		for bytes.Equal(msg[:2], q[0][:2]) || bytes.Equal(msg[:2], q[1][:2]) {
			msg[1]++
		}
		return msg
	}
	long := strings.Repeat(".", 400)
	for _, tt := range []struct {
		name, tmpl        string
		answer            func(q [][]byte) [][]byte
		findings, notSeen int
		waited            bool
	}{
		{"both, a match in the second", names, func(q [][]byte) [][]byte { return [][]byte{dnsReply(q[0], ""), dnsReply(q[1], mark)} }, 1, 0, false},
		{"both, in another order", names, func(q [][]byte) [][]byte { return [][]byte{dnsReply(q[1], ""), dnsReply(q[0], mark)} }, 1, 0, false},
		{"both, no match", names, func(q [][]byte) [][]byte { return [][]byte{dnsReply(q[0], ""), dnsReply(q[1], "")} }, 0, 0, false},
		{"both, a word that is absent", without, func(q [][]byte) [][]byte { return [][]byte{dnsReply(q[0], ""), dnsReply(q[1], "")} }, 1, 0, false},
		{"both, and long", names, func(q [][]byte) [][]byte {
			return [][]byte{dnsReply(q[0], long), dnsReply(q[1], strings.Repeat(".", 60000)+mark)}
		}, 1, 0, false},
		{"a copy of the first before the second", names, func(q [][]byte) [][]byte {
			return [][]byte{dnsReply(q[0], ""), dnsReply(q[0], ""), dnsReply(q[1], mark)}
		}, 1, 0, false},
		{"the first twice and no second", names, func(q [][]byte) [][]byte { return [][]byte{dnsReply(q[0], ""), dnsReply(q[0], "")} }, 0, 1, true},
		{"no second, a match in the first", names, func(q [][]byte) [][]byte { return [][]byte{dnsReply(q[0], mark)} }, 1, 0, true},
		{"no second, a word that is absent", without, func(q [][]byte) [][]byte { return [][]byte{dnsReply(q[0], "")} }, 0, 1, true},
		{"none", without, func([][]byte) [][]byte { return nil }, 0, 1, true},
		{"an unknown ID", names, func(q [][]byte) [][]byte {
			return [][]byte{otherID(q, dnsReply(q[0], mark)), dnsReply(q[0], ""), dnsReply(q[1], "")}
		}, 0, 0, false},
		{"a question", names, func(q [][]byte) [][]byte {
			return [][]byte{append(bytes.Clone(q[0]), mark...), dnsReply(q[0], ""), dnsReply(q[1], "")}
		}, 0, 0, false},
		{"less than a header", without, func(q [][]byte) [][]byte {
			return [][]byte{dnsReply(q[0], "")[:11], {}, dnsReply(q[0], mark), dnsReply(q[1], "")}
		}, 0, 0, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			res, conn := runDNS(t, mustParse(t, keysHead+tt.tmpl), tt.answer)
			if len(res.Findings) != tt.findings || res.Counts[engine.CountNotSeen] != tt.notSeen || res.Counts[engine.CountRequests] != 1 || conn.waited != tt.waited {
				t.Errorf("%d findings, counts %v, waited %v; want %d, not seen %d and %v", len(res.Findings), res.Counts, conn.waited, tt.findings, tt.notSeen, tt.waited)
			}
			if tt.findings == 1 && len(res.Findings) == 1 {
				wantPlace(t, res.Findings[0], "https://127.0.0.1:8443")
			}
		})
	}
}

// A name that makes no question is not seen, and the other names are still
// asked for. The parser refuses such a name where it can tell.
func TestDNSNameThatMakesNoQuestion(t *testing.T) {
	tmpl := &Template{ID: "k", DNS: []NetRequest{{Inputs: []string{"a..example", "{{Host}}.example"}, Matchers: []Matcher{{Type: "word", Words: []string{"mark"}}}}}}
	for text, want := range map[string][2]int{"mark": {1, 0}, "": {0, 1}} {
		res, conn := runDNS(t, tmpl, func(q [][]byte) [][]byte { return [][]byte{dnsReply(q[0], text)} })
		const question = "\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03127\x010\x010\x011\x07example\x00\x00\x01\x00\x01"
		if len(conn.questions) != 1 || string(conn.questions[0][2:]) != question {
			t.Errorf("questions = %q, want one, with %q after its ID", conn.questions, question)
		}
		if len(res.Findings) != want[0] || res.Counts[engine.CountNotSeen] != want[1] || conn.waited {
			t.Errorf("reply with %q: %d findings, counts %v, waited %v; want %d, not seen %d and no wait", text, len(res.Findings), res.Counts, conn.waited, want[0], want[1])
		}
	}
}

// The matchers see zero in place of the ID, so that a random one is no match.
func TestDNSMatchersDoNotSeeTheID(t *testing.T) {
	tmpl := mustParse(t, keysDNS+"    matchers:\n      - type: binary\n        binary: [\"0000810000010000\"]\n")
	if res, _ := runDNS(t, tmpl, func(q [][]byte) [][]byte { return [][]byte{dnsReply(q[0], "")} }); len(res.Findings) != 1 {
		t.Errorf("%d findings, counts %v; want 1", len(res.Findings), res.Counts)
	}
}

// No two open questions have the same ID, and one ID does not tell the next.
// 2000 random IDs of 65536 would hold about thirty pairs.
func TestDNSIDs(t *testing.T) {
	open := map[uint16]bool{}
	var last uint16
	next := 0
	for range 2000 {
		id, ok := newDNSID(open)
		if !ok || open[id] {
			t.Fatalf("newDNSID = %d, %v with %d open; want a new one", id, ok, len(open))
		}
		if id-last == 1 {
			next++
		}
		open[id], last = true, id
	}
	if next > 20 {
		t.Errorf("%d of 2000 IDs follow the one before", next)
	}
	for id := range 1 << 16 {
		open[uint16(id)] = true
	}
	if id, ok := newDNSID(open); ok {
		t.Errorf("newDNSID = %d with every ID taken", id)
	}
	delete(open, 7)
	if id, ok := newDNSID(open); !ok || id != 7 {
		t.Errorf("newDNSID = %d, %v; want 7, the last one", id, ok)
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
