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

// dnsConn is a UDP connection for one question. The datagrams that answer
// gives for it arrive, and after them the deadline passes.
type dnsConn struct {
	net.Conn // nil: a method that is not below is not expected
	answer   func(question []byte) [][]byte
	question []byte
	replies  [][]byte
	waited   bool // a read came when no datagram was left
}

func (c *dnsConn) Write(p []byte) (int, error) {
	c.question = bytes.Clone(p)
	c.replies = c.answer(c.question)
	return len(p), nil
}

func (c *dnsConn) Read(p []byte) (int, error) {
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

// askDNS runs one dns template. The first question gets the datagrams of the
// first answer, and so on.
func askDNS(t *testing.T, b *stepBudget, tmpl *Template, answers ...func([]byte) [][]byte) (engine.Result, []*dnsConn) {
	t.Helper()
	var conns []*dnsConn
	e := withBudget(b, tmpl)
	e.dial = func(context.Context, string, string) (net.Conn, error) {
		if b.held != 1 {
			t.Errorf("question %d is sent with %d slots of the budget, want 1", len(conns)+1, b.held)
		}
		conns = append(conns, &dnsConn{answer: answers[len(conns)]})
		return conns[len(conns)-1], nil
	}
	return runOn(t, e, 8443, "127.0.0.1"), conns
}

// says answers a question with one reply for each text.
func says(texts ...string) func([]byte) [][]byte {
	return func(q []byte) (msgs [][]byte) {
		for _, text := range texts {
			msgs = append(msgs, dnsReply(q, text))
		}
		return msgs
	}
}

const (
	dnsMark = "cops-mark"
	twoDNS  = keysHead + "dns:\n  - name: [\"a.example\", \"b.example\"]\n    matchers:\n      - type: word\n        words: [\"" + dnsMark + "\"]\n"
)

// Each name of a dns request is a request of its own to the budget, and ends
// with the reply to it. Only a reply with its ID counts. The matchers read all
// replies together. Of a name with no reply, what was found stands, and
// nothing found is not seen.
func TestDNSAsksForEachNameAndWaitsForItsReply(t *testing.T) {
	const without = twoDNS + "        negative: true\n"
	silent := says()
	for _, tt := range []struct {
		name, tmpl        string
		first, second     func([]byte) [][]byte
		findings, notSeen int
		waits             int // how many names waited for the deadline
	}{
		{"a match in the first", twoDNS, says(dnsMark), says(""), 1, 0, 0},
		{"a match in the second", twoDNS, says(""), says(dnsMark), 1, 0, 0},
		{"no match", twoDNS, says(""), says(""), 0, 0, 0},
		{"a word that is absent", without, says(""), says(""), 1, 0, 0},
		{"a word that is absent in one only", without, says(""), says(dnsMark), 0, 0, 0},
		{"long replies", twoDNS, says(strings.Repeat(".", 400)), says(strings.Repeat(".", 60000) + dnsMark), 1, 0, 0},
		{"a second reply is not waited for", twoDNS, says("", dnsMark), says(""), 0, 0, 0},
		{"no second, a match in the first", twoDNS, says(dnsMark), silent, 1, 0, 1},
		{"no second, no match", twoDNS, says(""), silent, 0, 1, 1},
		{"no second, a word that is absent", without, says(""), silent, 0, 1, 1},
		{"no first, a match in the second", twoDNS, silent, says(dnsMark), 1, 0, 1},
		{"none", without, silent, silent, 0, 2, 2},
		{"another ID", twoDNS, func(q []byte) [][]byte {
			other := dnsReply(q, dnsMark)
			other[1]++
			return [][]byte{other, dnsReply(q, "")}
		}, says(""), 0, 0, 0},
		{"a question", twoDNS, func(q []byte) [][]byte {
			return [][]byte{append(bytes.Clone(q), dnsMark...), dnsReply(q, "")}
		}, says(""), 0, 0, 0},
		{"less than a header", without, func(q []byte) [][]byte {
			return [][]byte{dnsReply(q, "")[:11], {}, dnsReply(q, dnsMark)}
		}, says(""), 0, 0, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b := &stepBudget{}
			res, conns := askDNS(t, b, mustParse(t, tt.tmpl), tt.first, tt.second)
			waits := 0
			for _, c := range conns {
				if c.waited {
					waits++
				}
			}
			if len(res.Findings) != tt.findings || res.Counts[engine.CountNotSeen] != tt.notSeen || waits != tt.waits {
				t.Errorf("%d findings, counts %v, %d waits; want %d, not seen %d and %d", len(res.Findings), res.Counts, waits, tt.findings, tt.notSeen, tt.waits)
			}
			if res.Stopped != "" || res.Counts[engine.CountRequests] != 2 || len(conns) != 2 || b.asked != 2 || b.held != 0 {
				t.Errorf("stopped %q, counts %v, %d questions, the budget was asked %d times and misses %d slots; want 2 requests", res.Stopped, res.Counts, len(conns), b.asked, b.held)
			}
			if tt.findings == 1 && len(res.Findings) == 1 {
				wantPlace(t, res.Findings[0], "https://127.0.0.1:8443")
			}
		})
	}
}

// A limit stops a dns request between two names. The run names it, keeps a
// match, and takes nothing else for an answer.
func TestDNSStopsAtALimit(t *testing.T) {
	for _, tt := range []struct {
		name, tmpl, reply string
		findings          int
	}{
		{"a match before it", twoDNS, dnsMark, 1},
		{"no match before it", twoDNS, "", 0},
		{"a word that is absent", twoDNS + "        negative: true\n", "", 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b := &stepBudget{refuse: 2}
			res, conns := askDNS(t, b, mustParse(t, tt.tmpl), says(tt.reply))
			if len(res.Findings) != tt.findings || res.Stopped != engine.StopTarget || res.Counts[engine.CountRequests] != 1 || res.Counts[engine.CountNotSeen] != 0 || len(conns) != 1 || b.asked != 2 {
				t.Errorf("%d findings, stopped %q, counts %v, %d questions, asked the budget %d times; want %d findings, %q and one question", len(res.Findings), res.Stopped, res.Counts, len(conns), b.asked, tt.findings, engine.StopTarget)
			}
		})
	}
}

// A run that is canceled asks for no further name.
func TestDNSStopsWhenTheRunIsCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := &stepBudget{done: cancel}
	e := withBudget(b, mustParse(t, twoDNS))
	e.dial = func(context.Context, string, string) (net.Conn, error) { return &dnsConn{answer: says("")}, nil }
	res, err := e.Run(ctx, engine.Target{Root: "127.0.0.1", Kinds: allKinds})
	if err != nil || res.Stopped != engine.StopCanceled || b.asked != 1 {
		t.Errorf("stopped %q, %v, asked the budget %d times; want %q and once", res.Stopped, err, b.asked, engine.StopCanceled)
	}
}

// A name that makes no question is counted as unsupported and takes no slot,
// and the other names are still asked for. The parser refuses such a name
// where it can tell.
func TestDNSNameThatMakesNoQuestion(t *testing.T) {
	const question = "\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03127\x010\x010\x011\x07example\x00\x00\x01\x00\x01"
	for _, bad := range []string{"a..example", "{{nope}}.example"} {
		tmpl := &Template{ID: "k", DNS: []NetRequest{{Inputs: []string{bad, "{{Host}}.example"}, Matchers: []Matcher{{Type: "word", Words: []string{"mark"}, Negative: true}}}}}
		b := &stepBudget{}
		res, conns := askDNS(t, b, tmpl, says(""))
		if len(conns) != 1 || string(conns[0].question[2:]) != question || b.asked != 1 {
			t.Fatalf("%s: %d questions, asked the budget %d times; want one of each, for the second name", bad, len(conns), b.asked)
		}
		if len(res.Findings) != 0 || res.Counts[engine.CountUnsupported] != 1 || res.Counts[engine.CountNotSeen] != 0 || res.Counts[engine.CountRequests] != 1 {
			t.Errorf("%s: %d findings, counts %v; want none, one unsupported and one request", bad, len(res.Findings), res.Counts)
		}
	}
}

// The matchers see zero in place of the ID, so that a random one is no match.
func TestDNSMatchersDoNotSeeTheID(t *testing.T) {
	tmpl := mustParse(t, keysDNS+"    matchers:\n      - type: binary\n        binary: [\"0000810000010000\"]\n")
	if res, _ := askDNS(t, &stepBudget{}, tmpl, says("")); len(res.Findings) != 1 {
		t.Errorf("%d findings, counts %v; want 1", len(res.Findings), res.Counts)
	}
}

// One ID does not tell the next. 2000 random IDs of 65536 hold about thirty
// that came before.
func TestDNSIDs(t *testing.T) {
	seen := map[uint16]bool{}
	var last uint16
	next := 0
	for range 2000 {
		id := newDNSID()
		if id-last == 1 {
			next++
		}
		seen[id], last = true, id
	}
	if len(seen) < 1850 || next > 20 {
		t.Errorf("of 2000 IDs %d differ and %d follow the one before", len(seen), next)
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
