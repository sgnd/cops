package exposure

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/cops/internal/engine"
	"github.com/sgnd/cops/internal/finding"
)

// serveTLS is serve behind TLS, with a certificate nobody trusts. A client
// that does not speak TLS gets plain, and its bytes are in the channel too.
func serveTLS(t *testing.T, plain, reply string) (int, <-chan string) {
	t.Helper()
	s := httptest.NewUnstartedServer(nil)
	s.StartTLS()
	cfg := &tls.Config{Certificates: s.TLS.Certificates}
	s.Close()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	got := make(chan string, 16)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			b := make([]byte, 4096)
			n, _ := c.Read(b[:1])
			if n == 1 && b[0] != 0x16 {
				m, _ := c.Read(b[1:])
				got <- string(b[:1+m])
				_, _ = io.WriteString(c, plain)
				c.Close()
				continue
			}
			tc := tls.Server(&after{Conn: c, first: b[:n]}, cfg)
			m, _ := tc.Read(b[1:])
			got <- string(b[1 : 1+m])
			_, _ = io.WriteString(tc, reply)
			tc.Close()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, got
}

// after is a connection whose first bytes were read already.
type after struct {
	net.Conn
	first []byte
}

func (a *after) Read(b []byte) (int, error) {
	if len(a.first) > 0 {
		n := copy(b, a.first)
		a.first = a.first[n:]
		return n, nil
	}
	return a.Conn.Read(b)
}

// Each way a TLS port answers a plain question leads to the same question
// over TLS, once.
func TestTheSameQuestionAgainOverTLS(t *testing.T) {
	tests := []struct {
		name, plain, reply string
		port               int
		want               state
	}{
		{"closes", "", http200(`{"cluster_name":"c","tagline":"t"}`), 9200, noLogin},
		{"sends an alert", "\x15\x03\x01\x00\x02\x02\x46", http200(`{"etcdserver":"3.5.0"}`), 2379, reachable},
		{"says 400", httpAnswer("400 Bad Request", "", "Client sent an HTTP request to an HTTPS server."), http200(`{"goVersion":"go1.22"}`), 9090, noLogin},
		{"redirects to https", httpAnswer("307 Temporary Redirect", "Location: https://localhost/", ""), http200("<title>Argo CD</title>"), 8080, reachable},
		{"redis", "", "+PONG\r\n", 6379, noLogin},
		{"something else over TLS", "", http200("hello"), 9200, unknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := probeAt(t, tt.port)
			port, got := serveTLS(t, tt.plain, tt.reply)
			p.port = port
			s, _, n := p.look(context.Background(), dial, "localhost", netip.MustParseAddr("127.0.0.1"))
			if s != tt.want || n != 2 {
				t.Errorf("state %d with %d connections, want %d with 2", s, n, tt.want)
			}
			for range 2 {
				if req := next(t, got); req != question(tt.port) {
					t.Errorf("the probe sent %q, want exactly %q", req, question(tt.port))
				}
			}
			if len(got) != 0 {
				t.Error("the probe made a third connection")
			}
		})
	}
}

// A port that speaks neither is unknown after two connections, and one that
// never speaks TLS gets one.
func TestNoTLSWhereThereIsNone(t *testing.T) {
	for port, conns := range map[int]int{9092: 2, 27017: 2, 5432: 1, 5672: 1, 10250: 1} {
		p := probeAt(t, port)
		p.port, _ = serve(t, false, "")
		if s, _, n := p.look(context.Background(), dial, "localhost", netip.MustParseAddr("127.0.0.1")); s != unknown || n != conns {
			t.Errorf("port %d: state %d with %d connections, want unknown with %d", port, s, n, conns)
		}
	}
}

// Silence after the connection is no sign of TLS.
func TestSilenceIsAskedOnce(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the time limit of a probe")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close() // the kernel accepts; nobody answers
	p := probeAt(t, 9200)
	p.port = l.Addr().(*net.TCPAddr).Port
	start := time.Now()
	s, _, n := p.look(context.Background(), dial, "localhost", netip.MustParseAddr("127.0.0.1"))
	if s != unknown || n != 1 || time.Since(start) < probeTimeout {
		t.Errorf("state %d with %d connections after %v", s, n, time.Since(start))
	}
}

// An answer of another kind is not MongoDB.
func TestMongoAnswerOfAnotherKind(t *testing.T) {
	p := probeAt(t, 27017)
	p.port, _ = serve(t, false, strings.Replace(mongoAnswer("\x01ok\x00\x00\x00\x00\x00\x00\x00\xf0\x3f"), "\xdd\x07", "\x01\x00", 1))
	if s, _, _ := p.look(context.Background(), dial, "localhost", netip.MustParseAddr("127.0.0.1")); s != unknown {
		t.Errorf("state = %d, want unknown", s)
	}
}

// A server keeps the connection open after its answer; the probe reads the
// length the answer names and does not wait for more.
func TestMongoIsReadByItsLength(t *testing.T) {
	ours, theirs := net.Pipe()
	defer ours.Close()
	defer theirs.Close()
	go func() {
		_, _ = io.ReadFull(theirs, make([]byte, len(mongoHello)))
		_, _ = io.WriteString(theirs, mongoAnswer("\x01ok\x00\x00\x00\x00\x00\x00\x00\xf0\x3f"))
	}()
	done := make(chan state, 1)
	go func() { done <- askMongo(ours) }()
	select {
	case s := <-done:
		if s != noLogin {
			t.Errorf("state = %d, want no login", s)
		}
	case <-time.After(probeTimeout):
		t.Error("the probe waits for more than the answer")
	}
}

// endless is a server that never stops after head; n counts what was read.
type endless struct {
	net.Conn
	head string
	n    int
}

func (e *endless) Write(b []byte) (int, error) { return len(b), nil }

func (e *endless) Read(b []byte) (int, error) {
	for i := range b {
		b[i] = 'x'
	}
	n := copy(b, e.head)
	e.head = e.head[n:]
	e.n += len(b)
	return len(b), nil
}

// However long an answer is, or says it is, a probe reads a bounded part.
func TestAnswersAreBounded(t *testing.T) {
	mongo := &endless{head: "\xff\xff\xff\xff\x09\x00\x00\x00spoc\xdd\x07\x00\x00"}
	if s := askMongo(mongo); s != reachable || mongo.n > maxAnswer {
		t.Errorf("mongodb: state %d after %d bytes", s, mongo.n)
	}
	page := &endless{head: http200("")}
	if s, _ := probeAt(t, 9000).ask(page, "localhost"); s != unknown || page.n > maxAnswer+4096 {
		t.Errorf("http: state %d after %d bytes", s, page.n)
	}
}

// The name asked for goes into the TLS greeting, as a server behind a name
// needs it.
func TestTLSNamesTheHost(t *testing.T) {
	ours, theirs := net.Pipe()
	defer theirs.Close()
	name := make(chan string, 1)
	go func() {
		_ = tls.Server(theirs, &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			name <- h.ServerName
			return nil, io.EOF
		}}).Handshake()
	}()
	dial := func(context.Context, string, string) (net.Conn, error) { return ours, nil }
	probeAt(t, 10250).look(context.Background(), dial, "node.example", netip.MustParseAddr("203.0.113.7"))
	if got := next(t, name); got != "node.example" {
		t.Errorf("the greeting names %q", got)
	}
}

// A cancel right after the connection ends the probe at once; run with the
// race detector.
func TestCancelDuringTLS(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	ours, theirs := net.Pipe()
	defer theirs.Close()
	dial := func(context.Context, string, string) (net.Conn, error) {
		go cancel()
		return ours, nil
	}
	start := time.Now()
	probeAt(t, 10250).look(ctx, dial, "localhost", netip.MustParseAddr("127.0.0.1"))
	if time.Since(start) > probeTimeout/2 {
		t.Error("the probe went on after the cancel")
	}
}

func TestAGuessIsSaidToBeOne(t *testing.T) {
	a := netip.MustParseAddr("203.0.113.7")
	for _, tt := range []struct {
		svc  service
		s    state
		want finding.Confidence
	}{
		{kubelet, noLogin, finding.ConfidenceHigh},
		{maybe(kubelet), reachable, finding.ConfidenceMedium},
		{maybe(kubelet), unknown, finding.ConfidenceLow},
		{probeAt(t, 3000).svc, reachable, finding.ConfidenceMedium},
	} {
		if f, _, err := judge(tt.svc, 1, a, tt.s); err != nil || f.Confidence != tt.want {
			t.Errorf("%s, state %d: confidence %v, %v, want %v", tt.svc.name, tt.s, f.Confidence, err, tt.want)
		}
	}
}

// The report can say that the name was the trouble.
func TestAnUnknownNameIsNoTarget(t *testing.T) {
	if !errors.Is(errResolve, engine.ErrNoTarget) {
		t.Error("errResolve does not say that there is no target")
	}
}

// A run reports the service that answered, and counts every connection.
func TestRunNamesWhatAnswered(t *testing.T) {
	e := New(Config{OnlyLoopback: true})
	kc, es := probeAt(t, 8080), probeAt(t, 9200)
	kc.port, _ = serve(t, false, http200(`{"realm":"master","public_key":"MII"}`))
	es.port, _ = serveTLS(t, "", http200(`{"cluster_name":"c","tagline":"t"}`))
	e.probes = []probe{kc, es}
	res, err := e.Run(context.Background(), engine.Target{Root: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 2 || res.Findings[0].Rule != "keycloak-reachable" || res.Findings[1].Rule != "elasticsearch-no-login" || res.Counts[engine.CountRequests] != 3 {
		t.Errorf("findings %v, counts %v, want keycloak, elasticsearch and 3 requests", res.Findings, res.Counts)
	}
}
