package exposure

import (
	"context"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/cops/internal/engine"
	"github.com/sgnd/cops/internal/finding"
)

// serve answers one connection at a time: it reads what the probe sent
// (unless it speaks first) and writes reply. It returns the port and the
// requests it got.
func serve(t *testing.T, speaksFirst bool, reply string) (int, <-chan string) {
	t.Helper()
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
			n := 0
			if !speaksFirst {
				n, _ = c.Read(b)
			}
			got <- string(b[:n])
			_, _ = io.WriteString(c, reply)
			c.Close()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, got
}

func http200(body string) string {
	return "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + body
}

func probeOf(t *testing.T, service string) probe {
	t.Helper()
	i := slices.IndexFunc(probes, func(p probe) bool { return p.service == service })
	if i < 0 {
		t.Fatalf("no probe for %s", service)
	}
	return probes[i]
}

func TestProbes(t *testing.T) {
	kafkaYes := "\x00\x00\x00\x10cops" + strings.Repeat("\x00", 12)
	tests := []struct {
		name, service, reply string
		want                 state
	}{
		{"docker", "docker", http200(`{"ApiVersion":"1.47"}`), noLogin},
		{"etcd", "etcd", http200(`{"etcdserver":"3.5.0"}`), reachable},
		{"mysql", "mysql", "\x4a\x00\x00\x00\x0a8.0.36", reachable},
		{"mysql, host refused", "mysql", "\x4a\x00\x00\x00\xff\x6a\x04", reachable},
		{"postgres with TLS", "postgres", "S", reachable},
		{"postgres without TLS", "postgres", "N", reachable},
		{"redis open", "redis", "+PONG\r\n", noLogin},
		{"redis with a password", "redis", "-NOAUTH Authentication required.\r\n", reachable},
		{"redis protected mode", "redis", "-DENIED Redis is running in protected mode", reachable},
		{"kong", "kong-admin", http200(`{"tagline":"Welcome to kong","version":"2.4.1"}`), noLogin},
		{"prometheus", "prometheus", http200(`{"data":{"goVersion":"go1.22"}}`), noLogin},
		{"kafka open", "kafka", kafkaYes, noLogin},
		{"kafka with a login", "kafka", "", unknown},
		{"node_exporter", "node-exporter", http200("# HELP node_load1 x\n"), noLogin},
		{"elasticsearch", "elasticsearch", http200(`{"cluster_name":"c","tagline":"You Know, for Search"}`), noLogin},
		{"elasticsearch with a login", "elasticsearch", "HTTP/1.1 401 Unauthorized\r\n\r\n" + `{"cluster_name":"c","tagline":"t"}`, unknown},
		{"mongodb", "mongodb", http200("It looks like you are trying to access MongoDB over HTTP on the native driver port."), reachable},
		{"a web page on the port", "kong-admin", http200("<html>hello</html>"), unknown},
		{"a redirect", "docker", "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/\r\n\r\n", unknown},
		{"silence", "redis", "", unknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := probeOf(t, tt.service)
			port, got := serve(t, tt.service == "mysql", tt.reply)
			p.port = port
			if s := p.look(context.Background(), "localhost", netip.MustParseAddr("127.0.0.1")); s != tt.want {
				t.Errorf("state = %d, want %d", s, tt.want)
			}
			req := <-got
			for _, bad := range []string{"Authorization", "AUTH", "Cookie", "POST", "PUT", "DELETE"} {
				if strings.Contains(req, bad) {
					t.Errorf("the request holds %q", bad)
				}
			}
			if len(got) != 0 {
				t.Error("the probe made a second connection")
			}
		})
	}
}

func TestLookAtAClosedPort(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := probeOf(t, "redis")
	p.port = l.Addr().(*net.TCPAddr).Port
	l.Close()
	if s := p.look(context.Background(), "localhost", netip.MustParseAddr("127.0.0.1")); s != closed {
		t.Errorf("state = %d, want closed", s)
	}
}

// How bad it is depends on who can reach it.
func TestSeverityFollowsTheAddress(t *testing.T) {
	tests := []struct {
		service, addr string
		s             state
		want          finding.Severity // 0: no finding
	}{
		{"redis", "203.0.113.7", noLogin, finding.SeverityCritical},
		{"redis", "10.0.0.7", noLogin, finding.SeverityHigh},
		{"redis", "100.64.1.2", noLogin, finding.SeverityHigh},
		{"redis", "127.0.0.1", noLogin, finding.SeverityMedium},
		{"redis", "::1", noLogin, finding.SeverityMedium},
		{"postgres", "203.0.113.7", reachable, finding.SeverityHigh},
		{"postgres", "2001:db8::7", reachable, finding.SeverityHigh},
		{"postgres", "192.168.1.7", reachable, finding.SeverityMedium},
		{"postgres", "127.0.0.1", reachable, 0},
		{"node-exporter", "203.0.113.7", noLogin, finding.SeverityMedium},
		{"redis", "203.0.113.7", unknown, finding.SeverityInfo},
		{"redis", "127.0.0.1", unknown, 0},
		{"redis", "203.0.113.7", closed, 0},
	}
	for _, tt := range tests {
		f, ok, err := judge(probeOf(t, tt.service), netip.MustParseAddr(tt.addr), tt.s)
		if err != nil {
			t.Fatal(err)
		}
		if ok != (tt.want != 0) || f.Severity != tt.want {
			t.Errorf("%s at %s state %d: severity %v (reported %v), want %v", tt.service, tt.addr, tt.s, f.Severity, ok, tt.want)
		}
		if ok {
			if err := f.Validate(); err != nil {
				t.Errorf("%s at %s: %v", tt.service, tt.addr, err)
			}
		}
	}
}

// Through the runner: the engine's findings and counts are fit for a report.
func TestRunThroughTheRunner(t *testing.T) {
	e := New(Config{OnlyLoopback: true})
	redis, pg := probeOf(t, "redis"), probeOf(t, "postgres")
	redis.port, _ = serve(t, false, "+PONG\r\n")
	pg.port, _ = serve(t, false, "S")
	e.probes = []probe{redis, pg}
	r, err := engine.New(1, e)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := r.Run(context.Background(), engine.Options{Root: "127.0.0.1", Only: []finding.Kind{finding.KindService}})
	if err != nil || rep.Failed() {
		t.Fatalf("report = %+v, %v", rep.Kinds, err)
	}
	if len(rep.Findings) != 1 || rep.Findings[0].Rule != "redis-no-login" {
		t.Errorf("findings = %v, want redis-no-login only", rep.Findings)
	}
	for _, k := range rep.Kinds {
		if k.Kind == finding.KindService && k.Counts[engine.CountRequests] != 2 {
			t.Errorf("counts = %v, want 2 requests", k.Counts)
		}
	}
}

// A name that claims to be this machine and resolves to another one is
// refused before any connection.
func TestOnlyLoopbackRefusesAnotherMachine(t *testing.T) {
	port, got := serve(t, false, "+PONG\r\n")
	e := New(Config{OnlyLoopback: true})
	p := probeOf(t, "redis")
	p.port = port
	e.probes = []probe{p}
	e.resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("203.0.113.7")}, nil
	}
	if _, err := e.Run(context.Background(), engine.Target{Root: "localhost"}); err != errLoopback {
		t.Errorf("err = %v, want %v", err, errLoopback)
	}
	if len(got) != 0 {
		t.Error("a connection was made before the refusal")
	}
}

func TestRunFailsWhenItCannotLook(t *testing.T) {
	e := New(Config{})
	e.resolve = func(context.Context, string) ([]netip.Addr, error) { return nil, nil }
	if _, err := e.Run(context.Background(), engine.Target{Root: "nowhere.invalid"}); err != errResolve {
		t.Errorf("err = %v, want %v", err, errResolve)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	e = New(Config{})
	if _, err := e.Run(ctx, engine.Target{Root: "127.0.0.1"}); err == nil {
		t.Error("a canceled run ended without an error")
	}
}
