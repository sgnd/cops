package exposure

import (
	"context"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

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

// next is the next request a server got.
func next(t *testing.T, got <-chan string) string {
	t.Helper()
	select {
	case s := <-got:
		return s
	case <-time.After(2 * probeTimeout):
		t.Fatal("no request came")
		return ""
	}
}

func http200(body string) string {
	return "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + body
}

func probeAt(t *testing.T, port int) probe {
	t.Helper()
	i := slices.IndexFunc(probes, func(p probe) bool { return p.port == port })
	if i < 0 {
		t.Fatalf("no probe for port %d", port)
	}
	return probes[i]
}

// question is every byte a probe may send. It is written out here, by hand,
// so that a probe that asks more, or something else, fails.
func question(port int) string {
	get := func(path string) string {
		return "GET " + path + " HTTP/1.1\r\nHost: localhost\r\nUser-Agent: cops\r\nConnection: close\r\nAccept: text/html,*/*\r\n\r\n"
	}
	q, ok := map[int]string{
		2375: get("/version"), 2376: get("/version"), 2379: get("/version"),
		3000: get("/api/health"),
		3306: "",
		5432: "\x00\x00\x00\x08\x04\xd2\x16\x2f", // SSLRequest
		5672: "AMQP\x00\x00\x09\x01",
		6379: "PING\r\n",
		8001: get("/"), 8080: get("/realms/master"), 9000: get("/"),
		9090: get("/api/v1/status/buildinfo"),
		// Length 18; Metadata (3), version 1, number, name of 4, no topics.
		9092: "\x00\x00\x00\x12" + "\x00\x03" + "\x00\x01" + "cops" + "\x00\x04cops" + "\x00\x00\x00\x00",
		9200: get("/"), 9443: get("/"), 10250: get("/healthz/syncloop"), 15672: get("/"),
		// Length 55, number, OP_MSG (2013), no flags, one document of 34:
		// {hostInfo: 1, $db: "admin"}.
		27017: "\x37\x00\x00\x00" + "spoc" + "\x00\x00\x00\x00" + "\xdd\x07\x00\x00" + "\x00\x00\x00\x00" + "\x00" +
			"\x22\x00\x00\x00" + "\x10hostInfo\x00\x01\x00\x00\x00" + "\x02$db\x00\x06\x00\x00\x00admin\x00" + "\x00",
	}[port]
	if !ok {
		return "no question is written down for this port"
	}
	return q
}

func httpAnswer(status, header, body string) string {
	if header != "" {
		header += "\r\n"
	}
	return "HTTP/1.1 " + status + "\r\n" + header + "Connection: close\r\n\r\n" + body
}

// mongoAnswer is an OP_MSG to the probe with one document that holds el.
func mongoAnswer(el string) string {
	n := byte(16 + 4 + 1 + 4 + len(el) + 1)
	return string([]byte{n, 0, 0, 0, 9, 0, 0, 0}) + "spoc" + "\xdd\x07\x00\x00" + "\x00\x00\x00\x00\x00" +
		string([]byte{byte(4 + len(el) + 1), 0, 0, 0}) + el + "\x00"
}

func TestProbes(t *testing.T) {
	kafkaYes := "\x00\x00\x00\x10cops" + strings.Repeat("\x00", 12)
	tests := []struct {
		name    string
		port    int
		reply   string
		want    state
		service string // when it is not the probe's own
	}{
		{"docker", 2375, http200(`{"ApiVersion":"1.47"}`), noLogin, ""},
		{"a redirect", 2375, httpAnswer("302 Found", "Location: http://127.0.0.1:1/", ""), unknown, ""},
		{"docker over TLS", 2376, http200(`{"ApiVersion":"1.47"}`), noLogin, ""},
		{"etcd", 2379, http200(`{"etcdserver":"3.5.0"}`), reachable, ""},
		{"grafana", 3000, http200("{\n  \"commit\": \"abc\",\n  \"database\": \"ok\",\n  \"version\": \"11.0.0\"\n}"), reachable, ""},
		{"grafana, not healthy", 3000, httpAnswer("503 Service Unavailable", "", `{"commit":"a","database":"failing","version":"11.0.0"}`), reachable, ""},
		{"another app's health", 3000, http200(`{"status":"up","database":"ok","commit":"abc"}`), unknown, ""},
		{"mysql", 3306, "\x4a\x00\x00\x00\x0a8.0.36", reachable, ""},
		{"mysql, host refused", 3306, "\x4a\x00\x00\x00\xff\x6a\x04", reachable, ""},
		{"postgres with TLS", 5432, "S", reachable, ""},
		{"postgres without TLS", 5432, "N", reachable, ""},
		{"rabbitmq", 5672, "\x01\x00\x00\x00\x00\x02\x00\x00\x0a\x00\x0a\x00\x09", reachable, ""},
		{"amqp 1.0 only", 5672, "AMQP\x03\x01\x00\x00", reachable, ""},
		{"not amqp", 5672, "\x01\x00\x00\x00\x00\x02\x00\x00\x0b\x00\x0a\x00\x09", unknown, ""},
		{"redis open", 6379, "+PONG\r\n", noLogin, ""},
		{"redis with a password", 6379, "-NOAUTH Authentication required.\r\n", reachable, ""},
		{"redis protected mode", 6379, "-DENIED Redis is running in protected mode", reachable, ""},
		{"kong", 8001, http200(`{"tagline":"Welcome to kong","version":"2.4.1"}`), noLogin, ""},
		{"a web page on the port", 8001, http200("<html>hello</html>"), unknown, ""},
		{"argo cd", 8080, http200("<html><title>Argo CD</title>"), reachable, ""},
		{"keycloak", 8080, http200(`{"realm":"master","public_key":"MII","token-service":"x"}`), reachable, "keycloak"},
		{"portainer", 9000, http200(`<html lang="en" ng-app="portainer" ng-strict-di>`), reachable, ""},
		{"sonarqube", 9000, http200("<title>SonarQube Community Build</title>"), reachable, "sonarqube"},
		{"minio", 9000, httpAnswer("403 Forbidden", "Server: MinIO", "<Error/>"), reachable, "minio"},
		{"another store", 9000, httpAnswer("403 Forbidden", "Server: other", "<Error/>"), unknown, ""},
		{"prometheus", 9090, http200(`{"data":{"goVersion":"go1.22"}}`), noLogin, ""},
		{"kafka open", 9092, kafkaYes, noLogin, ""},
		{"elasticsearch", 9200, http200(`{"cluster_name":"c","tagline":"You Know, for Search"}`), noLogin, ""},
		{"elasticsearch with a login", 9200, httpAnswer("401 Unauthorized", `WWW-Authenticate: Basic realm="security", charset="UTF-8"`, `{"cluster_name":"c","tagline":"t"}`), reachable, ""},
		{"elasticsearch with keys on", 9200, httpAnswer("401 Unauthorized", "WWW-Authenticate: ApiKey\r\n"+`WWW-Authenticate: Basic realm="security", charset="UTF-8"`, ""), reachable, ""},
		{"opensearch with a login", 9200, httpAnswer("401 Unauthorized", `WWW-Authenticate: Basic realm="OpenSearch Security"`, "Unauthorized"), reachable, ""},
		{"another login", 9200, httpAnswer("401 Unauthorized", `WWW-Authenticate: Basic realm="x"`, ""), unknown, ""},
		{"portainer over TLS", 9443, http200(`<html ng-app="portainer">`), reachable, ""},
		{"kubelet open", 10250, http200("ok"), noLogin, ""},
		{"kubelet, anonymous but no rights", 10250, httpAnswer("403 Forbidden", "", "Forbidden (user=system:anonymous, verb=get, resource=nodes, subresource(s)=[healthz proxy])\n"), reachable, ""},
		{"kubelet with a login", 10250, httpAnswer("401 Unauthorized", "", "Unauthorized"), reachable, ""},
		{"metrics-server", 10250, httpAnswer("403 Forbidden", "", `{"kind":"Status","message":"forbidden: User \"system:anonymous\" cannot get path \"/healthz/syncloop\""}`), unknown, ""},
		{"a page that says ok", 10250, http200("<p>ok</p>"), unknown, ""},
		{"rabbitmq page", 15672, http200("<title>RabbitMQ Management</title>"), reachable, ""},
		{"mongodb open", 27017, mongoAnswer("\x01ok\x00\x00\x00\x00\x00\x00\x00\xf0\x3f"), noLogin, ""},
		{"mongodb, ok is not 1", 27017, mongoAnswer("\x01ok\x00\x00\x00\x00\x00\x00\x00\xf0\xbf"), reachable, ""},
		{"mongodb with a login", 27017, mongoAnswer("\x01ok\x00\x00\x00\x00\x00\x00\x00\x00\x00\x10code\x00\x0d\x00\x00\x00"), reachable, ""},
	}
	seen := map[int]bool{}
	for _, tt := range tests {
		seen[tt.port] = true
		t.Run(tt.name, func(t *testing.T) {
			p := probeAt(t, tt.port)
			want := tt.service
			if want == "" {
				want = p.svc.name
			}
			var got <-chan string
			if p.tls == tlsOnly {
				p.port, got = serveTLS(t, "", tt.reply)
			} else {
				p.port, got = serve(t, tt.port == 3306, tt.reply)
			}
			s, svc, n := p.look(context.Background(), dial, "localhost", netip.MustParseAddr("127.0.0.1"))
			if s != tt.want || svc.name != want || n != 1 {
				t.Errorf("state %d of %s with %d connections, want %d of %s with 1", s, svc.name, n, tt.want, want)
			}
			if guess := tt.port == 3000 || tt.name == "kubelet with a login"; svc.guess != guess {
				t.Errorf("guess = %v, want %v", svc.guess, guess)
			}
			if req := next(t, got); req != question(tt.port) {
				t.Errorf("the probe sent %q, want exactly %q", req, question(tt.port))
			}
			if len(got) != 0 {
				t.Error("the probe made a second connection")
			}
		})
	}
	for _, p := range probes {
		if !seen[p.port] {
			t.Errorf("port %d has no test", p.port)
		}
	}
}

func TestLookAtAClosedPort(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := probeAt(t, 6379)
	p.port = l.Addr().(*net.TCPAddr).Port
	l.Close()
	if s, _, _ := p.look(context.Background(), dial, "localhost", netip.MustParseAddr("127.0.0.1")); s != closed {
		t.Errorf("state = %d, want closed", s)
	}
}

// How bad it is depends on who can reach it.
func TestSeverityFollowsTheAddress(t *testing.T) {
	tests := []struct {
		port int
		addr string
		s    state
		want finding.Severity // 0: no finding
	}{
		{6379, "203.0.113.7", noLogin, finding.SeverityCritical},
		{6379, "10.0.0.7", noLogin, finding.SeverityHigh},
		{6379, "100.64.1.2", noLogin, finding.SeverityHigh},
		{6379, "127.0.0.1", noLogin, finding.SeverityMedium},
		{6379, "::1", noLogin, finding.SeverityMedium},
		{5432, "203.0.113.7", reachable, finding.SeverityHigh},
		{5432, "2001:db8::7", reachable, finding.SeverityHigh},
		{5432, "192.168.1.7", reachable, finding.SeverityMedium},
		{5432, "127.0.0.1", reachable, finding.SeverityInfo},
		{9090, "203.0.113.7", noLogin, finding.SeverityMedium},
		{6379, "203.0.113.7", unknown, finding.SeverityInfo},
		{6379, "127.0.0.1", unknown, finding.SeverityInfo},
		{6379, "203.0.113.7", closed, 0},
		{3000, "203.0.113.7", reachable, finding.SeverityMedium},
		{8080, "203.0.113.7", reachable, finding.SeverityMedium},
		{9443, "203.0.113.7", reachable, finding.SeverityHigh},
		{9443, "10.0.0.7", reachable, finding.SeverityMedium},
		{10250, "203.0.113.7", noLogin, finding.SeverityCritical},
		{15672, "203.0.113.7", reachable, finding.SeverityHigh},
		{27017, "203.0.113.7", noLogin, finding.SeverityCritical},
	}
	for _, tt := range tests {
		f, ok, err := judge(probeAt(t, tt.port).svc, tt.port, netip.MustParseAddr(tt.addr), tt.s)
		if err != nil {
			t.Fatal(err)
		}
		if ok != (tt.want != 0) || f.Severity != tt.want {
			t.Errorf("%d at %s state %d: severity %v (reported %v), want %v", tt.port, tt.addr, tt.s, f.Severity, ok, tt.want)
		}
		if ok {
			if err := f.Validate(); err != nil {
				t.Errorf("%d at %s: %v", tt.port, tt.addr, err)
			}
		}
	}
}

// Through the runner: the engine's findings and counts are fit for a report.
func TestRunThroughTheRunner(t *testing.T) {
	e := New(Config{OnlyLoopback: true})
	redis, pg := probeAt(t, 6379), probeAt(t, 5432)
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
	if len(rep.Findings) != 2 || rep.Findings[0].Rule != "redis-no-login" || rep.Findings[1].Rule != "postgres-reachable" {
		t.Errorf("findings = %v, want redis-no-login, then postgres-reachable", rep.Findings)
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
	p := probeAt(t, 6379)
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

// A run cut short during its last probe is not a finished run.
func TestRunCanceledDuringTheLastProbe(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e := New(Config{OnlyLoopback: true})
	dials := 0
	e.dial = func(context.Context, string, string) (net.Conn, error) {
		if dials++; dials == len(probes) {
			cancel()
		}
		return nil, connRefused
	}
	if _, err := e.Run(ctx, engine.Target{Root: "127.0.0.1"}); err == nil || dials != len(probes) {
		t.Errorf("err = %v after %d dials, want an error after %d", err, dials, len(probes))
	}
}

// Port 9100 is also the raw port of printers: they would print the question.
func TestNoProbeOfAPrinterPort(t *testing.T) {
	for _, p := range Ports() {
		if p >= 9100 && p <= 9107 {
			t.Errorf("port %d is probed", p)
		}
	}
}

// runWith runs the engine against addrs with dials that end as dial says. It
// scopes egress to the target, so the probes reach the addresses under test.
func runWith(t *testing.T, addrs []string, dial func(ctx context.Context, network, address string) (net.Conn, error)) engine.Result {
	t.Helper()
	e := New(Config{ScopeToTarget: true})
	e.dial = dial
	e.resolve = func(context.Context, string) ([]netip.Addr, error) {
		var as []netip.Addr
		for _, a := range addrs {
			as = append(as, netip.MustParseAddr(a))
		}
		return as, nil
	}
	res, err := e.Run(context.Background(), engine.Target{Root: "host.invalid"})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

// A host that is silent on every port was not seen; one that refuses was.
func TestASilentHostIsNotSeen(t *testing.T) {
	n := len(probes)
	res := runWith(t, []string{"203.0.113.7"}, func(context.Context, string, string) (net.Conn, error) { return nil, timeoutErr{} })
	if res.Counts[engine.CountNoAnswer] != n || res.Counts[engine.CountNotSeen] != n {
		t.Errorf("silent host: counts = %v, want %d no_answer and not_seen", res.Counts, n)
	}
	res = runWith(t, []string{"203.0.113.7"}, func(_ context.Context, _, address string) (net.Conn, error) {
		if strings.HasSuffix(address, ":6379") {
			return nil, connRefused
		}
		return nil, timeoutErr{}
	})
	if res.Counts[engine.CountNoAnswer] != n-1 || res.Counts[engine.CountNotSeen] != 0 {
		t.Errorf("one port refuses: counts = %v, want %d no_answer and none not_seen", res.Counts, n-1)
	}
}

// A port there is no way to is counted, and costs no finding of the others.
func TestALostPortKeepsTheOtherFindings(t *testing.T) {
	port, _ := serve(t, false, "+PONG\r\n")
	res := runWith(t, []string{"203.0.113.7"}, func(ctx context.Context, network, address string) (net.Conn, error) {
		switch {
		case strings.HasSuffix(address, ":6379"):
			var d net.Dialer
			return d.DialContext(ctx, network, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		case strings.HasSuffix(address, ":5432"):
			return nil, syscall.EHOSTUNREACH
		}
		return nil, connRefused
	})
	if len(res.Findings) != 1 || res.Findings[0].Rule != "redis-no-login" || res.Counts[engine.CountNotSeen] != 1 {
		t.Errorf("findings %v, counts %v", res.Findings, res.Counts)
	}
}

func TestAddressesOverTheCapAreCounted(t *testing.T) {
	var addrs []string
	for i := range maxAddresses + 2 {
		addrs = append(addrs, "203.0.113."+strconv.Itoa(i+1))
	}
	res := runWith(t, addrs, func(context.Context, string, string) (net.Conn, error) { return nil, connRefused })
	if res.Counts[engine.CountCapped] != 2 || res.Counts[engine.CountRequests] != maxAddresses*len(probes) {
		t.Errorf("counts = %v", res.Counts)
	}
}

// The egress scope is enforced in the binary, at the point a connection is
// made: a probe that tries an address outside the allowed scope is refused
// before any packet leaves, so a saved permission for one range cannot be
// used to reach another by a bug or a stray address.
func TestEgressScopeRefusesAnAddressOutsideIt(t *testing.T) {
	allow := []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	e := New(Config{Allow: allow})
	// The target resolves to an in-scope and an out-of-scope address.
	e.resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.9"), netip.MustParseAddr("198.51.100.9")}, nil
	}
	var reached []string
	e.dial = func(_ context.Context, _, address string) (net.Conn, error) {
		reached = append(reached, address)
		return nil, connRefused
	}
	if _, err := e.Run(context.Background(), engine.Target{Root: "host.invalid"}); err != nil {
		t.Fatalf("Run = %v", err)
	}
	// Every address the base dialer saw is inside the scope: the out-of-scope
	// address was never dialled.
	for _, a := range reached {
		host, _, _ := net.SplitHostPort(a)
		if !allow[0].Contains(netip.MustParseAddr(host)) {
			t.Errorf("the base dialer was given %s, outside the allowed scope", a)
		}
	}
	if len(reached) == 0 {
		t.Error("the in-scope address was not probed at all")
	}
}

// A simulated bug or redirect: a probe dials an address the run never
// resolved. The guard refuses it, so no connection is made outside the scope.
func TestEgressScopeStopsAStrayDial(t *testing.T) {
	allow := []netip.Prefix{netip.MustParsePrefix("203.0.113.9/32")}
	base := func(context.Context, string, string) (net.Conn, error) {
		t.Fatal("the base dialer was reached for an out-of-scope address")
		return nil, nil
	}
	g := guardedDial(base, allow)
	if _, err := g(context.Background(), "tcp", "198.51.100.9:443"); err != errOutOfScope {
		t.Errorf("stray dial = %v, want errOutOfScope", err)
	}
	// With no scope at all, every address is refused: fail closed.
	g = guardedDial(base, nil)
	if _, err := g(context.Background(), "tcp", "203.0.113.9:443"); err != errOutOfScope {
		t.Errorf("empty scope dial = %v, want errOutOfScope", err)
	}
	// An in-scope address passes through to the base dialer.
	reached := false
	ok := func(context.Context, string, string) (net.Conn, error) { reached = true; return nil, connRefused }
	if _, err := guardedDial(ok, allow)(context.Background(), "tcp", "203.0.113.9:443"); err != connRefused || !reached {
		t.Errorf("in-scope dial = %v reached %v, want the base dialer", err, reached)
	}
}
