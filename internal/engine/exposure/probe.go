package exposure

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sgnd/cops/internal/egress"
	"github.com/sgnd/cops/internal/finding"
)

// state is what a probe saw on one port.
type state int

const (
	closed    state = iota // the host refused the connection
	silent                 // no answer: a firewall drops it, or the host is down
	noRoute                // this machine has no way to the host
	unknown                // something does, and it is not the service looked for
	reachable              // the service; whether it needs a login is not shown
	noLogin                // the service, and it answered without a login
	tryTLS                 // no clear answer, so it may speak TLS; look never returns it
)

// maxAnswer bounds what is read of an answer, in bytes.
const maxAnswer = 64 << 10

// service is what a probe can recognise.
type service struct {
	name  string           // the start of the rule name
	title string           // in a finding's title
	most  finding.Severity // the highest severity a finding of it gets
	guess bool             // the answer fits, but another program could give it
}

// maybe is s as a guess.
func maybe(s service) service {
	s.guess = true
	return s
}

var (
	docker     = service{name: "docker", title: "the Docker API", most: finding.SeverityCritical}
	grafana    = service{name: "grafana", title: "a Grafana server", most: finding.SeverityMedium}
	argocd     = service{name: "argocd", title: "an Argo CD server", most: finding.SeverityMedium}
	keycloak   = service{name: "keycloak", title: "a Keycloak server", most: finding.SeverityMedium}
	portainer  = service{name: "portainer", title: "a Portainer server", most: finding.SeverityHigh}
	sonarqube  = service{name: "sonarqube", title: "a SonarQube server", most: finding.SeverityMedium}
	minio      = service{name: "minio", title: "a MinIO object store", most: finding.SeverityMedium}
	kubelet    = service{name: "kubelet", title: "the kubelet of a Kubernetes node", most: finding.SeverityCritical}
	elastic    = service{name: "elasticsearch", title: "an Elasticsearch or OpenSearch store", most: finding.SeverityCritical}
	kong       = service{name: "kong-admin", title: "the Kong admin API", most: finding.SeverityCritical}
	prometheus = service{name: "prometheus", title: "the Prometheus server", most: finding.SeverityMedium}
)

// probe is one port and the one question asked there.
type probe struct {
	port int
	svc  service // what is expected there; an answer of ask may name another
	tls  tlsUse
	ask  func(c net.Conn, host string) (state, service)
}

// tlsUse says how a probe uses TLS.
type tlsUse int

const (
	tlsNever tlsUse = iota
	tlsAfter        // plain first; when that gives no clear answer, the same again over TLS
	tlsOnly         // the port speaks nothing else
)

// probes is the closed list, by port. Each question is the smallest one
// that makes the service say what it is.
var probes = []probe{
	{2375, docker, tlsAfter, askDocker},
	{2376, docker, tlsOnly, askDocker},
	// etcd tells its version also when it wants a login for the rest.
	{2379, service{name: "etcd", title: "the etcd key store", most: finding.SeverityCritical}, tlsAfter,
		askHTTP("/version", match{is: reachable, marks: []string{`"etcdserver"`}})},
	{3000, maybe(grafana), tlsAfter, askHTTP("/api/health",
		match{is: reachable, marks: []string{`"database"`, `"commit"`, `"version"`}},
		match{is: reachable, status: http.StatusServiceUnavailable, marks: []string{`"database"`, `"commit"`, `"version"`}})},
	{3306, service{name: "mysql", title: "a MySQL or MariaDB database", most: finding.SeverityCritical}, tlsNever, only(askMySQL)},
	{5432, service{name: "postgres", title: "a PostgreSQL database", most: finding.SeverityCritical}, tlsNever, only(askPostgres)},
	{5672, service{name: "amqp", title: "a RabbitMQ or other AMQP broker", most: finding.SeverityCritical}, tlsNever, only(askAMQP)},
	{6379, service{name: "redis", title: "a Redis or Valkey store", most: finding.SeverityCritical}, tlsAfter, only(askRedis)},
	{8001, kong, tlsAfter, askHTTP("/", match{is: noLogin, marks: []string{`"tagline"`, "Welcome to kong"}})},
	// Keycloak describes its first realm to anyone; Argo CD gives its page
	// for any path it does not know.
	{8080, argocd, tlsAfter, askHTTP("/realms/master",
		match{is: reachable, svc: keycloak, marks: []string{`"realm":"master"`, `"public_key"`}},
		match{is: reachable, marks: []string{"<title>Argo CD</title>"}})},
	{9000, portainer, tlsAfter, askHTTP("/",
		match{is: reachable, marks: []string{`ng-app="portainer"`}},
		match{is: reachable, svc: sonarqube, marks: []string{"<title>SonarQube"}},
		match{is: reachable, svc: minio, status: http.StatusForbidden, header: "Server", value: "MinIO"})},
	{9090, prometheus, tlsAfter, askHTTP("/api/v1/status/buildinfo", match{is: noLogin, marks: []string{`"goVersion"`}})},
	{9092, service{name: "kafka", title: "a Kafka broker", most: finding.SeverityCritical}, tlsAfter, only(askKafka)},
	{9200, elastic, tlsAfter, askHTTP("/",
		match{is: noLogin, marks: []string{`"cluster_name"`, `"tagline"`}},
		match{is: reachable, status: http.StatusUnauthorized, header: "WWW-Authenticate", value: `realm="security"`},
		match{is: reachable, status: http.StatusUnauthorized, header: "WWW-Authenticate", value: `realm="OpenSearch Security"`})},
	{9443, portainer, tlsOnly, askHTTP("/", match{is: reachable, marks: []string{`ng-app="portainer"`}})},
	// Not /pods, the usual proof: its answer holds the environment of every
	// container. A kubelet wants the same login for this check of its own,
	// which other programs that use this port, such as metrics-server, do
	// not have; those answer /healthz to anyone.
	{10250, kubelet, tlsOnly, askHTTP("/healthz/syncloop",
		match{is: noLogin, whole: "ok"},
		match{is: reachable, svc: maybe(kubelet), status: http.StatusUnauthorized, whole: "Unauthorized"},
		match{is: reachable, status: http.StatusForbidden, marks: []string{"Forbidden (user=system:anonymous"}})},
	{15672, service{name: "rabbitmq-management", title: "the RabbitMQ management page", most: finding.SeverityHigh}, tlsAfter,
		askHTTP("/", match{is: reachable, marks: []string{"<title>RabbitMQ Management</title>"}})},
	{27017, service{name: "mongodb", title: "a MongoDB database", most: finding.SeverityCritical}, tlsAfter, only(askMongo)},
}

var askDocker = askHTTP("/version", match{is: noLogin, marks: []string{`"ApiVersion"`}})

// only makes the ask of a probe that knows one service.
func only(ask func(net.Conn) state) func(net.Conn, string) (state, service) {
	return func(c net.Conn, _ string) (state, service) { return ask(c), service{} }
}

// look asks the question at a. It opens one connection, and a second one
// only to ask the same over TLS. It returns the connections it tried.
func (p probe) look(ctx context.Context, dial egress.DialFunc, host string, a netip.Addr) (state, service, int) {
	s, svc := p.once(ctx, dial, host, a, p.tls == tlsOnly)
	if s != tryTLS {
		return s, svc, 1
	}
	if p.tls != tlsAfter {
		return unknown, p.svc, 1
	}
	if s, svc = p.once(ctx, dial, host, a, true); s != reachable && s != noLogin {
		return unknown, p.svc, 2 // the port was open a moment ago
	}
	return s, svc, 2
}

func (p probe) once(ctx context.Context, dial egress.DialFunc, host string, a netip.Addr, secure bool) (state, service) {
	c, err := dial(ctx, "tcp", net.JoinHostPort(a.String(), strconv.Itoa(p.port)))
	if err != nil {
		var ne net.Error
		switch {
		case errors.Is(err, egress.ConnRefused):
			return closed, p.svc
		case errors.As(err, &ne) && ne.Timeout():
			return silent, p.svc
		}
		return noRoute, p.svc
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	end := time.Now().Add(probeTimeout)
	if err := c.SetDeadline(end); err != nil {
		return unknown, p.svc
	}
	ask := c // c itself stays the raw connection, which a cancel closes
	if secure {
		// The certificate is not checked: the question is what listens here,
		// nothing secret is sent, and such services often sign their own.
		ask = tls.Client(c, &tls.Config{ServerName: host, InsecureSkipVerify: true})
	}
	s, svc := p.ask(ask, host)
	if svc.name == "" {
		svc = p.svc
	}
	if s == tryTLS && !time.Now().Before(end) {
		s = unknown // it said nothing in time, which is no sign of TLS
	}
	return s, svc
}

// match is an answer askHTTP recognises: every field that is set must hold.
type match struct {
	is     state
	svc    service  // when it is not the probe's
	status int      // 200 when zero
	header string   // a header that must hold value
	value  string   //
	marks  []string // texts the body must hold
	whole  string   // the whole body, but for space around it
}

func (m match) holds(res *http.Response, body []byte) bool {
	status := m.status
	if status == 0 {
		status = http.StatusOK
	}
	if res.StatusCode != status || m.header != "" && !holds(res.Header.Values(m.header), m.value) {
		return false
	}
	for _, t := range m.marks {
		if !bytes.Contains(body, []byte(t)) {
			return false
		}
	}
	return m.whole == "" || string(bytes.TrimSpace(body)) == m.whole
}

// holds says whether one of the values of a header has s in it.
func holds(values []string, s string) bool {
	return slices.ContainsFunc(values, func(v string) bool { return strings.Contains(v, s) })
}

// askHTTP sends one GET and returns the first match that holds. A page that
// matches none is unknown, since nothing proves which service it is.
// Redirects are not followed; one to https, a 400, an answer that is not
// HTTP and none at all are possible signs that the port speaks TLS.
func askHTTP(path string, matches ...match) func(net.Conn, string) (state, service) {
	return func(c net.Conn, host string) (state, service) {
		req, err := http.NewRequest(http.MethodGet, "http://"+bracket(host)+path, nil)
		if err != nil {
			return unknown, service{}
		}
		req.Header.Set("User-Agent", "cops")
		req.Header.Set("Accept", "text/html,*/*")
		req.Close = true
		if err := req.Write(c); err != nil {
			return tryTLS, service{}
		}
		// The limit is on the whole answer, headers included.
		r := bufio.NewReader(io.LimitReader(c, maxAnswer))
		res, err := http.ReadResponse(r, req)
		if err != nil {
			return tryTLS, service{}
		}
		defer res.Body.Close()
		body, _ := io.ReadAll(res.Body) // a cut answer may still hold the marks
		for _, m := range matches {
			if m.holds(res, body) {
				return m.is, m.svc
			}
		}
		toTLS := res.StatusCode/100 == 3 && strings.HasPrefix(res.Header.Get("Location"), "https://")
		if toTLS || res.StatusCode == http.StatusBadRequest {
			return tryTLS, service{}
		}
		return unknown, service{}
	}
}

// askRedis sends PING, which Redis refuses before the login when it has one.
func askRedis(c net.Conn) state {
	if _, err := io.WriteString(c, "PING\r\n"); err != nil {
		return tryTLS
	}
	b := readSome(c, 5)
	switch {
	case bytes.HasPrefix(b, []byte("+PONG")):
		return noLogin
	case bytes.HasPrefix(b, []byte("-NOAU")), bytes.HasPrefix(b, []byte("-DENI")): // NOAUTH, protected mode
		return reachable
	}
	return tryTLS
}

// askPostgres asks whether the server speaks TLS. It answers with one
// letter before any login; no login is tried.
func askPostgres(c net.Conn) state {
	if _, err := c.Write([]byte{0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f}); err != nil {
		return unknown
	}
	if b := readSome(c, 1); len(b) == 1 && (b[0] == 'S' || b[0] == 'N') {
		return reachable
	}
	return unknown
}

// askMySQL sends nothing: the server speaks first, with its protocol
// version (10) after a 4-byte header whose last byte, the sequence, is 0. A
// host that is not allowed gets an error packet (0xff) there instead.
func askMySQL(c net.Conn) state {
	if b := readSome(c, 5); len(b) == 5 && b[3] == 0 && (b[4] == 10 || b[4] == 0xff) {
		return reachable
	}
	return unknown
}

// kafkaID is the number a broker repeats in its answer.
const kafkaID = 0x636f7073

// askKafka asks for the metadata of no topics. A broker that wants a login
// closes the connection instead of answering.
func askKafka(c net.Conn) state {
	var m []byte
	m = binary.BigEndian.AppendUint16(m, 3)       // Metadata
	m = binary.BigEndian.AppendUint16(m, 1)       // version 1: an empty list means no topics
	m = binary.BigEndian.AppendUint32(m, kafkaID) //
	m = binary.BigEndian.AppendUint16(m, 4)       // the client's name
	m = append(m, "cops"...)
	m = binary.BigEndian.AppendUint32(m, 0) // no topics
	if _, err := c.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(m))), m...)); err != nil {
		return tryTLS
	}
	if b := readSome(c, 8); len(b) == 8 && binary.BigEndian.Uint32(b[4:]) == kafkaID {
		return noLogin
	}
	return tryTLS
}

// askAMQP names the protocol version and reads the start of the answer. A
// broker begins with connection.start, or sends the version it wants.
func askAMQP(c net.Conn) state {
	if _, err := io.WriteString(c, "AMQP\x00\x00\x09\x01"); err != nil {
		return unknown
	}
	b := readSome(c, 11)
	start := len(b) == 11 && bytes.HasPrefix(b, []byte{1, 0, 0}) && bytes.HasSuffix(b, []byte{0, 10, 0, 10})
	if start || bytes.HasPrefix(b, []byte("AMQP")) {
		return reachable
	}
	return unknown
}

// mongoHello is the command hostInfo in an OP_MSG. It asks about the
// machine, not about data, and a server with a login refuses it.
var mongoHello = func() []byte {
	doc := "\x10hostInfo\x00\x01\x00\x00\x00" + "\x02$db\x00\x06\x00\x00\x00admin\x00" + "\x00"
	le := binary.LittleEndian
	m := le.AppendUint32(nil, uint32(16+4+1+4+len(doc))) // the length of all
	m = le.AppendUint32(m, mongoID)
	m = le.AppendUint32(m, 0)    // it answers nothing
	m = le.AppendUint32(m, 2013) // OP_MSG
	m = le.AppendUint32(m, 0)    // no flags
	m = append(m, 0)             // one document follows
	m = le.AppendUint32(m, uint32(4+len(doc)))
	return append(m, doc...)
}()

// mongoID is the number a server repeats in its answer.
const mongoID = 0x636f7073

// askMongo sends hostInfo. Servers before 3.6 do not know the message and
// close the connection, so they are unknown.
func askMongo(c net.Conn) state {
	if _, err := c.Write(mongoHello); err != nil {
		return tryTLS
	}
	le := binary.LittleEndian
	h := readSome(c, 16)
	if len(h) != 16 || le.Uint32(h[8:]) != mongoID || le.Uint32(h[12:]) != 2013 {
		return tryTLS
	}
	body := readSome(c, min(int(le.Uint32(h)), maxAnswer)-16)
	if bytes.Contains(body, []byte("\x01ok\x00\x00\x00\x00\x00\x00\x00\xf0\x3f")) { // ok: 1.0
		return noLogin
	}
	return reachable
}

// readSome reads up to n bytes, fewer when the other side stops.
func readSome(r io.Reader, n int) []byte {
	b := make([]byte, max(n, 0))
	got, _ := io.ReadFull(r, b) // a short answer is judged by its length
	return b[:got]
}

// bracket writes an IPv6 address the way a URL wants it.
func bracket(host string) string {
	if a, err := netip.ParseAddr(host); err == nil && a.Is6() {
		return "[" + a.WithZone("").String() + "]"
	}
	return host
}
