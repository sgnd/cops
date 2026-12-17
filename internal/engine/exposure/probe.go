package exposure

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"syscall"
	"time"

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
)

// maxAnswer bounds what is read of an answer, in bytes.
const maxAnswer = 64 << 10

// probe is one port and the one question asked there.
type probe struct {
	port    int
	service string           // the start of the rule name
	title   string           // the service in a finding's title
	most    finding.Severity // the highest severity a finding of it gets
	ask     func(c net.Conn, host string) state
}

// probes is the closed list, by port. Each question is the smallest one
// that makes the service say what it is.
var probes = []probe{
	{2375, "docker", "the Docker API", finding.SeverityCritical, askHTTP("/version", noLogin, `"ApiVersion"`)},
	// etcd tells its version also when it wants a login for the rest.
	{2379, "etcd", "the etcd key store", finding.SeverityCritical, askHTTP("/version", reachable, `"etcdserver"`)},
	{3306, "mysql", "a MySQL or MariaDB database", finding.SeverityCritical, askMySQL},
	{5432, "postgres", "a PostgreSQL database", finding.SeverityCritical, askPostgres},
	{6379, "redis", "a Redis or Valkey store", finding.SeverityCritical, askRedis},
	{8001, "kong-admin", "the Kong admin API", finding.SeverityCritical, askHTTP("/", noLogin, `"tagline"`, "Welcome to kong")},
	{9090, "prometheus", "the Prometheus server", finding.SeverityMedium, askHTTP("/api/v1/status/buildinfo", noLogin, `"goVersion"`)},
	{9092, "kafka", "a Kafka broker", finding.SeverityCritical, askKafka},
	{9100, "node-exporter", "the metrics of the machine (node_exporter)", finding.SeverityMedium, askHTTP("/metrics", noLogin, "# HELP ")},
	{9200, "elasticsearch", "an Elasticsearch or OpenSearch store", finding.SeverityCritical, askHTTP("/", noLogin, `"cluster_name"`, `"tagline"`)},
	{27017, "mongodb", "a MongoDB database", finding.SeverityCritical, askHTTP("/", reachable, "MongoDB over HTTP")},
}

// look opens one connection to the port at a and asks the question.
func (p probe) look(ctx context.Context, host string, a netip.Addr) state {
	d := net.Dialer{Timeout: dialTimeout}
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(a.String(), strconv.Itoa(p.port)))
	if err != nil {
		var ne net.Error
		switch {
		case errors.Is(err, syscall.ECONNREFUSED):
			return closed
		case errors.As(err, &ne) && ne.Timeout():
			return silent
		}
		return noRoute
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	if err := c.SetDeadline(time.Now().Add(probeTimeout)); err != nil {
		return unknown
	}
	return p.ask(c, host)
}

// askHTTP sends one GET and returns found when the answer is 200 and holds
// every mark. A service that wants a login answers 401 or 403 instead; it
// is then unknown, since nothing proves which service it is. Redirects are
// not followed.
func askHTTP(path string, found state, marks ...string) func(net.Conn, string) state {
	return func(c net.Conn, host string) state {
		req, err := http.NewRequest(http.MethodGet, "http://"+bracket(host)+path, nil)
		if err != nil {
			return unknown
		}
		req.Header.Set("User-Agent", "cops")
		req.Close = true
		if err := req.Write(c); err != nil {
			return unknown
		}
		// The limit is on the whole answer, headers included.
		r := bufio.NewReader(io.LimitReader(c, maxAnswer))
		res, err := http.ReadResponse(r, req)
		if err != nil {
			return unknown
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			return unknown
		}
		body, _ := io.ReadAll(res.Body) // a cut answer may still hold the marks
		for _, m := range marks {
			if !bytes.Contains(body, []byte(m)) {
				return unknown
			}
		}
		return found
	}
}

// askRedis sends PING, which Redis refuses before the login when it has one.
func askRedis(c net.Conn, _ string) state {
	if _, err := io.WriteString(c, "PING\r\n"); err != nil {
		return unknown
	}
	b := readSome(c, 5)
	switch {
	case bytes.HasPrefix(b, []byte("+PONG")):
		return noLogin
	case bytes.HasPrefix(b, []byte("-NOAU")), bytes.HasPrefix(b, []byte("-DENI")): // NOAUTH, protected mode
		return reachable
	}
	return unknown
}

// askPostgres asks whether the server speaks TLS. It answers with one
// letter before any login; no login is tried.
func askPostgres(c net.Conn, _ string) state {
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
func askMySQL(c net.Conn, _ string) state {
	if b := readSome(c, 5); len(b) == 5 && b[3] == 0 && (b[4] == 10 || b[4] == 0xff) {
		return reachable
	}
	return unknown
}

// kafkaID is the number a broker repeats in its answer.
const kafkaID = 0x636f7073

// askKafka asks for the metadata of no topics. A broker that wants a login
// closes the connection instead of answering.
func askKafka(c net.Conn, _ string) state {
	var m []byte
	m = binary.BigEndian.AppendUint16(m, 3)       // Metadata
	m = binary.BigEndian.AppendUint16(m, 1)       // version 1: an empty list means no topics
	m = binary.BigEndian.AppendUint32(m, kafkaID) //
	m = binary.BigEndian.AppendUint16(m, 4)       // the client's name
	m = append(m, "cops"...)
	m = binary.BigEndian.AppendUint32(m, 0) // no topics
	if _, err := c.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(m))), m...)); err != nil {
		return unknown
	}
	if b := readSome(c, 8); len(b) == 8 && binary.BigEndian.Uint32(b[4:]) == kafkaID {
		return noLogin
	}
	return unknown
}

// readSome reads up to n bytes, fewer when the other side stops.
func readSome(r io.Reader, n int) []byte {
	b := make([]byte, n)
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
