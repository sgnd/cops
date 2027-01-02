package web

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strconv"

	"github.com/sgnd/cops/internal/engine"
	"github.com/sgnd/cops/internal/engine/reply"
	"github.com/sgnd/cops/internal/engine/weburl"
)

// userAgent names the client in the one request the header check sends. It is
// a generic name on purpose: the request carries nothing about who runs cops.
const userAgent = "cops"

// hello makes the main TLS connection through the egress guard and, from it,
// reads the TLS state and, when the web kind is wanted, the response headers.
// The certificate is NOT trusted here: the handshake skips Go's verification
// so the engine can read the certificate and verify it itself in tlsFindings,
// where an untrusted or expired one becomes a finding. No data of the service
// is read beyond the response headers, and a redirect is never followed.
func (c *checker) hello() (tls.ConnectionState, http.Header, error) {
	ctx, cancel := context.WithTimeout(c.ctx, checkTimeout)
	defer cancel()
	raw, err := c.guard(ctx, "tcp", c.dialAddr())
	c.counts[engine.CountRequests]++
	if err != nil {
		return tls.ConnectionState{}, nil, err
	}
	defer raw.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
	}
	// InsecureSkipVerify is deliberate: this is a passive outside check that
	// inspects the certificate and verifies it by hand in tlsFindings, where an
	// untrusted or expired one becomes a finding. The connection is used only
	// to read the TLS parameters and the response headers, never to send or
	// trust data, so skipping the handshake's own verification is safe here.
	conn := tls.Client(raw, &tls.Config{
		ServerName:         c.host,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
		MaxVersion:         tls.VersionTLS13,
	})
	if err := conn.HandshakeContext(ctx); err != nil {
		return tls.ConnectionState{}, nil, err
	}
	state := conn.ConnectionState()
	if !c.wantWeb {
		return state, nil, nil
	}
	resp, err := fetchHeaders(ctx, conn, c.host)
	if err != nil {
		// TLS came up; the headers just could not be read. The TLS findings
		// still stand, so this is not an error for the whole run. The
		// headers were not checked, and that is counted.
		c.counts[engine.CountUnreadable]++
		return state, nil, nil
	}
	if reply.Refused(resp.StatusCode) {
		c.counts[engine.CountRefused]++
	}
	return state, resp.Header, nil
}

// dialAddr is the literal address the guard dials: the resolved address and
// the HTTPS port, never a name.
func (c *checker) dialAddr() string {
	return net.JoinHostPort(c.addr.String(), strconv.Itoa(c.port))
}

// fetchHeaders sends one GET and returns the response, for its status and
// headers. It reads at most maxResponse bytes and never reads the body, which
// is closed, so no content of the page is kept; a redirect response is read for its headers and not followed.
func fetchHeaders(ctx context.Context, conn net.Conn, host string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+weburl.Host(host)+"/", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Close = true
	if err := req.Write(conn); err != nil {
		return nil, err
	}
	resp, err := reply.Final(bufio.NewReader(io.LimitReader(conn, maxResponse)), req)
	if err != nil {
		return nil, err
	}
	_ = resp.Body.Close()
	return resp, nil
}
