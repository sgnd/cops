package web

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"

	"github.com/sgnd/cops/internal/engine"
	"github.com/sgnd/cops/internal/finding"
)

// The ids and areas of the TLS findings.
const (
	cweWeakCrypto = "CWE-327" // use of a broken or risky cryptographic algorithm
	cweCert       = "CWE-295" // improper certificate validation
	owaspCrypto   = "A02:2021-Cryptographic Failures"
)

// tlsFindings reports what the main handshake showed: the certificate's
// validity, and whether the negotiated protocol is already weak. The capped
// probes in protocolAndCipherProbes add what one handshake cannot show.
func (c *checker) tlsFindings(state tls.ConnectionState) error {
	if state.Version < tls.VersionTLS12 {
		c.weakProto = true
	}
	return c.certFindings(state)
}

// certFindings verifies the server certificate by hand (the handshake did
// not) and reports it expired, not yet valid, untrusted or ending soon.
func (c *checker) certFindings(state tls.ConnectionState) error {
	if len(state.PeerCertificates) == 0 {
		return nil
	}
	leaf := state.PeerCertificates[0]
	now := c.now()
	switch {
	case now.After(leaf.NotAfter):
		return c.add(finding.KindTLS, "tls-cert-expired", "the TLS certificate has expired",
			"issue a new certificate for the host and renew it before it ends; use a short-lived certificate with automatic renewal",
			finding.SeverityHigh, cweCert, owaspCrypto)
	case now.Before(leaf.NotBefore):
		return c.add(finding.KindTLS, "tls-cert-not-yet-valid", "the TLS certificate is not valid yet",
			"check the certificate's start date and the clock of the host; serve a certificate that is valid now",
			finding.SeverityHigh, cweCert, owaspCrypto)
	}
	pool := x509.NewCertPool()
	for _, ic := range state.PeerCertificates[1:] {
		pool.AddCert(ic)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: c.host, Intermediates: pool, CurrentTime: now}); err != nil {
		if aerr := c.add(finding.KindTLS, "tls-cert-untrusted", "the TLS certificate is not trusted for this host",
			"serve a certificate from a trusted authority whose name matches the host, with the full chain of intermediates",
			finding.SeverityMedium, cweCert, owaspCrypto); aerr != nil {
			return aerr
		}
	}
	if now.Add(expirySoon).After(leaf.NotAfter) {
		return c.add(finding.KindTLS, "tls-cert-expiring-soon", "the TLS certificate ends soon",
			"renew the certificate now; set up automatic renewal so it does not lapse",
			finding.SeverityLow, cweCert, owaspCrypto)
	}
	return nil
}

// protocolAndCipherProbes asks the server, with a capped offer, whether it
// still accepts an old protocol (TLS 1.1 or lower) or a weak cipher. Each is
// an ordinary handshake that reads the answer and sends nothing else.
func (c *checker) protocolAndCipherProbes() error {
	if !c.weakProto {
		// InsecureSkipVerify: the probe only asks whether the handshake
		// completes and carries no data; the certificate is judged in
		// certFindings from the main connection.
		ok, err := c.handshakeProbe(engine.CountOldTLS, &tls.Config{
			ServerName: c.host, InsecureSkipVerify: true,
			MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11,
		})
		if err != nil {
			return err
		}
		c.weakProto = ok
	}
	if c.weakProto {
		if err := c.add(finding.KindTLS, "tls-weak-protocol", "the host accepts an obsolete TLS version (1.1 or older)",
			"turn off TLS 1.1, 1.0 and SSL on the host; serve only TLS 1.2 and 1.3",
			finding.SeverityMedium, cweWeakCrypto, owaspCrypto); err != nil {
			return err
		}
	}
	if ids := weakCipherIDs(); len(ids) > 0 {
		// InsecureSkipVerify as above: this probe only offers the weak ciphers
		// and reads whether the server accepts one.
		ok, err := c.handshakeProbe(engine.CountWeakCipher, &tls.Config{
			ServerName: c.host, InsecureSkipVerify: true,
			MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS12, CipherSuites: ids,
		})
		if err != nil {
			return err
		}
		if ok {
			return c.add(finding.KindTLS, "tls-weak-cipher", "the host accepts a weak TLS cipher",
				"turn off the weak cipher suites on the host; keep only the strong suites of TLS 1.2 and 1.3",
				finding.SeverityMedium, cweWeakCrypto, owaspCrypto)
		}
	}
	return nil
}

// handshakeProbe opens one connection through the guard and reports whether a
// handshake with cfg completes. A handshake the server refuses, by an alert or
// by closing the connection, is a "no", not an error. So is an offer that got
// no answer, because no connection was made or the time ran out, but that one
// is counted under unjudged: nobody saw a refusal.
func (c *checker) handshakeProbe(unjudged engine.Count, cfg *tls.Config) (bool, error) {
	ctx, cancel := context.WithTimeout(c.ctx, checkTimeout)
	defer cancel()
	raw, err := c.guard(ctx, "tcp", c.dialAddr())
	c.counts[engine.CountRequests]++
	if err != nil {
		c.counts[unjudged]++
		return false, c.ctx.Err()
	}
	defer raw.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
	}
	conn := tls.Client(raw, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			c.counts[unjudged]++
		}
		return false, c.ctx.Err()
	}
	_ = conn.Close()
	return true, c.ctx.Err()
}

// weakCipherIDs are the cipher suite ids Go knows to be weak. Offering only
// these shows whether the server still accepts one.
func weakCipherIDs() []uint16 {
	cs := tls.InsecureCipherSuites()
	ids := make([]uint16, 0, len(cs))
	for _, s := range cs {
		ids = append(ids, s.ID)
	}
	return ids
}
