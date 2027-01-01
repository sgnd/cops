// Package reply reads one HTTP answer for the red engines, up to a limit, and
// says whether the body it read is whole. An engine that finds nothing in a
// body that was cut has not checked the rest of it.
package reply

import (
	"bufio"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/sgnd/cops/internal/egress"
)

// NoHTTPS reports whether err, of a connection or of its TLS handshake, shows
// that the port has no HTTPS: the host refused the connection, or answered
// with something that is not TLS. Any other error, such as a TLS alert, a
// reset or a timeout, leaves that open.
func NoHTTPS(err error) bool {
	var notTLS tls.RecordHeaderError
	return errors.Is(err, egress.ConnRefused) || errors.As(err, &notTLS)
}

// Refused reports whether an answer with this status comes from something that
// stands in front of the application, or in place of it. What is found in it,
// or not found, says little of the application. 401 and 403 are a door Cops
// does not go through, as it never logs in; 429 is a limit on requests; a 5xx
// is an application that broke, or a proxy that cannot reach it. A 404 is not
// one: many checks ask for a page that should not be there.
func Refused(status int) bool {
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusTooManyRequests:
		return true
	}
	return status >= 500
}

// Cut says why a body is not whole, or cannot be read as it is.
type Cut int

const (
	Whole      Cut = iota // all of the body was read
	Broken                // the answer stopped before its end: a timeout or a closed connection
	TooLong               // the answer is longer than the limit
	Compressed            // the body came in a coding nobody asked for, and nothing here unpacks it
)

// Final reads the headers of the final answer to req. An interim one, such as
// 103 Early Hints, stands before it and is passed over.
func Final(r *bufio.Reader, req *http.Request) (*http.Response, error) {
	for {
		resp, err := http.ReadResponse(r, req)
		if err != nil || resp.StatusCode >= 200 || resp.StatusCode == http.StatusSwitchingProtocols {
			return resp, err
		}
	}
}

// codings are the content codings that make a body unreadable as text.
var codings = []string{"gzip", "x-gzip", "deflate", "compress", "x-compress", "br", "zstd"}

// compressed reports whether the headers name one of codings. Any other value,
// such as "identity" or a charset put there by mistake, leaves the body plain.
func compressed(h http.Header) bool {
	return slices.ContainsFunc(strings.Split(strings.Join(h.Values("Content-Encoding"), ","), ","), func(v string) bool {
		return slices.Contains(codings, strings.ToLower(strings.TrimSpace(v)))
	})
}

// Read reads the answer to req from conn, at most limit bytes of it with its
// headers. An error means that there is no answer to judge.
func Read(conn io.Reader, req *http.Request, limit int64) (*http.Response, []byte, Cut, error) {
	lr := &io.LimitedReader{R: conn, N: limit}
	resp, err := Final(bufio.NewReader(lr), req)
	if err != nil {
		return nil, nil, Whole, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	// A body with no length and no chunks ends where the connection does, so
	// one that stops at the limit gives no error.
	noEnd := resp.ContentLength < 0 && !slices.Contains(resp.TransferEncoding, "chunked")
	switch {
	case len(body) > 0 && compressed(resp.Header):
		return resp, body, Compressed, nil
	case lr.N <= 0 && (err != nil || noEnd):
		return resp, body, TooLong, nil
	case err != nil:
		return resp, body, Broken, nil
	}
	return resp, body, Whole, nil
}
