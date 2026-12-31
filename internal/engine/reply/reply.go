// Package reply reads one HTTP answer for the red engines, up to a limit, and
// says whether the body it read is whole. An engine that finds nothing in a
// body that was cut has not checked the rest of it.
package reply

import (
	"bufio"
	"io"
	"net/http"
	"slices"
)

// Cut says why a body is not whole.
type Cut int

const (
	Whole   Cut = iota // all of the body was read
	Broken             // the answer stopped before its end: a timeout or a closed connection
	TooLong            // the answer is longer than the limit
)

// Read reads the answer to req from conn, at most limit bytes of it with its
// headers. An error means that there is no answer to judge.
func Read(conn io.Reader, req *http.Request, limit int64) (*http.Response, []byte, Cut, error) {
	lr := &io.LimitedReader{R: conn, N: limit}
	resp, err := http.ReadResponse(bufio.NewReader(lr), req)
	if err != nil {
		return nil, nil, Whole, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	// A body with no length and no chunks ends where the connection does, so
	// one that stops at the limit gives no error.
	noEnd := resp.ContentLength < 0 && !slices.Contains(resp.TransferEncoding, "chunked")
	switch {
	case lr.N <= 0 && (err != nil || noEnd):
		return resp, body, TooLong, nil
	case err != nil:
		return resp, body, Broken, nil
	}
	return resp, body, Whole, nil
}
