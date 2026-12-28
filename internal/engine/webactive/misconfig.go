package webactive

import (
	"net/http"
	"strings"

	"github.com/sgnd/cops/internal/finding"
)

// unsafeMethods are the methods that, if a server advertises them, are a
// misconfiguration worth reporting: they write, change state, or echo the
// request back. cops only READS the Allow header to see them; it never SENDS
// one of them, so it changes nothing and runs no destructive request.
var unsafeMethods = []string{http.MethodPut, http.MethodDelete, http.MethodPatch, "TRACE", "CONNECT"}

// misconfig makes one OPTIONS request and reads the methods the server says it
// allows. OPTIONS is a safe, read-only request; the engine never sends a
// write or destructive method, it only reports that the server advertises one.
func (c *checker) misconfig() error {
	resp, err := c.send(http.MethodOptions, "/", "")
	if err != nil {
		return err
	}
	if resp == nil {
		return nil
	}
	allow := strings.ToUpper(resp.header.Get("Allow"))
	if allow == "" {
		return nil
	}
	for _, m := range unsafeMethods {
		if methodListed(allow, m) {
			return c.add(
				"web-unsafe-method-advertised",
				"the server advertises a method that writes or changes state, which is often left on by mistake",
				"turn off any HTTP method the application does not need (PUT, DELETE, PATCH, TRACE, CONNECT) at the server or proxy",
				finding.SeverityMedium, "CWE-650", "A05:2021",
			)
		}
	}
	return nil
}

// methodListed reports whether the uppercase Allow header lists method m as a
// whole word, so "PUT" does not match inside "INPUT".
func methodListed(allow, m string) bool {
	for _, part := range strings.Split(allow, ",") {
		if strings.TrimSpace(part) == m {
			return true
		}
	}
	return false
}
