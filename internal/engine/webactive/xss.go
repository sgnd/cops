package webactive

import (
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"strings"

	"github.com/sgnd/cops/internal/engine"
	"github.com/sgnd/cops/internal/engine/reply"
	"github.com/sgnd/cops/internal/finding"
)

// probeParams are the query parameters the reflection probe tries, cops's own
// fixed list of names a reflecting page commonly reads. None writes or changes
// state; each is tried with one GET.
var probeParams = []string{"q", "search", "s", "name", "query", "message"}

// marker is the inert probe cops reflects to prove XSS. It is a unique,
// non-executing token wrapped in an unknown HTML element: <copsXXXX>. No
// browser runs an unknown element, it carries no script and no event handler,
// and it reads nothing. If a response reflects it verbatim (unescaped), the
// page failed to encode the angle brackets, which is the weakness; if the page
// returns it encoded (&lt;cops...&gt;), there is no finding.
type marker struct {
	token string // the unique run token
	probe string // the inert element sent as the value: <copsTOKEN>
}

// newMarker makes a fresh, unique marker for one run.
func newMarker() marker {
	var b [8]byte
	_, _ = rand.Read(b[:])
	tok := "cops" + hex.EncodeToString(b[:])
	return marker{token: tok, probe: "<" + tok + ">"}
}

// xss sends the reflection probe through each candidate parameter and raises a
// finding when the inert marker comes back unescaped. A marker reflected in an
// HTML/attribute context is reflected XSS; one reflected inside a <script>
// block is a DOM/JS-sink XSS. The marker never executes; the proof is only
// that the page echoed the angle brackets without encoding them.
func (c *checker) xss() error {
	m := newMarker()
	reflected, dom := false, false
	var stop error
	for _, p := range probeParams {
		resp, err := c.get("/", p+"="+url.QueryEscape(m.probe))
		if err != nil {
			stop = err // a stop (budget/deadline) ends the check; what was seen so far is still reported
			break
		}
		if resp == nil {
			continue
		}
		c.pages++
		if reply.Refused(resp.status) {
			c.refused++
		}
		where, ok := reflects(resp.body, m.probe)
		if !ok {
			// No marker in a body that was cut or is compressed says nothing
			// of what was not read.
			switch resp.cut {
			case reply.Broken:
				c.counts[engine.CountNotSeen]++
			case reply.Compressed:
				c.counts[engine.CountCompressed]++
				c.counts[engine.CountNotSeen]++
			case reply.TooLong:
				c.counts[engine.CountCut]++
			}
			continue
		}
		if where == inScript {
			dom = true
		} else {
			reflected = true
		}
	}
	if reflected {
		if err := c.add(
			"web-xss-reflected",
			"a request parameter is reflected into the page without encoding, so a script could be injected",
			"encode every value from the request before it is written into the page (HTML-encode <, >, \" and '), or use a template that encodes by default",
			finding.SeverityHigh, "CWE-79", "A03:2021",
		); err != nil {
			return err
		}
	}
	if dom {
		if err := c.add(
			"web-xss-dom",
			"a request parameter is reflected into a script context without encoding, so a script could be injected",
			"never write a request value into a script or a DOM sink unencoded; encode for the JavaScript context or avoid the sink",
			finding.SeverityHigh, "CWE-79", "A03:2021",
		); err != nil {
			return err
		}
	}
	return stop
}

// where a reflection landed.
type sink int

const (
	notReflected sink = iota
	inBody            // HTML text or attribute context
	inScript          // inside a <script> ... </script> block
)

// reflects reports where probe appears verbatim in body. It looks for the
// exact bytes of the probe: an encoded copy (&lt;cops...&gt;) does not match,
// so a page that encodes its output gives no finding. A match inside an open
// <script> block (no closing </script> before it) is a script-context
// reflection.
func reflects(body []byte, probe string) (sink, bool) {
	s := string(body)
	i := strings.Index(s, probe)
	if i < 0 {
		return notReflected, false
	}
	before := strings.ToLower(s[:i])
	openScript := strings.LastIndex(before, "<script")
	if openScript >= 0 {
		closeScript := strings.LastIndex(before, "</script")
		if closeScript < openScript {
			return inScript, true
		}
	}
	return inBody, true
}
