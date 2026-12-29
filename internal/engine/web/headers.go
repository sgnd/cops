package web

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/sgnd/cops/internal/finding"
)

// The ids and areas of the header findings.
const (
	cweHeaders   = "CWE-693"  // protection mechanism failure
	cweCleartext = "CWE-319"  // cleartext transmission of sensitive information
	cweClickjack = "CWE-1021" // improper restriction of rendered ui layers
	owaspConfig  = "A05:2021-Security Misconfiguration"
)

// headerFindings reports the security headers the response is missing or sets
// weakly, and the content security policy if it is missing or weak. It reads
// only the headers; the body is never read.
func (c *checker) headerFindings(hdr http.Header) error {
	csp := strings.TrimSpace(hdr.Get("Content-Security-Policy"))
	for _, f := range []struct {
		when        bool
		rule, title string
		fix         string
		sev         finding.Severity
		cwe, owasp  string
	}{
		{
			hdr.Get("Strict-Transport-Security") == "",
			"web-missing-hsts", "the response has no Strict-Transport-Security header",
			"send Strict-Transport-Security with a max-age of at least 15552000 (180 days), includeSubDomains, and consider preload",
			finding.SeverityMedium, cweCleartext, owaspConfig,
		},
		{
			hstsWeak(hdr.Get("Strict-Transport-Security")),
			"web-weak-hsts", "the Strict-Transport-Security max-age is short",
			"raise max-age to at least 15552000 (180 days) so browsers keep forcing HTTPS",
			finding.SeverityLow, cweCleartext, owaspConfig,
		},
		{
			!strings.EqualFold(strings.TrimSpace(hdr.Get("X-Content-Type-Options")), "nosniff"),
			"web-missing-content-type-options", "the response has no X-Content-Type-Options: nosniff",
			"send X-Content-Type-Options: nosniff so the browser does not guess the content type",
			finding.SeverityLow, cweHeaders, owaspConfig,
		},
		{
			hdr.Get("X-Frame-Options") == "" && !cspHasDirective(csp, "frame-ancestors"),
			"web-missing-frame-options", "the response can be framed by any site (no X-Frame-Options or CSP frame-ancestors)",
			"send X-Frame-Options: DENY or a Content-Security-Policy with frame-ancestors to stop clickjacking",
			finding.SeverityMedium, cweClickjack, owaspConfig,
		},
		{
			hdr.Get("Referrer-Policy") == "",
			"web-missing-referrer-policy", "the response has no Referrer-Policy header",
			"send Referrer-Policy, such as strict-origin-when-cross-origin, so the full URL does not leak to other sites",
			finding.SeverityLow, cweHeaders, owaspConfig,
		},
		{
			hdr.Get("Permissions-Policy") == "",
			"web-missing-permissions-policy", "the response has no Permissions-Policy header",
			"send Permissions-Policy to turn off browser features the site does not use, such as camera and geolocation",
			finding.SeverityLow, cweHeaders, owaspConfig,
		},
		{
			csp == "",
			"web-missing-csp", "the response has no Content-Security-Policy header",
			"send a Content-Security-Policy that sets default-src and script-src, so injected scripts cannot run",
			finding.SeverityMedium, cweHeaders, owaspConfig,
		},
		{
			csp != "" && cspWeak(csp),
			"web-weak-csp", "the Content-Security-Policy is weak (wildcard, unsafe-inline or unsafe-eval, or no script restriction)",
			"remove unsafe-inline and unsafe-eval and wildcard sources, and set default-src and script-src to the origins you trust",
			finding.SeverityMedium, cweHeaders, owaspConfig,
		},
	} {
		if !f.when {
			continue
		}
		if err := c.add(finding.KindWeb, f.rule, f.title, f.fix, f.sev, f.cwe, f.owasp); err != nil {
			return err
		}
	}
	return nil
}

// hstsWeak says whether an HSTS header is present but sets a max-age below the
// minimum. An absent header is not weak here: web-missing-hsts covers it.
func hstsWeak(v string) bool {
	if strings.TrimSpace(v) == "" {
		return false
	}
	age, ok := hstsMaxAge(v)
	return ok && age < minHSTS
}

// hstsMaxAge reads the max-age (seconds) from an HSTS header value.
func hstsMaxAge(v string) (int, bool) {
	for _, part := range strings.Split(v, ";") {
		part = strings.TrimSpace(part)
		if after, ok := strings.CutPrefix(strings.ToLower(part), "max-age="); ok {
			n, err := strconv.Atoi(strings.Trim(strings.TrimSpace(after), `"`))
			if err == nil {
				return n, true
			}
		}
	}
	return 0, false
}

// cspDirectives maps each directive name of a CSP to its lower-cased source
// tokens.
func cspDirectives(csp string) map[string][]string {
	out := map[string][]string{}
	for _, d := range strings.Split(csp, ";") {
		fields := strings.Fields(strings.ToLower(d))
		if len(fields) == 0 {
			continue
		}
		out[fields[0]] = fields[1:]
	}
	return out
}

// cspHasDirective says whether the CSP names a directive.
func cspHasDirective(csp, name string) bool {
	if csp == "" {
		return false
	}
	_, ok := cspDirectives(csp)[name]
	return ok
}

// cspWeak says whether a CSP leaves scripts open: an unsafe keyword, a
// wildcard script or default source, or no script restriction at all.
func cspWeak(csp string) bool {
	low := strings.ToLower(csp)
	if strings.Contains(low, "'unsafe-inline'") || strings.Contains(low, "'unsafe-eval'") {
		return true
	}
	ds := cspDirectives(csp)
	_, hasDefault := ds["default-src"]
	_, hasScript := ds["script-src"]
	if !hasDefault && !hasScript {
		return true
	}
	for _, name := range []string{"default-src", "script-src"} {
		for _, src := range ds[name] {
			if src == "*" || src == "http:" || src == "https:" {
				return true
			}
		}
	}
	return false
}
