package template

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Every key of a template is either carried out, has no effect on what is sent
// and matched, or refuses the template. A key that is dropped would let a
// check that never ran read as done.

// The errors for a template whose keys ask for more than the engine does.
var (
	ErrUnsupportedKey = errors.New("template: it has a key, or a value of one, that Cops does not carry out")
	ErrOtherTarget    = errors.New("template: it asks another host, port or scheme than Cops does")
	ErrNothingToSend  = errors.New("template: a request has no path or name, so nothing would be sent")
	ErrNoMatcher      = errors.New("template: a request has no matcher, or an empty one, so it would never find anything")
	ErrOtherAnswer    = errors.New("template: a header asks for something other than the plain page, such as a compressed or partial one")
	ErrUnknownVar     = errors.New("template: it uses a {{variable}} or function Cops does not know")
)

// keyRule says whether the engine does what a value of a key asks.
type keyRule func(v any) bool

// read is the rule of a key the engine carries out, or that has no effect.
func read(any) bool { return true }

// only is the rule of a key with the few values the engine carries out.
func only(values ...string) keyRule {
	return func(v any) bool { return slices.Contains(values, strings.ToLower(fmt.Sprint(v))) }
}

var (
	off       = only("false")
	on        = only("true")
	condition = only("and", "or")
)

// The keys of each part of a template. A key that is not here is refused.
var (
	topKeys = map[string]keyRule{
		"id": read, "info": read,
		"http": read, "requests": read, "tcp": read, "network": read, "dns": read, "ssl": read,
		"self-contained": off, "stop-at-first-match": off,
	}
	httpKeys = map[string]keyRule{
		"method": read, "path": read, "headers": read, "body": only(""), "stop-at-first-match": read,
		"matchers": read, "matchers-condition": condition, "extractors": read,
		"redirects": off, "host-redirects": off, "cookie-reuse": off, "disable-cookie": on,
		"unsafe": off, "race": off, "pipeline": off, "self-contained": off,
		"skip-variables-check": off, "iterate-all": off,
		"id": read, "name": read, "threads": read, "max-redirects": read, // no effect
	}
	tcpKeys = map[string]keyRule{
		"host": ownAddress, "port": ownPort, "inputs": read, "read-all": on,
		"matchers": read, "matchers-condition": condition, "extractors": read,
		"stop-at-first-match": off, "self-contained": off,
		"id": read, "threads": read, // no effect
	}
	inputKeys = map[string]keyRule{"data": read, "type": only("text")}
	dnsKeys   = map[string]keyRule{
		"name": read, "type": only("a"), "class": only("in", "inet"), "recursion": on,
		"matchers": read, "matchers-condition": condition, "extractors": read,
		"id": read, "retries": read, // no effect: a question with no reply is counted as not seen
	}
	sslKeys = map[string]keyRule{
		"address": ownAddress, "matchers": read, "matchers-condition": condition, "extractors": read,
		"id": read, "name": read, // no effect
	}
	matcherKeys = map[string]keyRule{
		"type": read, "part": read, "condition": condition, "negative": read,
		"words": read, "status": read, "regex": read, "size": read, "binary": read,
		"internal": off, "case-insensitive": off, "match-all": off,
		"name": read, // no effect
	}
	extractorKeys = map[string]keyRule{
		"type": read, "part": read, "group": read, "regex": read, "kval": read, "json": read,
		"internal": off, "case-insensitive": off,
		"name": read, // no effect
	}
)

// list is a key that holds a list of maps, with the keys of one of them.
type list struct {
	name string
	keys map[string]keyRule
}

// lists are the ones of a request.
var lists = []list{{"inputs", inputKeys}, {"matchers", matcherKeys}, {"extractors", extractorKeys}}

// blocks are the protocol keys, each a list of requests.
var blocks = []list{
	{"http", httpKeys}, {"requests", httpKeys}, {"tcp", tcpKeys}, {"network", tcpKeys}, {"dns", dnsKeys}, {"ssl", sslKeys},
}

// loadHost stands in for the target while a template is checked at the load.
const loadHost = "host.invalid"

var loadVars = baseVars("https", loadHost, httpsPort)

// ownAddress is true for the one address the engine asks, alone or as the one
// item of a list.
func ownAddress(v any) bool {
	if l, ok := v.([]any); ok && len(l) == 1 {
		v = l[0]
	}
	s, ok := v.(string)
	if !ok {
		return false
	}
	s, ok = interpolate(s, loadVars)
	return ok && (s == loadHost || s == loadHost+":"+strconv.Itoa(httpsPort))
}

// ownPort is true for the one port the engine asks.
func ownPort(v any) bool {
	s, ok := interpolate(fmt.Sprint(v), loadVars)
	return ok && s == strconv.Itoa(httpsPort)
}

// keyRe is the shape of a key that may stand in an error. Any other is text
// from the template and is not repeated.
var keyRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,39}$`)

// checkKeys refuses a map with a key, or a value of one, that the engine does
// not carry out. The first in order is named, so the error is the same in
// every run.
func checkKeys(m map[string]any, keys map[string]keyRule) error {
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	slices.Sort(names)
	for _, k := range names {
		rule, ok := keys[k]
		switch {
		case ok && rule(m[k]):
		case ok && (k == "host" || k == "port" || k == "address"):
			return ErrOtherTarget
		case keyRe.MatchString(k):
			return fmt.Errorf("%w: %s", ErrUnsupportedKey, k)
		default:
			return ErrUnsupportedKey
		}
	}
	return nil
}

// checkAllKeys checks the keys of a whole template.
func checkAllKeys(top map[string]any) error {
	if err := checkKeys(top, topKeys); err != nil {
		return err
	}
	for _, b := range blocks {
		err := each(top[b.name], func(req map[string]any) error {
			if err := checkKeys(req, b.keys); err != nil {
				return err
			}
			for _, l := range lists {
				if err := each(req[l.name], func(m map[string]any) error { return checkKeys(m, l.keys) }); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// each calls f for every map of a list. A list that is not there is empty.
func each(v any, f func(map[string]any) error) error {
	if v == nil {
		return nil
	}
	items, ok := v.([]any)
	if !ok {
		return ErrBadTemplate
	}
	for _, it := range items {
		m, ok := it.(map[string]any)
		if !ok {
			return ErrBadTemplate
		}
		if err := f(m); err != nil {
			return err
		}
	}
	return nil
}

// headerRe is the shape of a header name that is sent. Go leaves out any
// other without a word.
var headerRe = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")

// httpLineRe is the end of an HTTP request line, after any of the separators
// a server may take: a space, a tab, a vertical tab, a form feed or a bare CR.
// A newline counts too, so a line that starts with HTTP/1 is refused as well.
var httpLineRe = regexp.MustCompile(`(?i)[\s\v]HTTP/[0-9]`)

// overrides are the names, in small letters and with dashes, by which a
// request asks a server to treat it as one of another method.
var overrides = []string{"x-http-method-override", "x-http-method", "x-method-override", "-method"}

// isOverride says whether a header or a query name is one of them. Many
// servers read "_" and "-" in a header name as the same.
func isOverride(name string) bool {
	return slices.Contains(overrides, strings.ToLower(strings.ReplaceAll(strings.TrimSpace(name), "_", "-")))
}

// overridesMethod says whether the query of path asks for a method that is
// not read-only.
func overridesMethod(path string) bool {
	_, query, _ := strings.Cut(path, "?")
	for _, pair := range strings.FieldsFunc(query, func(r rune) bool { return r == '&' || r == ';' || r == '?' }) {
		name, value, _ := strings.Cut(pair, "=")
		if n, err := url.QueryUnescape(name); err == nil {
			name = n
		}
		if v, err := url.QueryUnescape(value); err == nil {
			value = v
		}
		if isOverride(name) && !httpMethodAllowed(strings.ToUpper(strings.TrimSpace(value))) {
			return true
		}
	}
	return false
}

// checkRequests refuses a template with a request that could not be sent or
// judged as it is written.
func (t *Template) checkRequests() error {
	for _, r := range t.HTTP {
		if len(r.Paths) == 0 {
			return ErrNothingToSend
		}
		for _, p := range r.Paths {
			u, ok := interpolate(p, loadVars)
			if !ok {
				return ErrUnknownVar
			}
			path, _, ok := requestPath(u, loadHost, "https", httpsPort)
			if !ok {
				return ErrOtherTarget
			}
			if overridesMethod(path) {
				return ErrDisallowedMethod
			}
		}
		for k, v := range r.Headers {
			v, ok := interpolate(v, loadVars)
			if !ok {
				return ErrUnknownVar
			}
			if isOverride(k) {
				return ErrDisallowedMethod
			}
			switch http.CanonicalHeaderKey(k) {
			case "Host":
				if v != loadHost {
					return ErrOtherTarget
				}
			case "Content-Length", "Transfer-Encoding", "Trailer":
				return fmt.Errorf("%w: headers", ErrUnsupportedKey) // Go writes its own
			case "Accept-Encoding":
				if !strings.EqualFold(strings.TrimSpace(v), "identity") {
					return ErrOtherAnswer // compressed, and nothing here unpacks it
				}
			case "Connection":
				if !strings.EqualFold(strings.TrimSpace(v), "close") {
					return ErrOtherAnswer
				}
			case "Range", "If-Range", "If-Match", "If-None-Match", "If-Modified-Since", "If-Unmodified-Since",
				"Upgrade", "Expect", "Te":
				return ErrOtherAnswer
			}
			if !headerRe.MatchString(k) {
				return fmt.Errorf("%w: headers", ErrUnsupportedKey)
			}
		}
		if err := checkJudges(r.Matchers, r.Extractors, true); err != nil {
			return err
		}
	}
	for _, r := range t.TCP {
		var sent strings.Builder
		for _, in := range r.Inputs {
			s, ok := interpolate(in, loadVars)
			if !ok {
				return ErrUnknownVar
			}
			sent.WriteString(s)
		}
		if httpLineRe.MatchString(sent.String()) {
			return ErrDisallowedMethod // an http block says what it sends, and that is checked
		}
		if err := checkJudges(r.Matchers, r.Extractors, false); err != nil {
			return err
		}
	}
	for _, r := range t.DNS {
		if len(r.Inputs) == 0 {
			return ErrNothingToSend
		}
		for _, in := range r.Inputs {
			name, ok := interpolate(in, loadVars)
			if !ok {
				return ErrUnknownVar
			}
			if dnsQuery(0, name) == nil {
				return ErrNothingToSend
			}
		}
		if err := checkJudges(r.Matchers, r.Extractors, false); err != nil {
			return err
		}
	}
	for _, r := range t.SSL {
		if err := checkJudges(r.Matchers, r.Extractors, false); err != nil {
			return err
		}
	}
	return nil
}

// The parts of a response a matcher can read. A tcp, dns or ssl answer is one
// piece, whatever it is called.
var (
	httpParts = []string{"", "body", "header", "all"}
	netParts  = []string{"", "body", "all", "raw", "data", "response"}
)

// jsonRe is the simple path jsonPath reads.
var jsonRe = regexp.MustCompile(`^\.?[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$`)

// checkJudges refuses matchers and extractors that could never hit, or that
// read a part the engine does not have.
func checkJudges(ms []Matcher, exs []Extractor, isHTTP bool) error {
	parts := netParts
	if isHTTP {
		parts = httpParts
	}
	if len(ms) == 0 {
		return ErrNoMatcher
	}
	part := fmt.Errorf("%w: part", ErrUnsupportedKey)
	for _, m := range ms {
		n := map[string]int{"word": len(m.Words), "status": len(m.Status), "regex": len(m.Regex), "size": len(m.Sizes), "binary": len(m.Binary)}[m.Type]
		switch {
		case n == 0:
			return ErrNoMatcher
		case m.Type == "status" && !isHTTP:
			return fmt.Errorf("%w: status", ErrUnsupportedKey)
		case m.Type != "status" && !slices.Contains(parts, m.Part):
			return part
		case slices.ContainsFunc(m.Words, tokenRe.MatchString),
			slices.ContainsFunc(m.Regex, func(re *regexp.Regexp) bool { return tokenRe.MatchString(re.String()) }):
			return ErrUnknownVar // a reference in a matcher is not filled in
		}
	}
	for _, e := range exs {
		switch e.Type {
		case "regex":
			if !slices.Contains(parts, e.Part) {
				return part
			}
		case "kval":
			if !isHTTP || e.Part != "" && e.Part != "header" {
				return part
			}
		case "json":
			if e.Part != "" && e.Part != "body" {
				return part
			}
			if slices.ContainsFunc(e.JSON, func(p string) bool { return !jsonRe.MatchString(p) }) {
				return fmt.Errorf("%w: json", ErrUnsupportedKey)
			}
		}
	}
	return nil
}
