package template

import (
	"bytes"
	"encoding/hex"
	"net/http"
	"regexp"
	"strings"

	"github.com/sgnd/cops/internal/engine/reply"
)

// httpReadOnlyMethods is the allowlist of HTTP methods a template may use. A
// template is data, never code: it reads a target but must never write or
// change state, so only these three read-only methods are allowed. Any other
// method (POST, PUT, DELETE, PATCH, ...) is refused at parse (rawHTTP.build)
// and, as defence in depth, skipped at send (run.sendHTTP). This mirrors the
// active engine, which restricts to the same set.
var httpReadOnlyMethods = map[string]bool{
	http.MethodGet:     true,
	http.MethodHead:    true,
	http.MethodOptions: true,
}

// httpMethodAllowed reports whether method is in the read-only allowlist. It
// expects an already upper-cased, trimmed method.
func httpMethodAllowed(method string) bool { return httpReadOnlyMethods[method] }

// A request's protocol block holds matchers and extractors. The two request
// shapes the engine runs are HTTPRequest and NetRequest/SSLRequest; all share
// the matcher and extractor types below.

// HTTPRequest is one http block: a method, a set of paths (each with the
// template variables), optional headers and body, and the matchers and
// extractors to judge the response. Raw requests, payloads and fuzzing are
// not read: those drive active checks, which are a separate engine.
type HTTPRequest struct {
	Method            string
	Paths             []string
	Headers           map[string]string
	Body              string
	MatchersCondition string // and / or across the matchers; default or
	StopAtFirstMatch  bool
	Matchers          []Matcher
	Extractors        []Extractor
}

// NetRequest is a tcp or dns block: a set of inputs to send and the matchers
// and extractors to judge what comes back.
type NetRequest struct {
	Inputs            []string
	MatchersCondition string
	Matchers          []Matcher
	Extractors        []Extractor
}

// SSLRequest is an ssl block: the engine does the handshake and matches
// against the certificate and the negotiated parameters.
type SSLRequest struct {
	MatchersCondition string
	Matchers          []Matcher
	Extractors        []Extractor
}

// Matcher is one test on a response. Its Type is one of the five the engine
// supports; a type it cannot evaluate (dsl and the rest) is refused at the
// parse, never treated as no match.
type Matcher struct {
	Type      string // word, status, regex, size, binary
	Part      string // body, header, all, raw (http); all/raw (others)
	Condition string // and / or within this matcher; default or
	Negative  bool
	Words     []string
	Status    []int
	Regex     []*regexp.Regexp
	Sizes     []int
	Binary    [][]byte
}

// Extractor pulls text out of a response. regex, kval and a simple json path
// are supported; a type the engine cannot evaluate is refused at the parse.
type Extractor struct {
	Name     string
	Type     string // regex, kval, json
	Part     string
	Group    int
	Regex    []*regexp.Regexp
	KVal     []string
	JSON     []string
	Internal bool
}

// response is what a matcher and an extractor read. For a non-http protocol
// the whole answer is in Body, and Header is empty and Status is zero.
type response struct {
	Status int
	Header []byte
	Body   []byte
	Cut    reply.Cut // whether an http body is whole
}

// part returns the bytes of the named part of the response. An unknown part
// name reads as the body, the format's default.
func (r response) part(name string) []byte {
	switch name {
	case "header":
		return r.Header
	case "all", "raw", "response":
		return append(append([]byte(nil), r.Header...), r.Body...)
	default: // "body" and anything unset
		return r.Body
	}
}

// verdict is what matchers say of a response. unsure is for a body that was
// cut: what they look for is not in the part that was read, and may be in the
// rest.
type verdict int

const (
	no verdict = iota
	yes
	unsure
)

// matches reports whether the request's matchers, under its condition, all or
// any hold for the response.
func matches(cond string, ms []Matcher, r response) bool { return judge(cond, ms, r) == yes }

// judge combines the matchers under the request's condition.
func judge(cond string, ms []Matcher, r response) verdict {
	if len(ms) == 0 {
		return no
	}
	// One no settles "and", one yes settles "or"; else one unsure leaves it
	// unsure.
	settles, rest := yes, no
	if cond == "and" {
		settles, rest = no, yes
	}
	for _, m := range ms {
		switch v := m.match(r); v {
		case settles:
			return settles
		case unsure:
			rest = unsure
		}
	}
	return rest
}

// match says whether one matcher holds for the response. A negative matcher
// inverts the result. In a body that was cut, a hit is a hit, and no hit is
// unsure; its size is not known at all.
func (m Matcher) match(r response) verdict {
	ok := m.hit(r)
	if r.Cut != reply.Whole && m.Type != "status" && m.Part != "header" && (!ok || m.Type == "size") {
		return unsure
	}
	if ok != m.Negative {
		return yes
	}
	return no
}

func (m Matcher) hit(r response) bool {
	switch m.Type {
	case "status":
		for _, s := range m.Status {
			if s == r.Status {
				return true
			}
		}
		return false
	case "word":
		part := string(r.part(m.Part))
		return anyAll(m.Condition, len(m.Words), func(i int) bool { return strings.Contains(part, m.Words[i]) })
	case "regex":
		part := r.part(m.Part)
		return anyAll(m.Condition, len(m.Regex), func(i int) bool { return m.Regex[i].Match(part) })
	case "size":
		n := len(r.part(m.Part))
		for _, s := range m.Sizes {
			if s == n {
				return true
			}
		}
		return false
	case "binary":
		part := r.part(m.Part)
		return anyAll(m.Condition, len(m.Binary), func(i int) bool { return bytes.Contains(part, m.Binary[i]) })
	}
	return false
}

// anyAll runs test for every index and combines the results with the
// matcher's own condition: and needs them all, or needs one. An empty set is
// no match.
func anyAll(cond string, n int, test func(i int) bool) bool {
	if n == 0 {
		return false
	}
	and := cond == "and"
	for i := 0; i < n; i++ {
		ok := test(i)
		if and && !ok {
			return false
		}
		if !and && ok {
			return true
		}
	}
	return and
}

// extract pulls the values the extractors find in the response. Internal
// extractors feed later requests and are returned apart so they do not reach
// the finding text.
func extract(exs []Extractor, r response) (shown, internal []string) {
	for _, e := range exs {
		vs := e.values(r)
		if e.Internal {
			internal = append(internal, vs...)
		} else {
			shown = append(shown, vs...)
		}
	}
	return shown, internal
}

func (e Extractor) values(r response) []string {
	var out []string
	switch e.Type {
	case "regex":
		part := r.part(e.Part)
		for _, re := range e.Regex {
			for _, m := range re.FindAllSubmatch(part, -1) {
				g := e.Group
				if g < 0 || g >= len(m) {
					g = 0
				}
				out = append(out, string(m[g]))
			}
		}
	case "kval":
		// kval reads a header value by key (dashes become underscores in the
		// format); the engine reads it from the header lines.
		for _, k := range e.KVal {
			if v := headerValue(r.Header, k); v != "" {
				out = append(out, v)
			}
		}
	case "json":
		for _, path := range e.JSON {
			out = append(out, jsonPath(r.Body, path)...)
		}
	}
	return dedupe(out)
}

func headerValue(header []byte, key string) string {
	want := strings.ToLower(strings.ReplaceAll(key, "_", "-"))
	for _, line := range strings.Split(string(header), "\r\n") {
		name, val, ok := strings.Cut(line, ":")
		if ok && strings.ToLower(strings.TrimSpace(name)) == want {
			return strings.TrimSpace(val)
		}
	}
	return ""
}

func dedupe(in []string) []string {
	if len(in) < 2 {
		return in
	}
	seen := map[string]bool{}
	out := in[:0]
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// The raw YAML shapes, and their build into the compiled forms.

type rawHTTP struct {
	Method            string            `yaml:"method"`
	Path              []string          `yaml:"path"`
	Headers           map[string]string `yaml:"headers"`
	Body              string            `yaml:"body"`
	MatchersCondition string            `yaml:"matchers-condition"`
	StopAtFirstMatch  bool              `yaml:"stop-at-first-match"`
	Matchers          []rawMatcher      `yaml:"matchers"`
	Extractors        []rawExtractor    `yaml:"extractors"`
}

func (r rawHTTP) build() (HTTPRequest, error) {
	ms, err := buildMatchers(r.Matchers)
	if err != nil {
		return HTTPRequest{}, err
	}
	exs, err := buildExtractors(r.Extractors)
	if err != nil {
		return HTTPRequest{}, err
	}
	method := strings.ToUpper(strings.TrimSpace(r.Method))
	if method == "" {
		method = http.MethodGet
	}
	if !httpMethodAllowed(method) {
		return HTTPRequest{}, ErrDisallowedMethod
	}
	return HTTPRequest{
		Method: method, Paths: r.Path, Headers: r.Headers, Body: r.Body,
		MatchersCondition: strings.ToLower(r.MatchersCondition), StopAtFirstMatch: r.StopAtFirstMatch,
		Matchers: ms, Extractors: exs,
	}, nil
}

type rawNet struct {
	Inputs            []rawInput     `yaml:"inputs"`
	Name              []string       `yaml:"name"` // dns name(s)
	MatchersCondition string         `yaml:"matchers-condition"`
	Matchers          []rawMatcher   `yaml:"matchers"`
	Extractors        []rawExtractor `yaml:"extractors"`
}

type rawInput struct {
	Data string `yaml:"data"`
	Read int    `yaml:"read"`
}

func (r rawNet) build() (NetRequest, error) {
	ms, err := buildMatchers(r.Matchers)
	if err != nil {
		return NetRequest{}, err
	}
	exs, err := buildExtractors(r.Extractors)
	if err != nil {
		return NetRequest{}, err
	}
	var inputs []string
	for _, in := range r.Inputs {
		inputs = append(inputs, in.Data)
	}
	inputs = append(inputs, r.Name...)
	return NetRequest{Inputs: inputs, MatchersCondition: strings.ToLower(r.MatchersCondition), Matchers: ms, Extractors: exs}, nil
}

type rawSSL struct {
	MatchersCondition string         `yaml:"matchers-condition"`
	Matchers          []rawMatcher   `yaml:"matchers"`
	Extractors        []rawExtractor `yaml:"extractors"`
}

func (r rawSSL) build() (SSLRequest, error) {
	ms, err := buildMatchers(r.Matchers)
	if err != nil {
		return SSLRequest{}, err
	}
	exs, err := buildExtractors(r.Extractors)
	if err != nil {
		return SSLRequest{}, err
	}
	return SSLRequest{MatchersCondition: strings.ToLower(r.MatchersCondition), Matchers: ms, Extractors: exs}, nil
}

type rawMatcher struct {
	Type      string   `yaml:"type"`
	Part      string   `yaml:"part"`
	Condition string   `yaml:"condition"`
	Negative  bool     `yaml:"negative"`
	Words     []string `yaml:"words"`
	Status    []int    `yaml:"status"`
	Regex     []string `yaml:"regex"`
	Size      []int    `yaml:"size"`
	Binary    []string `yaml:"binary"`
	DSL       []string `yaml:"dsl"`
}

// supportedMatchers are the matcher types the engine can evaluate. Any other
// type (dsl and the rest) is refused at the parse.
var supportedMatchers = map[string]bool{"word": true, "status": true, "regex": true, "size": true, "binary": true}

func buildMatchers(raw []rawMatcher) ([]Matcher, error) {
	var out []Matcher
	for _, r := range raw {
		typ := strings.ToLower(strings.TrimSpace(r.Type))
		if !supportedMatchers[typ] {
			return nil, ErrUnsupportedMatcher
		}
		m := Matcher{
			Type: typ, Part: strings.ToLower(r.Part), Condition: strings.ToLower(r.Condition),
			Negative: r.Negative, Words: r.Words, Status: r.Status, Sizes: r.Size,
		}
		for _, p := range r.Regex {
			re, err := regexp.Compile(p)
			if err != nil {
				return nil, ErrUnsupportedMatcher
			}
			m.Regex = append(m.Regex, re)
		}
		for _, h := range r.Binary {
			b, err := hex.DecodeString(strings.TrimSpace(h))
			if err != nil {
				return nil, ErrUnsupportedMatcher
			}
			m.Binary = append(m.Binary, b)
		}
		out = append(out, m)
	}
	return out, nil
}

type rawExtractor struct {
	Name     string   `yaml:"name"`
	Type     string   `yaml:"type"`
	Part     string   `yaml:"part"`
	Group    int      `yaml:"group"`
	Regex    []string `yaml:"regex"`
	KVal     []string `yaml:"kval"`
	JSON     []string `yaml:"json"`
	Internal bool     `yaml:"internal"`
}

var supportedExtractors = map[string]bool{"regex": true, "kval": true, "json": true}

func buildExtractors(raw []rawExtractor) ([]Extractor, error) {
	var out []Extractor
	for _, r := range raw {
		typ := strings.ToLower(strings.TrimSpace(r.Type))
		if typ == "" {
			typ = "regex"
		}
		if !supportedExtractors[typ] {
			return nil, ErrUnsupportedMatcher
		}
		e := Extractor{Name: r.Name, Type: typ, Part: strings.ToLower(r.Part), Group: r.Group, KVal: r.KVal, JSON: r.JSON, Internal: r.Internal}
		for _, p := range r.Regex {
			re, err := regexp.Compile(p)
			if err != nil {
				return nil, ErrUnsupportedMatcher
			}
			e.Regex = append(e.Regex, re)
		}
		out = append(out, e)
	}
	return out, nil
}
