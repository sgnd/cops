// Package template is a red engine that reads checks written in the open
// template format (the open YAML format teams already use for security
// checks) and runs the safe, data-only ones
// against a host: the http, dns, tcp and ssl protocols, with matchers and
// extractors. It is written for cops and serves two callers, the web checks
// of a site and the service checks of a host, so it is one engine with two
// callers.
//
// # A template is data, never code
//
// Every field of a template is untrusted input. The engine never lets a
// template run code on this machine: a template with a code block is refused
// at the parse; a scripted or browser template (headless, javascript, flow)
// is refused unless a person is present and its signature verifies; a
// protocol the engine does not run, and a matcher it cannot evaluate, are
// refused, not ignored. The engine fails closed: when in doubt it does not
// run.
//
// # Under the egress gate
//
// A template reaches a host only through the egress gate (internal/egress):
// the engine resolves the target once, scopes egress to the addresses the
// permission allows, and dials every request through the guard, always to the
// one resolved address. A template cannot redirect the engine to another
// host, and a host the person did not grant is refused in the binary before
// any packet leaves. Every request stays inside the scope and a per-run rate
// and count cap, so a template set cannot be turned into a flood (guard G7).
//
// Active injection payloads (the proof-of-weakness checks) are a separate,
// later engine and are not here.
package template

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/goccy/go-yaml"

	"github.com/sgnd/cops/internal/finding"
)

// The safety errors the parse returns. They are fixed text and name no
// content from the template.
var (
	ErrNoID               = errors.New("template: it has no id")
	ErrNoProtocol         = errors.New("template: it has no supported protocol block")
	ErrCodeTemplate       = errors.New("template: a code template runs code on this machine and is refused")
	ErrScripted           = errors.New("template: a scripted or browser template needs a person and a signature")
	ErrUnknownProtocol    = errors.New("template: a protocol this engine does not run is refused")
	ErrUnsupportedMatcher = errors.New("template: a matcher this engine cannot evaluate is refused")
	ErrDisallowedMethod   = errors.New("template: an http method that could change state is refused; only GET, HEAD and OPTIONS are allowed")
	ErrBadTemplate        = errors.New("template: it does not parse")
)

// protocolKind classifies every protocol key a template may carry. A data
// protocol the engine runs maps to its kind; a scripted protocol is flagged
// for a person-and-signature check; code is refused outright; every other
// protocol (websocket, whois, file, ssh, a workflow, ...) is unknown and
// refused, so the format growing a new executing protocol fails closed here
// instead of running.
var protocolKind = map[string]string{
	"http": "http", "requests": "http",
	"dns": "dns",
	"tcp": "tcp", "network": "tcp",
	"ssl":      "ssl",
	"code":     "code",
	"headless": "scripted", "javascript": "scripted", "flow": "scripted",
}

// Template is one parsed check. Only the data-protocol blocks the engine runs
// are kept; a scripted template keeps no steps, only the Scripted flag and
// its raw bytes for a signature check.
type Template struct {
	ID       string
	Info     Info
	HTTP     []HTTPRequest
	DNS      []NetRequest
	TCP      []NetRequest
	SSL      []SSLRequest
	Scripted bool   // headless, javascript or flow: a person and a signature are needed
	Raw      []byte // the template bytes, for verifying a scripted template's signature
}

// Info is the template's description. Severity is a word the engine maps to
// one of cops' six levels; an empty or unknown word becomes unrated.
type Info struct {
	Name        string
	Severity    string
	Description string
	Tags        []string
	CWE         string
	CVE         string
	OWASP       string
}

// Protocols returns the data protocols this template runs, in a fixed order.
func (t *Template) Protocols() []string {
	var ps []string
	if len(t.HTTP) > 0 {
		ps = append(ps, "http")
	}
	if len(t.DNS) > 0 {
		ps = append(ps, "dns")
	}
	if len(t.TCP) > 0 {
		ps = append(ps, "tcp")
	}
	if len(t.SSL) > 0 {
		ps = append(ps, "ssl")
	}
	return ps
}

// Kinds are the kinds the template's requests check, in a fixed order. A
// scripted template has every kind: it is refused as a whole, and that is
// counted whatever kind was asked for.
func (t *Template) Kinds() []finding.Kind {
	var ks []finding.Kind
	if t.Scripted || len(t.HTTP) > 0 {
		ks = append(ks, finding.KindWeb)
	}
	if t.Scripted || len(t.SSL) > 0 {
		ks = append(ks, finding.KindTLS)
	}
	if t.Scripted || len(t.TCP) > 0 || len(t.DNS) > 0 {
		ks = append(ks, finding.KindService)
	}
	return ks
}

// rawTemplate is the shape read from the YAML before the matchers and
// extractors are compiled. Only the keys the engine reads are named; checkAllKeys
// refuses the others.
type rawTemplate struct {
	ID   string    `yaml:"id"`
	Info rawInfo   `yaml:"info"`
	HTTP []rawHTTP `yaml:"http"`
	Reqs []rawHTTP `yaml:"requests"`
	DNS  []rawNet  `yaml:"dns"`
	TCP  []rawNet  `yaml:"tcp"`
	Net  []rawNet  `yaml:"network"`
	SSL  []rawSSL  `yaml:"ssl"`
}

type rawInfo struct {
	Name           string      `yaml:"name"`
	Severity       string      `yaml:"severity"`
	Description    string      `yaml:"description"`
	Tags           any         `yaml:"tags"`
	Classification rawClassify `yaml:"classification"`
}

type rawClassify struct {
	CWEID any `yaml:"cwe-id"`
	CVEID any `yaml:"cve-id"`
	OWASP any `yaml:"owasp"`
}

var idRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)

// Parse reads one template and returns it, or a safety error. It refuses,
// before the engine ever runs, a code template, a protocol it does not run,
// a matcher it cannot evaluate, and any key that asks for what the engine does
// not do (see keys.go). A scripted template parses and carries
// the Scripted flag; the engine refuses to run it without a person and a
// verified signature.
func Parse(data []byte) (*Template, error) {
	// Inspect the top-level keys first, so a protocol the engine does not run
	// is refused whatever else the file holds.
	var top map[string]any
	if err := yaml.Unmarshal(data, &top); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadTemplate, err)
	}
	scripted := false
	for key := range top {
		kind, known := protocolKind[key]
		if !known {
			continue // id, info, variables and other metadata are not protocols
		}
		switch kind {
		case "code":
			return nil, ErrCodeTemplate
		case "scripted":
			scripted = true
		case "http", "dns", "tcp", "ssl":
			// a data protocol the engine runs
		default:
			return nil, ErrUnknownProtocol
		}
	}
	// A protocol key the engine knows is not run (none in this format today,
	// but the format grows): reject anything that looks like a protocol and is
	// not in protocolKind. A conservative list of protocol keys the format
	// has carried; any of them not handled above is refused.
	for _, key := range knownUnrunProtocols {
		if _, ok := top[key]; ok {
			return nil, ErrUnknownProtocol
		}
	}

	var r rawTemplate
	if err := yaml.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadTemplate, err)
	}
	if !idRe.MatchString(r.ID) {
		return nil, ErrNoID
	}
	t := &Template{ID: r.ID, Scripted: scripted, Raw: append([]byte(nil), data...)}
	t.Info = Info{
		Name:        r.Info.Name,
		Severity:    strings.ToLower(strings.TrimSpace(r.Info.Severity)),
		Description: r.Info.Description,
		Tags:        toStrings(r.Info.Tags),
		CWE:         firstString(r.Info.Classification.CWEID),
		CVE:         firstString(r.Info.Classification.CVEID),
		OWASP:       firstString(r.Info.Classification.OWASP),
	}

	for _, rh := range append(append([]rawHTTP(nil), r.HTTP...), r.Reqs...) {
		h, err := rh.build()
		if err != nil {
			return nil, err
		}
		t.HTTP = append(t.HTTP, h)
	}
	for _, rn := range r.DNS {
		n, err := rn.build()
		if err != nil {
			return nil, err
		}
		t.DNS = append(t.DNS, n)
	}
	for _, rn := range append(append([]rawNet(nil), r.TCP...), r.Net...) {
		n, err := rn.build()
		if err != nil {
			return nil, err
		}
		t.TCP = append(t.TCP, n)
	}
	for _, rs := range r.SSL {
		s, err := rs.build()
		if err != nil {
			return nil, err
		}
		t.SSL = append(t.SSL, s)
	}

	if scripted {
		return t, nil // parses, but the engine refuses to run it without a person and a signature
	}
	if len(t.Protocols()) == 0 {
		return nil, ErrNoProtocol
	}
	if err := checkAllKeys(top); err != nil {
		return nil, err
	}
	if err := t.checkRequests(); err != nil {
		return nil, err
	}
	return t, nil
}

// knownUnrunProtocols are protocol keys the open format has carried that this
// engine does not run. Each reads or acts beyond sending data (a browser, a
// local file, a shell, a workflow of other templates), so each is refused.
var knownUnrunProtocols = []string{"websocket", "whois", "file", "ssh", "workflows", "self-contained-code"}

func toStrings(v any) []string {
	switch x := v.(type) {
	case nil:
		return nil
	case string:
		if x == "" {
			return nil
		}
		return strings.Split(x, ",")
	case []any:
		out := make([]string, 0, len(x))
		for _, e := range x {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func firstString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []any:
		if len(x) > 0 {
			if s, ok := x[0].(string); ok {
				return s
			}
		}
	}
	return ""
}
