package template

import (
	"errors"
	"slices"
	"testing"

	"github.com/sgnd/cops/internal/finding"
)

const httpTmpl = `id: missing-admin-page
info:
  name: Admin page exposed
  severity: medium
  description: the admin page answers without a login
  tags:
    - exposure
  classification:
    cwe-id: CWE-200
    cve-id: CVE-2020-0001
http:
  - method: GET
    path:
      - "{{BaseURL}}/admin"
    matchers-condition: and
    matchers:
      - type: status
        status:
          - 200
      - type: word
        part: body
        words:
          - "admin panel"
    extractors:
      - type: regex
        part: body
        regex:
          - "v[0-9.]+"
`

func TestParseReadsIDInfoAndHTTP(t *testing.T) {
	tmpl, err := Parse([]byte(httpTmpl))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if tmpl.ID != "missing-admin-page" {
		t.Errorf("id = %q", tmpl.ID)
	}
	if tmpl.Info.Name != "Admin page exposed" || tmpl.Info.Severity != "medium" {
		t.Errorf("info = %+v", tmpl.Info)
	}
	if tmpl.Info.CWE != "CWE-200" || tmpl.Info.CVE != "CVE-2020-0001" {
		t.Errorf("classification = cwe %q cve %q", tmpl.Info.CWE, tmpl.Info.CVE)
	}
	if len(tmpl.HTTP) != 1 || len(tmpl.HTTP[0].Matchers) != 2 || len(tmpl.HTTP[0].Extractors) != 1 {
		t.Fatalf("http = %+v", tmpl.HTTP)
	}
	if tmpl.Scripted {
		t.Error("an http template is marked scripted")
	}
	if got := tmpl.Protocols(); len(got) != 1 || got[0] != "http" {
		t.Errorf("protocols = %v", got)
	}
}

// A template with a code block runs code on the machine and is refused at the
// parse, hard: it is never flagged for a later signed run.
func TestParseRefusesCode(t *testing.T) {
	data := []byte("id: run-me\ninfo:\n  name: x\n  severity: info\ncode:\n  - engine:\n      - sh\n    source: id\n")
	if _, err := Parse(data); !errors.Is(err, ErrCodeTemplate) {
		t.Fatalf("Parse of a code template = %v, want ErrCodeTemplate", err)
	}
}

// A protocol block this engine does not run (here websocket) is refused, not
// ignored: an unknown protocol fails closed.
func TestParseRefusesUnknownProtocol(t *testing.T) {
	data := []byte("id: ws\ninfo:\n  name: x\n  severity: info\nwebsocket:\n  - address: \"{{Hostname}}\"\n")
	if _, err := Parse(data); !errors.Is(err, ErrUnknownProtocol) {
		t.Fatalf("Parse of a websocket template = %v, want ErrUnknownProtocol", err)
	}
	// file protocol reads local files driven by a template: also refused.
	fileTmpl := []byte("id: f\ninfo:\n  name: x\n  severity: info\nfile:\n  - extensions:\n      - all\n")
	if _, err := Parse(fileTmpl); !errors.Is(err, ErrUnknownProtocol) {
		t.Fatalf("Parse of a file template = %v, want ErrUnknownProtocol", err)
	}
}

// A headless or javascript template is scripted: it parses, carries the
// Scripted flag, and is refused at run unless a person and a signature allow
// it.
func TestParseFlagsScripted(t *testing.T) {
	data := []byte("id: browser\ninfo:\n  name: x\n  severity: info\nheadless:\n  - steps:\n      - action: navigate\n        args:\n          url: \"{{BaseURL}}\"\n")
	tmpl, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse of a headless template = %v", err)
	}
	if !tmpl.Scripted {
		t.Error("a headless template is not marked scripted")
	}
}

// A matcher this engine cannot evaluate (a dsl expression) is refused, not
// silently treated as no match: an engine that cannot judge a template must
// not run it.
func TestParseRefusesUnsupportedMatcher(t *testing.T) {
	data := []byte("id: d\ninfo:\n  name: x\n  severity: info\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}\"\n    matchers:\n      - type: dsl\n        dsl:\n          - \"len(body) > 0\"\n")
	if _, err := Parse(data); !errors.Is(err, ErrUnsupportedMatcher) {
		t.Fatalf("Parse of a dsl matcher = %v, want ErrUnsupportedMatcher", err)
	}
}

// A template is data, never code: it may read a target but never write or
// change state. An http block with a state-changing method (POST, PUT,
// DELETE, PATCH) is refused at parse, fail-closed; only the read-only methods
// GET, HEAD and OPTIONS are accepted.
func TestParseRefusesStateChangingMethod(t *testing.T) {
	tmpl := func(method string) []byte {
		return []byte("id: m\ninfo:\n  name: x\n  severity: info\nhttp:\n  - method: " +
			method + "\n    path:\n      - \"{{BaseURL}}/x\"\n" + keysMatch)
	}
	for _, m := range []string{"POST", "PUT", "DELETE", "PATCH", "post", "Delete"} {
		if _, err := Parse(tmpl(m)); !errors.Is(err, ErrDisallowedMethod) {
			t.Errorf("Parse of method %q = %v, want ErrDisallowedMethod", m, err)
		}
	}
	for _, m := range []string{"GET", "HEAD", "OPTIONS", "get", "head"} {
		parsed, err := Parse(tmpl(m))
		if err != nil {
			t.Errorf("Parse of read-only method %q = %v, want ok", m, err)
			continue
		}
		if len(parsed.HTTP) != 1 || !httpMethodAllowed(parsed.HTTP[0].Method) {
			t.Errorf("method %q parsed to %q, not an allowed read-only method", m, parsed.HTTP[0].Method)
		}
	}
	// An empty method defaults to GET and is accepted.
	noMethod := []byte("id: m\ninfo:\n  name: x\n  severity: info\nhttp:\n  - path:\n      - \"{{BaseURL}}/x\"\n" + keysMatch)
	parsed, err := Parse(noMethod)
	if err != nil {
		t.Fatalf("Parse of a template with no method = %v, want ok (defaults to GET)", err)
	}
	if len(parsed.HTTP) != 1 || parsed.HTTP[0].Method != "GET" {
		t.Errorf("empty method defaulted to %q, want GET", parsed.HTTP[0].Method)
	}
}

func TestParseRequiresIDAndProtocol(t *testing.T) {
	noID := []byte("info:\n  name: x\n  severity: info\nhttp:\n  - method: GET\n    path: [\"{{BaseURL}}\"]\n")
	if _, err := Parse(noID); !errors.Is(err, ErrNoID) {
		t.Errorf("no id = %v, want ErrNoID", err)
	}
	noProto := []byte("id: empty\ninfo:\n  name: x\n  severity: info\n")
	if _, err := Parse(noProto); !errors.Is(err, ErrNoProtocol) {
		t.Errorf("no protocol = %v, want ErrNoProtocol", err)
	}
}

// A template whose YAML does not fit is refused as one that does not parse,
// though a part of it could be read.
func TestParseRefusesYAMLThatDoesNotFit(t *testing.T) {
	const request = "http:\n  - path:\n      - \"/a\"\n" + keysMatch
	for name, tmpl := range map[string]string{
		"no YAML":                     "id: [k\n",
		"no map":                      "- id: k\n",
		"a key twice, in other forms": "id: k\n0x1: a\n1: b\n" + request,
		"text for the info":           "id: k\ninfo: text\n" + request,
		"text for the requests":       keysHead + "http: text\n",
	} {
		if _, err := Parse([]byte(tmpl)); !errors.Is(err, ErrBadTemplate) {
			t.Errorf("%s: Parse = %v, want ErrBadTemplate", name, err)
		}
	}
}

// A code block refuses the template wherever it stands among the other keys.
// The order of a map changes from run to run, so one run proves nothing.
func TestParseFindsACodeBlockAmongOtherKeys(t *testing.T) {
	tmpl := []byte(keysHTTP + keysMatch + "headless: []\nself-contained: false\ncode: []\n")
	for range 50 {
		if _, err := Parse(tmpl); !errors.Is(err, ErrCodeTemplate) {
			t.Fatalf("Parse = %v, want ErrCodeTemplate", err)
		}
	}
}

// A matcher the engine cannot evaluate refuses the template in every protocol,
// with the reason, also in one that needs a person.
func TestParseRefusesUnsupportedMatcherInEveryProtocol(t *testing.T) {
	const dsl = "    matchers:\n      - type: dsl\n        dsl: [\"true\"]\n"
	for name, tmpl := range map[string]string{
		"http": keysHTTP, "tcp": keysTCP, "dns": keysDNS, "ssl": keysSSL, "scripted": keysHead + "headless: []\nhttp:\n  - path: [\"/a\"]\n",
	} {
		if _, err := Parse([]byte(tmpl + dsl)); !errors.Is(err, ErrUnsupportedMatcher) {
			t.Errorf("%s: Parse = %v, want ErrUnsupportedMatcher", name, err)
		}
	}
}

// The two names of http and of tcp are read into one list, in that order.
func TestParseReadsBothNamesOfAProtocol(t *testing.T) {
	tmpl := mustParse(t, keysHead+"requests:\n  - path: [\"/b\"]\n"+keysMatch+"http:\n  - path: [\"/a\"]\n"+keysMatch+
		"network:\n  - inputs:\n      - data: \"d\"\n"+keysMatch+"tcp:\n  - inputs:\n      - data: \"c\"\n"+keysMatch)
	var got []string
	for _, r := range tmpl.HTTP {
		got = append(got, r.Paths...)
	}
	for _, r := range tmpl.TCP {
		got = append(got, r.Inputs...)
	}
	if want := []string{"/a", "/b", "c", "d"}; !slices.Equal(got, want) {
		t.Errorf("requests = %q, want %q", got, want)
	}
}

// The protocols and the kinds of a template are those of its requests. A
// scripted one has every kind.
func TestTemplateProtocolsAndKinds(t *testing.T) {
	http, dns, tcp, ssl := []HTTPRequest{{}}, []NetRequest{{}}, []NetRequest{{}}, []SSLRequest{{}}
	for _, tt := range []struct {
		name      string
		tmpl      Template
		protocols []string
		kinds     []finding.Kind
	}{
		{"none", Template{}, nil, nil},
		{"http", Template{HTTP: http}, []string{"http"}, []finding.Kind{finding.KindWeb}},
		{"dns", Template{DNS: dns}, []string{"dns"}, []finding.Kind{finding.KindService}},
		{"tcp", Template{TCP: tcp}, []string{"tcp"}, []finding.Kind{finding.KindService}},
		{"ssl", Template{SSL: ssl}, []string{"ssl"}, []finding.Kind{finding.KindTLS}},
		{"all", Template{HTTP: http, DNS: dns, TCP: tcp, SSL: ssl}, []string{"http", "dns", "tcp", "ssl"}, allKinds},
		{"scripted", Template{Scripted: true}, nil, allKinds},
	} {
		if got := tt.tmpl.Protocols(); !slices.Equal(got, tt.protocols) {
			t.Errorf("%s: protocols = %v, want %v", tt.name, got, tt.protocols)
		}
		if got := tt.tmpl.Kinds(); !slices.Equal(got, tt.kinds) {
			t.Errorf("%s: kinds = %v, want %v", tt.name, got, tt.kinds)
		}
	}
}

// Tags are a text with commas or a list, and a classification is a text or
// the first of a list. Anything else is left out.
func TestTemplateTagsAndClassification(t *testing.T) {
	for _, tt := range []struct {
		name  string
		v     any
		tags  []string
		first string
	}{
		{"nothing", nil, nil, ""},
		{"an empty text", "", nil, ""},
		{"a text", "a,b", []string{"a", "b"}, "a,b"},
		{"an empty list", []any{}, []string{}, ""},
		{"a list", []any{"a", 1, "b"}, []string{"a", "b"}, "a"},
		{"a list that starts with a number", []any{1, "b"}, []string{"b"}, ""},
		{"a number", 1, nil, ""},
	} {
		if got := toStrings(tt.v); !slices.Equal(got, tt.tags) {
			t.Errorf("%s: tags = %q, want %q", tt.name, got, tt.tags)
		}
		if got := firstString(tt.v); got != tt.first {
			t.Errorf("%s: first = %q, want %q", tt.name, got, tt.first)
		}
	}
}
