package template

import (
	"errors"
	"testing"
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
