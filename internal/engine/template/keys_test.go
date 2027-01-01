package template

import (
	"errors"
	"fmt"
	"testing"
)

const (
	keysHead  = "id: k\ninfo:\n  name: k\n  severity: info\n"
	keysMatch = "    matchers:\n      - type: word\n        words:\n          - \"x\"\n"
	keysHTTP  = keysHead + "http:\n  - path:\n      - \"{{BaseURL}}/\"\n"
	keysTCP   = keysHead + "tcp:\n  - inputs:\n      - data: \"x\"\n"
	keysDNS   = keysHead + "dns:\n  - name:\n      - \"a.example\"\n"
	keysSSL   = keysHead + "ssl:\n  - id: s\n"
)

// A template that asks for what the engine does not do is refused: it would
// send or match something else, or nothing, and read as done.
func TestParseRefusesWhatItDoesNotCarryOut(t *testing.T) {
	for _, tt := range []struct {
		name, tmpl string
		want       error
	}{
		{"raw alone", keysHead + "http:\n  - raw:\n      - |\n        GET / HTTP/1.1\n        Host: {{Hostname}}\n" + keysMatch, ErrUnsupportedKey},
		{"raw beside a path", keysHTTP + "    raw:\n      - \"GET / HTTP/1.1\"\n" + keysMatch, ErrUnsupportedKey},
		{"payloads", keysHTTP + "    payloads:\n      user:\n        - admin\n" + keysMatch, ErrUnsupportedKey},
		{"no path", keysHead + "http:\n  - method: GET\n" + keysMatch, ErrNothingToSend},
		{"follows redirects", keysHTTP + "    redirects: true\n" + keysMatch, ErrUnsupportedKey},
		{"keeps cookies", keysHTTP + "    cookie-reuse: true\n" + keysMatch, ErrUnsupportedKey},
		{"limits what is read", keysHTTP + "    max-size: 10\n" + keysMatch, ErrUnsupportedKey},
		{"an unknown key", keysHTTP + "    new-thing: 1\n" + keysMatch, ErrUnsupportedKey},
		{"another host in a path", keysHead + "http:\n  - path:\n      - \"https://other.example/\"\n" + keysMatch, ErrOtherTarget},
		{"another port in a path", keysHead + "http:\n  - path:\n      - \"https://{{Host}}:8443/\"\n" + keysMatch, ErrOtherTarget},
		{"another scheme in a path", keysHead + "http:\n  - path:\n      - \"http://{{Host}}/\"\n" + keysMatch, ErrOtherTarget},
		{"another host in a header", keysHTTP + "    headers:\n      Host: other.example\n" + keysMatch, ErrOtherTarget},
		{"a compressed answer", keysHTTP + "    headers:\n      accept-encoding: \"gzip, identity\"\n" + keysMatch, ErrOtherAnswer},
		{"a part of the page", keysHTTP + "    headers:\n      Range: bytes=0-9\n" + keysMatch, ErrOtherAnswer},
		{"only a changed page", keysHTTP + "    headers:\n      If-None-Match: \"*\"\n" + keysMatch, ErrOtherAnswer},
		{"only a newer page", keysHTTP + "    headers:\n      If-Modified-Since: \"Thu, 01 Jan 2026 00:00:00 GMT\"\n" + keysMatch, ErrOtherAnswer},
		{"a part of an unchanged page", keysHTTP + "    headers:\n      If-Range: \"\\\"a\\\"\"\n" + keysMatch, ErrOtherAnswer},
		{"only a known page", keysHTTP + "    headers:\n      If-Match: \"*\"\n" + keysMatch, ErrOtherAnswer},
		{"only an older page", keysHTTP + "    headers:\n      If-Unmodified-Since: \"Thu, 01 Jan 2026 00:00:00 GMT\"\n" + keysMatch, ErrOtherAnswer},
		{"another protocol", keysHTTP + "    headers:\n      Upgrade: websocket\n" + keysMatch, ErrOtherAnswer},
		{"an open connection", keysHTTP + "    headers:\n      Connection: Upgrade\n" + keysMatch, ErrOtherAnswer},
		{"an interim answer", keysHTTP + "    headers:\n      Expect: 100-continue\n" + keysMatch, ErrOtherAnswer},
		{"another transfer coding", keysHTTP + "    headers:\n      TE: gzip\n" + keysMatch, ErrOtherAnswer},
		{"a second host", keysHTTP + "    headers:\n      Host: \"{{Hostname}}\"\n      host: other.example\n" + keysMatch, ErrOtherTarget},
		{"tcp name", keysTCP + "    name:\n      - \"x\"\n" + keysMatch, ErrUnsupportedKey},
		{"a method in a header", keysHTTP + "    headers:\n      X-HTTP-Method-Override: DELETE\n" + keysMatch, ErrDisallowedMethod},
		{"a method in a header, small letters", keysHTTP + "    headers:\n      x-http-method: PUT\n" + keysMatch, ErrDisallowedMethod},
		{"a method in a header, underscores", keysHTTP + "    headers:\n      X_Method_Override: PATCH\n" + keysMatch, ErrDisallowedMethod},
		{"a method in the query", keysHead + "http:\n  - path:\n      - \"{{BaseURL}}/a?b=c&_method=delete\"\n" + keysMatch, ErrDisallowedMethod},
		{"a method in the query, encoded", keysHead + "http:\n  - path:\n      - \"/a?%5Fmethod=%44ELETE\"\n" + keysMatch, ErrDisallowedMethod},
		{"a header name in the query", keysHead + "http:\n  - path:\n      - \"/a?X-HTTP-Method-Override=PUT\"\n" + keysMatch, ErrDisallowedMethod},
		{"a body", keysHTTP + "    body: \"_method=DELETE\"\n" + keysMatch, ErrUnsupportedKey},
		{"http in a tcp input", keysHead + "tcp:\n  - inputs:\n      - data: \"POST /a \"\n      - data: \"HTTP/1.1\\r\\n\\r\\n\"\n" + keysMatch, ErrDisallowedMethod},
		{"http in a tcp input, after a tab", keysHead + "tcp:\n  - inputs:\n      - data: \"POST /a\\tHTTP/1.1\\r\\n\\r\\n\"\n" + keysMatch, ErrDisallowedMethod},
		{"http in a tcp input, after a vertical tab", keysHead + "tcp:\n  - inputs:\n      - data: \"POST /a\\vHTTP/1.1\\r\\n\\r\\n\"\n" + keysMatch, ErrDisallowedMethod},
		{"http in a tcp input, after a form feed", keysHead + "tcp:\n  - inputs:\n      - data: \"POST /a\\fHTTP/1.1\\r\\n\\r\\n\"\n" + keysMatch, ErrDisallowedMethod},
		{"http in a tcp input, after a carriage return", keysHead + "tcp:\n  - inputs:\n      - data: \"POST /a\\rHTTP/1.1\\r\\n\\r\\n\"\n" + keysMatch, ErrDisallowedMethod},
		{"http in a tcp input, after a newline", keysHead + "tcp:\n  - inputs:\n      - data: \"POST /a\\nHTTP/1.1\\r\\n\\r\\n\"\n" + keysMatch, ErrDisallowedMethod},
		{"an unknown variable in a header", keysHTTP + "    headers:\n      X-A: \"{{nope}}\"\n" + keysMatch, ErrUnknownVar},
		{"variables", keysHTTP + keysMatch + "variables:\n  a: b\n", ErrUnsupportedKey},
		{"tcp port", keysTCP + "    port: 6379\n" + keysMatch, ErrOtherTarget},
		{"tcp host with a port", keysTCP + "    host:\n      - \"{{Host}}:6379\"\n" + keysMatch, ErrOtherTarget},
		{"tcp, another host", keysTCP + "    host:\n      - \"other.example\"\n" + keysMatch, ErrOtherTarget},
		{"tcp over tls", keysTCP + "    host:\n      - \"tls://{{Hostname}}\"\n" + keysMatch, ErrOtherTarget},
		{"tcp, two hosts", keysTCP + "    host:\n      - \"{{Hostname}}\"\n      - \"{{Host}}:22\"\n" + keysMatch, ErrOtherTarget},
		{"network port", keysHead + "network:\n  - port: 22\n" + keysMatch, ErrOtherTarget},
		{"hex input", keysHead + "tcp:\n  - inputs:\n      - data: \"00ff\"\n        type: hex\n" + keysMatch, ErrUnsupportedKey},
		{"read between inputs", keysHead + "tcp:\n  - inputs:\n      - data: \"x\"\n        read: 8\n" + keysMatch, ErrUnsupportedKey},
		{"tcp read-size", keysTCP + "    read-size: 8\n" + keysMatch, ErrUnsupportedKey},
		{"dns type", keysDNS + "    type: TXT\n" + keysMatch, ErrUnsupportedKey},
		{"dns resolvers", keysDNS + "    resolvers:\n      - 192.0.2.1\n" + keysMatch, ErrUnsupportedKey},
		{"dns variable", keysHead + "dns:\n  - name:\n      - \"{{FQDN}}\"\n" + keysMatch, ErrUnknownVar},
		{"ssl address", keysHead + "ssl:\n  - address: \"{{Host}}:8443\"\n" + keysMatch, ErrOtherTarget},
		{"ssl version", keysSSL + "    max_version: tls10\n" + keysMatch, ErrUnsupportedKey},
		{"no matcher", keysHTTP, ErrNoMatcher},
		{"an extractor and no matcher", keysHTTP + "    extractors:\n      - type: regex\n        regex:\n          - \"v[0-9]\"\n", ErrNoMatcher},
		{"an empty matcher", keysHTTP + "    matchers:\n      - type: word\n", ErrNoMatcher},
		{"a part it does not have", keysHTTP + "    matchers:\n      - type: word\n        part: interactsh_protocol\n        words:\n          - \"http\"\n", ErrUnsupportedKey},
		{"a matcher that ignores case", keysHTTP + keysMatch + "        case-insensitive: true\n", ErrUnsupportedKey},
		{"a hex matcher", keysHTTP + keysMatch + "        encoding: hex\n", ErrUnsupportedKey},
		{"a condition it does not know", keysHTTP + "    matchers-condition: xor\n" + keysMatch, ErrUnsupportedKey},
		{"a variable in a matcher", keysHTTP + "    matchers:\n      - type: word\n        words:\n          - \"{{Hostname}}\"\n", ErrUnknownVar},
		{"a status outside http", keysTCP + "    matchers:\n      - type: status\n        status:\n          - 200\n", ErrUnsupportedKey},
		{"an internal extractor", keysHTTP + keysMatch + "    extractors:\n      - type: regex\n        internal: true\n        regex:\n          - \"v[0-9]\"\n", ErrUnsupportedKey},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Parse([]byte(tt.tmpl)); !errors.Is(err, tt.want) {
				t.Errorf("Parse = %v, want %v", err, tt.want)
			}
		})
	}
}

// Keys that ask for what the engine does, or that change nothing, are taken.
func TestParseTakesWhatItCarriesOut(t *testing.T) {
	for name, tmpl := range map[string]string{
		"http": keysHTTP + "    id: a\n    threads: 5\n    redirects: false\n    max-redirects: 2\n    disable-cookie: true\n    stop-at-first-match: true\n" +
			"    headers:\n      Host: \"{{Hostname}}\"\n      X-A: \"{{md5(Host)}}\"\n      Accept-Encoding: Identity\n      Connection: close\n    matchers-condition: or\n" + keysMatch +
			"        name: m\n        part: header\n        condition: and\n        negative: true\n",
		"a read-only method in the query": keysHead + "http:\n  - path:\n      - \"{{BaseURL}}/a?_method=GET&method=x\"\n" + keysMatch,
		"tcp":                             keysTCP + "    host:\n      - \"{{Hostname}}\"\n    port: 443\n    read-all: true\n" + keysMatch,
		"dns":                             keysDNS + "    type: A\n    class: inet\n    recursion: true\n    retries: 3\n" + keysMatch,
		"ssl":                             keysSSL + "    address: \"{{Host}}:{{Port}}\"\n" + keysMatch,
	} {
		if _, err := Parse([]byte(tmpl)); err != nil {
			t.Errorf("%s: Parse = %v, want it taken", name, err)
		}
	}
}

// Every request of every protocol is checked, not only the first one.
func TestParseChecksEveryRequest(t *testing.T) {
	const status = "    matchers:\n      - type: status\n        status:\n          - 200\n"
	for proto, req := range map[string]string{
		"http": "  - path:\n      - \"/a\"\n",
		"tcp":  "  - inputs:\n      - data: \"x\"\n",
		"dns":  "  - name:\n      - \"a.example\"\n",
		"ssl":  "  - id: s\n",
	} {
		one := keysHead + proto + ":\n" + req
		var ofStatus error // only an http answer has a status
		if proto != "http" {
			ofStatus = ErrUnsupportedKey
		}
		for _, tt := range []struct {
			name, tmpl string
			want       error
		}{
			{"two requests", one + keysMatch + req + keysMatch, nil},
			{"no matcher", one, ErrNoMatcher},
			{"no matcher in the second", one + keysMatch + req, ErrNoMatcher},
			{"an unknown key in the second", one + keysMatch + req + "    new-thing: 1\n" + keysMatch, ErrUnsupportedKey},
			{"a status", one + status, ofStatus},
		} {
			t.Run(proto+", "+tt.name, func(t *testing.T) {
				if _, err := Parse([]byte(tt.tmpl)); !errors.Is(err, tt.want) {
					t.Errorf("Parse = %v, want %v", err, tt.want)
				}
			})
		}
	}
}

// The error says what is refused. The hosts here sort before the name that
// stands in for the target, those of the table above after it.
func TestParseSaysWhatItRefuses(t *testing.T) {
	for _, tt := range []struct{ name, tmpl, want string }{
		{"a variable it does not know in a path", keysHead + "http:\n  - path:\n      - \"{{BaseURL}}/{{nope}}\"\n" + keysMatch, ErrUnknownVar.Error()},
		{"a header name with a space", keysHTTP + "    headers:\n      \"X A\": b\n" + keysMatch, ErrUnsupportedKey.Error() + ": headers"},
		{"another host in a header", keysHTTP + "    headers:\n      Host: another.example\n" + keysMatch, ErrOtherTarget.Error()},
		{"tcp, another host", keysTCP + "    host:\n      - \"another.example\"\n" + keysMatch, ErrOtherTarget.Error()},
		{"tcp, an empty list of hosts", keysTCP + "    host: []\n" + keysMatch, ErrOtherTarget.Error()},
		{"dns without a name", keysHead + "dns:\n  - id: a\n" + keysMatch, ErrNothingToSend.Error()},
		{"a method in the query, after a semicolon", keysHead + "http:\n  - path:\n      - \"/a?b=c;_method=delete\"\n" + keysMatch, ErrDisallowedMethod.Error()},
		{"a method in the query, after a second question mark", keysHead + "http:\n  - path:\n      - \"/a?b?_method=delete\"\n" + keysMatch, ErrDisallowedMethod.Error()},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Parse([]byte(tt.tmpl)); err == nil || err.Error() != tt.want {
				t.Errorf("Parse = %v, want %s", err, tt.want)
			}
		})
	}
}

// An encoded read-only method in the query is read before it is judged.
func TestParseReadsAnEncodedMethod(t *testing.T) {
	if _, err := Parse([]byte(keysHead + "http:\n  - path:\n      - \"/a?_method=%47ET\"\n" + keysMatch)); err != nil {
		t.Errorf("Parse = %v, want it taken", err)
	}
}

// Of several unknown keys the first in order is named, in every run. The order
// of a map changes from run to run, so one run proves nothing.
func TestParseNamesTheFirstUnknownKey(t *testing.T) {
	tmpl := []byte(keysHTTP + "    new-h: 1\n    new-g: 1\n    new-f: 1\n    new-e: 1\n    new-d: 1\n    new-c: 1\n    new-b: 1\n    new-a: 1\n" + keysMatch)
	want := ErrUnsupportedKey.Error() + ": new-a"
	for range 50 {
		if _, err := Parse(tmpl); err == nil || err.Error() != want {
			t.Fatalf("Parse = %v, want %s", err, want)
		}
	}
}

// A matcher or an extractor may name only a part that the answer of its
// protocol has and that its type reads.
func TestParseKnowsThePartsOfAnAnswer(t *testing.T) {
	values := map[string]string{
		"regex": "regex: [\"x\"]", "size": "size: [1]", "binary": "binary: [\"00ff\"]",
		"kval": "kval: [\"server\"]", "json": "json: [\"a.b\"]",
	}
	const matchers, extractors = "    matchers:\n", keysMatch + "    extractors:\n"
	refusal := ErrUnsupportedKey.Error() + ": part"
	for _, tt := range []struct {
		name, head, typ string
		taken, refused  []string
	}{
		{"http matcher", keysHTTP + matchers, "regex", []string{"", "body", "header", "all"}, []string{"raw"}},
		{"tcp matcher", keysTCP + matchers, "regex", []string{"", "body", "all", "raw", "data", "response"}, []string{"header"}},
		{"tcp matcher", keysTCP + matchers, "size", []string{"", "raw"}, []string{"header"}},
		{"tcp matcher", keysTCP + matchers, "binary", []string{"", "raw"}, []string{"header"}},
		{"http extractor", keysHTTP + extractors, "regex", []string{"", "body", "header", "all"}, []string{"raw"}},
		{"tcp extractor", keysTCP + extractors, "regex", []string{"", "body", "all", "raw", "data", "response"}, []string{"header"}},
		{"http extractor", keysHTTP + extractors, "kval", []string{"", "header"}, []string{"body", "raw"}},
		{"tcp extractor", keysTCP + extractors, "kval", nil, []string{"", "header"}},
		{"http extractor", keysHTTP + extractors, "json", []string{"", "body"}, []string{"all", "header"}},
		{"tcp extractor", keysTCP + extractors, "json", []string{"", "body"}, []string{"all", "raw"}},
	} {
		parse := func(part string) error {
			_, err := Parse([]byte(tt.head + fmt.Sprintf("      - type: %s\n        part: %q\n        %s\n", tt.typ, part, values[tt.typ])))
			return err
		}
		t.Run(tt.name+" "+tt.typ, func(t *testing.T) {
			for _, part := range tt.taken {
				if err := parse(part); err != nil {
					t.Errorf("part %q: Parse = %v, want it taken", part, err)
				}
			}
			for _, part := range tt.refused {
				if err := parse(part); err == nil || err.Error() != refusal {
					t.Errorf("part %q: Parse = %v, want %s", part, err, refusal)
				}
			}
		})
	}
}

// A json extractor takes simple paths only. One that is not refuses the
// template, also beside one that is.
func TestParseTakesSimpleJSONPathsOnly(t *testing.T) {
	parse := func(path string) error {
		_, err := Parse([]byte(keysHTTP + keysMatch + fmt.Sprintf("    extractors:\n      - type: json\n        json: [\"a\", %q]\n", path)))
		return err
	}
	for _, path := range []string{"b", ".b", "b.c-d_e.0"} {
		if err := parse(path); err != nil {
			t.Errorf("path %q: Parse = %v, want it taken", path, err)
		}
	}
	want := ErrUnsupportedKey.Error() + ": json"
	for _, path := range []string{"", "b[0]", "b..c", ".b | .c"} {
		if err := parse(path); err == nil || err.Error() != want {
			t.Errorf("path %q: Parse = %v, want %s", path, err, want)
		}
	}
}
