package secret

import (
	"strings"
	"testing"
)

// A rule file in the full format loads, with unknown keys counted.
func TestLoadReadsTheRuleFileFormat(t *testing.T) {
	src := `
title = "a rule file"
minVersion = "v8.0.0"

[allowlist]
description = "global, old form"
paths = ['''^vendor/''']

[[allowlists]]
description = "global, new form"
targetRules = ["one"]
condition = "AND"
regexTarget = "line"
regexes = ['''nosecret''']
stopwords = ["dummy"]

[[rules]]
id = "one"
description = "first"
regex = '''one_([a-z]{8,})'''
secretGroup = 1
entropy = 2.5
path = '''\.txt$'''
keywords = ["ONE_"]
tags = ["a", "b"]
colour = "blue"

[rules.allowlist]
regexes = ['''^skip''']
commits = ["0000000"]

[[rules.allowlists]]
condition = "or"
regexTarget = "match"
paths = ['''^test/''']

[[rules]]
id = "two.file"
path = '''\.p12$'''
`
	rs, err := Load([]byte(src))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if rs.Len() != 2 {
		t.Errorf("rules = %d, want 2", rs.Len())
	}
	if got := rs.UnknownKeys(); got != 3 {
		t.Errorf("unknown keys = %d, want 3 (title, minVersion, colour)", got)
	}
	r := rs.rules[0]
	if len(r.allowlists) != 2 || len(rs.global) != 2 || r.keywords[0] != "one_" {
		t.Errorf("allowlists %d, global %d, keywords %v", len(r.allowlists), len(rs.global), r.keywords)
	}
}

// A load that fails says why in fixed text: the rule id when it has the
// shape of one, never a pattern or a line of the file.
func TestLoadFailures(t *testing.T) {
	const marker = "MARKERq7w"
	cases := []struct {
		name, src, want string
	}{
		{"not toml", "[[rules]\nid = \"" + marker + "\"", "rule file: not valid TOML at line "},
		{"wrong type", "[[rules]]\nid = 5", "rule file: not valid TOML"},
		{"no rules", "title = \"x\"", "rule file: no rules"},
		{"extend", "[extend]\nuseDefault = true\n[[rules]]\nid = \"a\"\nregex = 'a'", "rule file: [extend] is not supported"},
		{"bad id", "[[rules]]\nid = \"" + marker + "\"\nregex = 'a'", "rule file: a rule id is not a rule name"},
		{"twice", "[[rules]]\nid = \"a\"\nregex = 'a'\n[[rules]]\nid = \"a\"\nregex = 'b'", "rule a: the id is used twice"},
		{"bad regex", "[[rules]]\nid = \"a\"\nregex = '(" + marker + "'", "rule a: the regex does not compile"},
		{"look-around", "[[rules]]\nid = \"a\"\nregex = '(?=" + marker + ")'", "rule a: the regex does not compile"},
		{"bad path", "[[rules]]\nid = \"a\"\npath = '[" + marker + "'", "rule a: the path does not compile"},
		{"nothing to match", "[[rules]]\nid = \"a\"\nkeywords = ['x']", "rule a: it has neither a regex nor a path"},
		{"group out of range", "[[rules]]\nid = \"a\"\nregex = '(a)'\nsecretGroup = 2", "rule a: secretGroup is past the groups of the regex"},
		{"negative group", "[[rules]]\nid = \"a\"\nregex = 'a'\nsecretGroup = -1", "rule a: secretGroup is negative"},
		{"entropy", "[[rules]]\nid = \"a\"\nregex = 'a'\nentropy = 9.0", "rule a: entropy is not between 0 and 8"},
		{"entropy without regex", "[[rules]]\nid = \"a\"\npath = 'a'\nentropy = 3.0", "rule a: secretGroup or entropy is set without a regex"},
		{"skipReport", "[[rules]]\nid = \"a\"\nregex = 'a'\nskipReport = true", "rule a: skipReport is not supported"},
		{"requiredRules", "[[rules]]\nid = \"a\"\nregex = 'a'\n[[rules.requiredRules]]\nid = \"b\"", "rule a: requiredRules is not supported"},
		{"empty allowlist", "[[rules]]\nid = \"a\"\nregex = 'a'\n[rules.allowlist]\ndescription = 'x'", "rule a: allowlist: it has no check"},
		{"bad condition", "[[rules]]\nid = \"a\"\nregex = 'a'\n[rules.allowlist]\ncondition = 'XOR'\nstopwords = ['x']", "rule a: allowlist: condition is not OR or AND"},
		{"bad target", "[[rules]]\nid = \"a\"\nregex = 'a'\n[rules.allowlist]\nregexTarget = 'file'\nregexes = ['x']", "rule a: allowlist: regexTarget is not secret, match or line"},
		{"bad allow regex", "[[rules]]\nid = \"a\"\nregex = 'a'\n[rules.allowlist]\nregexes = ['(" + marker + "']", "rule a: allowlist: a regex does not compile"},
		{"rule targetRules", "[[rules]]\nid = \"a\"\nregex = 'a'\n[rules.allowlist]\ntargetRules = ['a']\nstopwords = ['x']", "rule a: targetRules is for a global allowlist only"},
		{"global bad path", "[allowlist]\npaths = ['[" + marker + "']\n[[rules]]\nid = \"a\"\nregex = 'a'", "global allowlist: a path does not compile"},
		{"global unknown target", "[[allowlists]]\ntargetRules = ['" + marker + "']\nstopwords = ['x']\n[[rules]]\nid = \"a\"\nregex = 'a'", "global allowlist: targetRules names a rule that is not in the file"},
		{"too large", strings.Repeat("#", maxRuleFile+1), "rule file: too large"},
		{"long pattern", "[[rules]]\nid = \"a\"\nregex = '" + strings.Repeat("a", maxPattern+1) + "'", "rule a: the regex does not compile"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Load([]byte(c.src))
			if err == nil {
				t.Fatal("Load accepted the file")
			}
			if !strings.HasPrefix(err.Error(), c.want) {
				t.Errorf("error = %q, want %q", err, c.want)
			}
			if strings.Contains(err.Error(), marker) {
				t.Error("the error holds text of the rule file")
			}
		})
	}
}

// A failed load makes every scan fail; it is never a clean scan.
func TestFailedLoadFailsEveryScan(t *testing.T) {
	e := New(Config{Rules: []byte("[[rules]]\nid = \"a\"\nregex = '('")})
	root := writeTree(t, map[string]string{"a.txt": "nothing\n"})
	for range 2 {
		if _, _, err := e.Scan(t.Context(), root); err == nil {
			t.Fatal("Scan with rules that did not load returned no error")
		}
	}
}

func TestBadSettingsFailEveryScan(t *testing.T) {
	root := writeTree(t, map[string]string{"a.txt": "nothing\n"})
	for _, cfg := range []Config{{MaxFileSize: -1}, {MaxPerRule: -1}} {
		if _, _, err := New(cfg).Scan(t.Context(), root); err == nil {
			t.Errorf("%+v: Scan returned no error", cfg)
		}
	}
}
