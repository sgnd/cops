package cli

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/cops/internal/advisory"
	"github.com/sgnd/cops/internal/engine"
	"github.com/sgnd/cops/internal/finding"
	"github.com/sgnd/cops/internal/out"
)

// shape returns one line per field of a JSON value: its path and its JSON
// type. A list's elements share the path with [], and the keys of counts
// share it with *, as their names are pinned on their own.
func shape(t *testing.T, stdout string) []string {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(stdout), &v); err != nil {
		t.Fatalf("stdout is not JSON: %v: %q", err, stdout)
	}
	seen := map[string]bool{}
	var walk func(path string, v any)
	walk = func(path string, v any) {
		join := func(k string) string {
			if path == "" {
				return k
			}
			return path + "." + k
		}
		switch v := v.(type) {
		case map[string]any:
			seen[path+" object"] = true
			for k, x := range v {
				if strings.HasSuffix(path, "counts") {
					k = "*"
				}
				walk(join(k), x)
			}
		case []any:
			seen[path+" array"] = true
			for _, x := range v {
				walk(path+"[]", x)
			}
		case string:
			seen[path+" string"] = true
		case float64:
			seen[path+" number"] = true
		case bool:
			seen[path+" bool"] = true
		case nil:
			seen[path+" null"] = true
		}
	}
	walk("", v)
	delete(seen, " object")
	lines := make([]string, 0, len(seen))
	for l := range seen {
		lines = append(lines, l)
	}
	slices.Sort(lines)
	return lines
}

// golden reads a file of testdata: one path and type per line, # for a
// comment.
func golden(t *testing.T, name string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			lines = append(lines, l)
		}
	}
	if len(lines) < 10 {
		t.Fatalf("%s has %d lines; it looks cut", name, len(lines))
	}
	return lines
}

// keeps fails for every line of want that got does not have: a field that
// was renamed, removed or given another type. A field got has and want does
// not is new, and passes.
func keeps(t *testing.T, got, want []string) {
	t.Helper()
	if m := missing(got, want); len(m) > 0 {
		t.Errorf("the answer lacks %q; it has:\n%s", m, strings.Join(got, "\n"))
	}
}

func missing(got, want []string) []string {
	var m []string
	for _, w := range want {
		if !slices.Contains(got, w) {
			m = append(m, w)
		}
	}
	return m
}

// One run of the blue team with a finding of each place it can name: a
// secret in a file and a package with a version. A git folder checked
// without --history gives a note, and --skip a kind left out.
func TestBlueCheckAnswerKeepsItsFields(t *testing.T) {
	root := tree(t, map[string]string{
		"conf/app.env": "T=" + fakeSecret() + "\n",
		"go.mod":       "module m\n\ngo 1.21\n\nrequire example.com/x v0.9.0\n",
		".git/HEAD":    "ref: refs/heads/main\n",
	})
	r := run(t, true, "blue", "check", root, "--skip", "workflow", "--advisories", advisories(t))
	if r.code != out.ExitGateFailed {
		t.Fatalf("exit = %d, want %d: %s", r.code, out.ExitGateFailed, r.stdout)
	}
	got := shape(t, r.stdout)
	// These are left out of a finding when they are not known, and no
	// finding of this run has them all, so they are read from a filled one.
	seen := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	b, err := json.Marshal(finding.Finding{ID: strings.Repeat("a", 64), Kind: finding.KindDependency, Severity: finding.SeverityHigh,
		Confidence: finding.ConfidenceHigh, Status: finding.StatusNew, CVE: "CVE-2099-0001", CWE: "CWE-79", EPSS: 0.5, FirstSeen: seen, LastSeen: seen, OWASP: "A03:2021"})
	if err != nil {
		t.Fatal(err)
	}
	filled := shape(t, `{"data":{"findings":[`+string(b)+`]}}`)
	for _, l := range []string{"cve string", "cwe string", "epss number", "first_seen string", "last_seen string", "owasp string"} {
		if l = "data.findings[]." + l; slices.Contains(filled, l) {
			got = append(got, l)
		}
	}
	keeps(t, got, golden(t, "check-blue.golden"))
}

// One run of the red team, at this machine.
func TestRedCheckAnswerKeepsItsFields(t *testing.T) {
	r := run(t, true, "red", "check", "127.0.0.1")
	if r.code != out.ExitOK && r.code != out.ExitGateFailed {
		t.Fatalf("exit = %d: %s", r.code, r.stdout)
	}
	keeps(t, shape(t, r.stdout), golden(t, "check-red.golden"))
}

// An error answers in the same envelope, with error in place of data.
func TestErrorAnswerKeepsItsFields(t *testing.T) {
	r := run(t, true, "nope")
	keeps(t, shape(t, r.stdout), []string{
		"ok bool", "command string",
		"error object", "error.code string", "error.message string", "error.hint string",
		"meta object", "meta.contract number", "meta.version string", "meta.duration_ms number",
	})
}

// The test fails when a field is renamed, removed or retyped, and passes
// when one is added.
func TestKeepsFailsOnARenameAndPassesOnAnAddition(t *testing.T) {
	want := []string{"data.findings[].locations array", "ok bool"}
	for _, tt := range []struct {
		name, stdout string
		fails        bool
	}{
		{"same", `{"ok":true,"data":{"findings":[{"locations":[]}]}}`, false},
		{"added", `{"ok":true,"new":1,"data":{"findings":[{"locations":[],"more":"x"}]}}`, false},
		{"renamed", `{"ok":true,"data":{"findings":[{"location":[]}]}}`, true},
		{"removed", `{"data":{"findings":[{"locations":[]}]}}`, true},
		{"retyped", `{"ok":"yes","data":{"findings":[{"locations":[]}]}}`, true},
	} {
		if m := missing(shape(t, tt.stdout), want); (len(m) > 0) != tt.fails {
			t.Errorf("%s: missing %q, want a failure %v", tt.name, m, tt.fails)
		}
	}
}

// Every error code the README names as stable comes from its own case. The
// test fails when a code is renamed or no longer given. INTERNAL and POLICY
// stop bugs of cops, which no command line reaches, so their errors are
// made directly.
func TestErrorCodesAreTheContract(t *testing.T) {
	code := func(args ...string) string {
		t.Helper()
		e := decode(t, run(t, true, args...).stdout)
		if e.Error == nil {
			t.Fatalf("%v: no error", args)
		}
		return e.Error.Code
	}
	got := map[string]string{
		"USAGE":        code("nope"),
		"NOT_FOUND":    code("blue", "check", filepath.Join(t.TempDir(), "missing")),
		"COMING_SOON":  code("credential", "list"),
		"NEEDS_PERSON": code("red", "check", "example.com"),
		"POLICY":       noTier(Leaf{Path: []string{"fake"}}).Code,
		"HISTORY":      code("blue", "check", "--history", t.TempDir()),
		"INTERNAL":     internalErr(errors.New("x")).Code,
	}
	updateData = func(context.Context, string, func(string)) ([]advisory.Result, error) {
		return []advisory.Result{{Name: "x", Error: "broken"}}, errors.New("x")
	}
	t.Cleanup(func() { updateData = advisory.Update })
	got["DATA"] = code("update", "--data")
	t.Setenv("COPS_HOME", "relative")
	got["HOME"] = code("blue", "check", t.TempDir())

	want := []string{"USAGE", "NOT_FOUND", "COMING_SOON", "NEEDS_PERSON", "POLICY", "HISTORY", "HOME", "DATA", "INTERNAL"}
	for _, w := range want {
		if got[w] != w {
			t.Errorf("the case of %s gives %q", w, got[w])
		}
	}
	readmeNames(t, "Names in the answer", want...)
}

// stableSection returns the table of the README section on what v1.0.0
// keeps stable. It stops before the list of what is experimental, so a name
// moved to that list is no longer found.
func stableSection(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, ok := strings.Cut(string(b), "\n## What v1.0.0 keeps stable\n")
	if !ok {
		t.Fatal("README.md has no section on what v1.0.0 keeps stable")
	}
	section, _, _ = strings.Cut(section, "\n## ")
	section, _, ok = strings.Cut(section, "\nExperimental, and may change")
	if !ok {
		t.Fatal("README.md has no list of what is experimental after what v1.0.0 keeps stable")
	}
	return section
}

// stableRow returns the row of that table whose first cell is part.
func stableRow(t *testing.T, part string) string {
	t.Helper()
	for _, l := range strings.Split(stableSection(t), "\n") {
		if strings.HasPrefix(l, "| "+part+" |") {
			return l
		}
	}
	t.Fatalf("the table of what v1.0.0 keeps stable has no row %q", part)
	return ""
}

// readmeNames fails for every name that the row of the README table on what
// v1.0.0 keeps stable does not give as a code span. A name in another row
// does not count, so a row that is deleted fails its tests.
func readmeNames(t *testing.T, part string, names ...string) {
	t.Helper()
	row := stableRow(t, part)
	for _, n := range names {
		if !strings.Contains(row, "`"+n+"`") {
			t.Errorf("README.md does not name %s in the row %q of what v1.0.0 keeps stable", n, part)
		}
	}
}

// The README names every field of a place, the ones the code writes.
func TestReadmeNamesTheFieldsOfAPlace(t *testing.T) {
	b, err := json.Marshal(finding.Location{File: "f", Line: 1, Commit: "c", Package: "p", Version: "v", URL: "u"})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	readmeNames(t, "The data of a check", slices.Sorted(maps.Keys(m))...)
}

// The answer of schema keeps its fields. scope and area are left out for a
// command that has none, so the run lists every command, and some have both.
func TestSchemaAnswerKeepsItsFields(t *testing.T) {
	keeps(t, shape(t, run(t, true, "schema", "--coming-soon").stdout), []string{
		"data.commands array", "data.commands[] object",
		"data.commands[].command string", "data.commands[].scope string", "data.commands[].area string",
		"data.commands[].verb string", "data.commands[].tier string", "data.commands[].built bool",
	})
	readmeNames(t, "The data of `cops schema`", "commands[]", "command", "scope", "area", "verb", "tier", "built")
	var tiers []string
	for tier := TierRead; tier <= TierPerson; tier++ {
		tiers = append(tiers, tier.String())
	}
	readmeNames(t, "The data of `cops schema`", tiers...)
}

func TestVersionAnswerKeepsItsFields(t *testing.T) {
	keeps(t, shape(t, run(t, true, "version").stdout), []string{"data object", "data.version string", "data.commit string"})
	readmeNames(t, "The data of `cops version`", "version", "commit")
}

// The answer of update --data keeps its fields. A file that was not updated
// turns the whole answer into the error DATA, so a file in data has no
// error, and its reason is in the error's message only.
func TestUpdateAnswerKeepsItsFields(t *testing.T) {
	updateData = func(context.Context, string, func(string)) ([]advisory.Result, error) {
		return []advisory.Result{{Name: "osv", Source: "https://example.com/osv.zip", Entries: 7}}, nil
	}
	t.Cleanup(func() { updateData = advisory.Update })
	keeps(t, shape(t, run(t, true, "update", "--data").stdout), []string{
		"data.files array", "data.files[] object",
		"data.files[].name string", "data.files[].source string", "data.files[].entries number",
	})
	b, err := json.Marshal(advisory.Result{Name: "osv", Source: "https://example.com/osv.zip", Error: "broken"})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if got := slices.Sorted(maps.Keys(m)); !slices.Equal(got, []string{"entries", "name", "source"}) {
		t.Errorf("the fields of a file are %q, want entries, name and source", got)
	}
	readmeNames(t, "The data of `cops update --data`", "files[]", "name", "source", "entries")
}

// The words a script filters on are the output contract, and the README
// names each: the severity and the confidence of a finding, the status of a
// finding, and the status of a kind and of an engine. The names of the
// engines are not: the README says they may change.
func TestWordsAScriptFiltersOnAreTheContract(t *testing.T) {
	words := func(ms ...interface{ MarshalText() ([]byte, error) }) []string {
		t.Helper()
		var ws []string
		for _, m := range ms {
			b, err := m.MarshalText()
			if err != nil {
				t.Fatal(err)
			}
			ws = append(ws, string(b))
		}
		return ws
	}
	for _, tt := range []struct {
		name      string
		got, want []string
	}{
		{"severity", words(finding.SeverityCritical, finding.SeverityHigh, finding.SeverityMedium, finding.SeverityLow, finding.SeverityInfo, finding.SeverityUnrated),
			[]string{"critical", "high", "medium", "low", "info", "unrated"}},
		{"confidence", words(finding.ConfidenceHigh, finding.ConfidenceMedium, finding.ConfidenceLow),
			[]string{"high", "medium", "low"}},
		{"status of a finding", words(finding.StatusNew, finding.StatusKnown, finding.StatusWaived, finding.StatusFixed),
			[]string{"new", "known", "waived", "fixed"}},
		{"status of a kind", []string{string(engine.StatusOK), string(engine.StatusFailed), string(engine.StatusSkipped)},
			[]string{"ok", "failed", "skipped"}},
	} {
		if !slices.Equal(tt.got, tt.want) {
			t.Errorf("%s words = %q, want %q", tt.name, tt.got, tt.want)
		}
		readmeNames(t, "Names in the answer", tt.want...)
	}
}

// The README names how each built command is called: its flags, the flags
// of the bare name, and every synonym of a word of a built command. A flag
// may be named in the span of its command, as in `cops update --data`.
func TestReadmeNamesHowTheBuiltCommandsAreCalled(t *testing.T) {
	names := []string{"--help", "-h", "--version", "cops help"}
	row := stableRow(t, "Commands")
	for _, l := range Leaves() {
		if handlers[l.Key] == nil {
			continue
		}
		command := "`cops " + l.Command()
		for _, f := range usages[l.Key].list() {
			if !strings.Contains(row, command+" "+f.Name+"`") {
				names = append(names, f.Name)
			}
		}
		for synonym, word := range synonyms {
			if slices.Contains(l.Path, word) && !slices.Contains(names, synonym) {
				names = append(names, synonym)
			}
		}
	}
	readmeNames(t, "Commands", names...)
}
