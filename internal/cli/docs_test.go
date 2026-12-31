package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var (
	inlineSpan = regexp.MustCompile("`([^`\n]+)`")
	spanWord   = regexp.MustCompile(`^[a-z][a-z-]*$`)
)

// unknownCommands returns every command a document names that is not in the
// table. A command is a code span or a line of a code block that starts with
// "cops ". Words are read up to the first flag or placeholder.
func unknownCommands(doc string) []string {
	var found []string
	inFence := false
	for _, line := range strings.Split(doc, "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "```") {
			inFence = !inFence
			continue
		}
		if inFence {
			found = append(found, strings.TrimPrefix(trim, "$ "))
			continue
		}
		for _, m := range inlineSpan.FindAllStringSubmatch(line, -1) {
			found = append(found, m[1])
		}
	}
	var bad []string
	for _, c := range found {
		if !strings.HasPrefix(c, "cops ") {
			continue
		}
		fields := strings.Fields(c) // at least "cops"
		var words []string
		for _, w := range fields[1:] {
			if !spanWord.MatchString(w) {
				break
			}
			words = append(words, w)
		}
		if len(words) == 0 {
			// `cops --version` and `cops --help` are the only flags on the bare name.
			if len(fields) > 1 && (fields[1] == "--version" || fields[1] == "--help") {
				continue
			}
		}
		helpWord := len(words) > 0 && words[0] == "help"
		if helpWord {
			words = words[1:]
		}
		if helpWord || strings.Contains(c, " --help") || strings.Contains(c, " -h") {
			// Help may stop at any level, but every word must be in the table.
			if _, used, _ := root.descend(words); used == len(words) {
				continue
			}
		} else if _, _, err := Resolve(words); err == nil {
			continue
		}
		bad = append(bad, c)
	}
	return bad
}

// A span with no word after the name is flagged, not a crash.
func TestUnknownCommandsFlagsABareName(t *testing.T) {
	want := []string{"cops ", "cops  "}
	if got := unknownCommands("`cops ` and `cops  `\n"); !slices.Equal(got, want) {
		t.Errorf("flagged = %q, want %q", got, want)
	}
}

func TestUnknownCommandsFindsWhatIsNotInTheTable(t *testing.T) {
	doc := "Run `cops blue check` or `cops blue scan --changed`, then `cops blue project git check api`.\n" +
		"`cops help` and `cops help blue check` are help.\n" +
		"```\n$ cops --version\ncops waiver finding create 7f3a --reason x\n```\n"
	if got := unknownCommands(doc); len(got) != 0 {
		t.Errorf("real commands flagged: %v", got)
	}
	bad := "`cops frobnicate`, `cops help frobnicate`, `cops blue project git delete api`, and `cops blue project`.\n```\ncops finding remove 7f3a\n```\n"
	want := []string{"cops frobnicate", "cops help frobnicate", "cops blue project git delete api", "cops blue project", "cops finding remove 7f3a"}
	if got := unknownCommands(bad); !slices.Equal(got, want) {
		t.Errorf("flagged = %v, want %v", got, want)
	}
}

// Every Markdown file of the repository, the agent skill too, may only name
// commands the table has.
func TestDocsNameOnlyRealCommands(t *testing.T) {
	files, err := filepath.Glob("../../*.md")
	if err != nil {
		t.Fatal(err)
	}
	more, err := filepath.Glob("../../docs/*.md")
	if err != nil {
		t.Fatal(err)
	}
	files = append(files, more...)
	skills, err := filepath.Glob("../../skills/*/SKILL.md")
	if err != nil {
		t.Fatal(err)
	}
	files = append(files, skills...)
	for _, want := range []string{"../../README.md", "../../AGENTS.md", "../../skills/cops/SKILL.md"} {
		// Glob names files with the separator of the system, \ on Windows
		if want = filepath.FromSlash(want); !slices.Contains(files, want) {
			t.Fatalf("%s is not among the files checked: %v", want, files)
		}
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range unknownCommands(string(b)) {
			t.Errorf("%s names %q, which is not in the command table", f, c)
		}
	}
}

// readFile reads a file of the repository for a docs test, or fails the test.
func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// cutSection returns the text of a "## heading" section of a Markdown file,
// up to the next "## " heading. ok is false when the file has no such section.
func cutSection(doc, heading string) (string, bool) {
	_, section, ok := strings.Cut(doc, "\n## "+heading+"\n")
	if !ok {
		return "", false
	}
	section, _, _ = strings.Cut(section, "\n## ")
	return section, true
}

// sectionNames returns the code spans of the table rows of one section of
// a Markdown file, sorted.
func sectionNames(t *testing.T, file, heading string) []string {
	t.Helper()
	section, ok := cutSection(readFile(t, file), heading)
	if !ok {
		t.Fatalf("%s has no section %q", file, heading)
	}
	var got []string
	for _, line := range strings.Split(section, "\n") {
		if !strings.HasPrefix(line, "|") {
			continue
		}
		for _, m := range inlineSpan.FindAllStringSubmatch(line, -1) {
			got = append(got, m[1])
		}
	}
	slices.Sort(got)
	return got
}

// The README's Commands section lists the top-level names that lead to a
// built command: the ones help shows. No more and no fewer.
func TestReadmeCommandsSectionMatchesTheTable(t *testing.T) {
	want := tableRouter.shown(root)
	slices.Sort(want)
	if got := sectionNames(t, "../../README.md", "Commands"); !slices.Equal(got, want) {
		t.Errorf("README Commands names %v, help shows %v", got, want)
	}
}

// The roadmap lists every other top-level name of the table, the ones
// under which nothing is built yet.
func TestPlanListsTheCommandsComingSoon(t *testing.T) {
	var want []string
	for _, w := range TopLevel() {
		if !slices.Contains(tableRouter.shown(root), w) {
			want = append(want, w)
		}
	}
	slices.Sort(want)
	if got := sectionNames(t, "../../docs/plan.md", "Commands coming soon"); !slices.Equal(got, want) {
		t.Errorf("docs/plan.md names %v, the table has %v coming soon", got, want)
	}
}

// The agent skill has the header an agent loads it by, and names only flags
// that a built command has.
func TestAgentSkillNamesOnlyRealFlags(t *testing.T) {
	b, err := os.ReadFile("../../skills/cops/SKILL.md")
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	if !strings.HasPrefix(text, "---\nname: cops\ndescription: ") {
		t.Error("skills/cops/SKILL.md must start with a header that names the skill cops and its description")
	}
	known := []string{"--help", "--version"}
	for _, l := range Leaves() {
		if handlers[l.Key] == nil {
			continue
		}
		for _, f := range usages[l.Key].list() {
			known = append(known, f.Name)
		}
	}
	for _, flag := range regexp.MustCompile(`--[a-z][a-z-]*`).FindAllString(text, -1) {
		if !slices.Contains(known, flag) {
			t.Errorf("skills/cops/SKILL.md names the flag %s, which no built command has", flag)
		}
	}
}

// The release docs must be true on the day v1.0.0 is tagged: no wording left
// from before the release, and SECURITY.md must name the supported stable
// line. The first two phrases were the docs blocker of the v1.0.0 audit; the
// last two did not say what works today and what is coming soon.
func TestReleaseDocsAreTrueForTheStableRelease(t *testing.T) {
	stale := []string{"no release yet", "Until 1.0.0", "What it will do", "today or coming soon"}
	for _, f := range []string{"../../README.md", "../../docs/plan.md", "../../SECURITY.md"} {
		doc := readFile(t, f)
		for _, s := range stale {
			if strings.Contains(doc, s) {
				t.Errorf("%s still contains %q, which is not true once v1.0.0 is released", f, s)
			}
		}
	}
	section, ok := cutSection(readFile(t, "../../SECURITY.md"), "Supported versions")
	if !ok {
		t.Fatal(`SECURITY.md has no "Supported versions" section`)
	}
	if !strings.Contains(section, "1.0") {
		t.Error(`SECURITY.md "Supported versions" does not name the stable line (1.0.x)`)
	}
}

// secretRuleID matches the id line of a built-in secret rule, and
// secretRuleDesc its description line, in the engine's rule file. They are
// at the top level of a [[rules]] block, so they start at the first column;
// an allowlist's own description is indented or comes after the rule's and
// is left out by the "first description after an id" rule below.
var (
	secretRuleID   = regexp.MustCompile(`^id = "([^"]+)"`)
	secretRuleDesc = regexp.MustCompile(`^description = "([^"]+)"`)
	secretWord     = regexp.MustCompile(`[a-z]{3,}`)
)

// secretStopwords are the words shared by many secret-rule descriptions, so
// they do not single out a kind. The test asks for a word that does.
var secretStopwords = map[string]bool{
	"the": true, "key": true, "keys": true, "token": true, "tokens": true,
	"api": true, "secret": true, "and": true, "access": true, "password": true,
	"block": true, "url": true, "message": true, "queue": true,
	"connection": true, "string": true, "storage": true, "account": true,
	"project": true, "service": true, "admin": true, "live": true,
	"test": true, "header": true, "bearer": true, "personal": true,
	"fine": true, "grained": true, "oauth": true, "app": true, "refresh": true,
}

type secretRule struct{ id, desc string }

// defaultSecretRules reads the id and description of every built-in secret
// rule from the engine's rule file, which the engine embeds. It is the
// source of truth for which secret kinds cops finds, so the README is
// checked against it, not against this test's memory.
func defaultSecretRules(t *testing.T) []secretRule {
	t.Helper()
	var rules []secretRule
	var cur secretRule
	have := false
	for _, line := range strings.Split(readFile(t, "../engine/secret/default.toml"), "\n") {
		if m := secretRuleID.FindStringSubmatch(line); m != nil {
			if have {
				rules = append(rules, cur)
			}
			cur, have = secretRule{id: m[1]}, true
			continue
		}
		if m := secretRuleDesc.FindStringSubmatch(line); m != nil && have && cur.desc == "" {
			cur.desc = m[1]
		}
	}
	if have {
		rules = append(rules, cur)
	}
	return rules
}

// distinctiveWords returns the words of a rule description that single out
// the kind: letters only, at least three, and not a word shared by many
// descriptions. "An AWS access key ID" gives {aws}.
func distinctiveWords(desc string) []string {
	var out []string
	for _, w := range secretWord.FindAllString(strings.ToLower(desc), -1) {
		if !secretStopwords[w] {
			out = append(out, w)
		}
	}
	return out
}

// The README's "What works today" section names every secret kind the engine
// finds, and the generic rule by name with its condition. It fails if a rule
// is added to or removed from the engine without the README following. The
// audit (P2, P8) asked for the secret list and the generic rule's condition
// in the docs before the tag.
func TestReadmeNamesEverySecretKind(t *testing.T) {
	section, ok := cutSection(readFile(t, "../../README.md"), "What works today")
	if !ok {
		t.Fatal(`README.md has no "What works today" section`)
	}
	low := strings.ToLower(section)

	for _, s := range []string{"generic-secret-assignment", "generic-passphrase", "16 to 128", "3.5 bits"} {
		if !strings.Contains(section, s) {
			t.Errorf(`the README "What works today" section does not name %q (the generic rule and its condition)`, s)
		}
	}

	named := 0
	for _, r := range defaultSecretRules(t) {
		if strings.HasPrefix(r.id, "generic-") {
			if !strings.Contains(section, r.id) {
				t.Errorf("the README does not name the generic rule %q", r.id)
			}
			continue
		}
		named++
		words := distinctiveWords(r.desc)
		if len(words) == 0 {
			words = []string{strings.SplitN(r.id, "-", 2)[0]}
		}
		found := false
		for _, w := range words {
			if strings.Contains(low, w) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("the README %q section names no word of the secret kind %q (%q); add it to the Secrets list", "What works today", r.id, r.desc)
		}
	}
	if named == 0 {
		t.Fatal("read no named secret rules from default.toml; the parser or the file changed")
	}
}
