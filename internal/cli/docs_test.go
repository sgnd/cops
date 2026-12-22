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
		if strings.Contains(c, " --help") || strings.Contains(c, " -h") {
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
		"```\n$ cops --version\ncops waiver finding create 7f3a --reason x\n```\n"
	if got := unknownCommands(doc); len(got) != 0 {
		t.Errorf("real commands flagged: %v", got)
	}
	bad := "`cops frobnicate`, `cops blue project git delete api`, and `cops blue project`.\n```\ncops finding remove 7f3a\n```\n"
	want := []string{"cops frobnicate", "cops blue project git delete api", "cops blue project", "cops finding remove 7f3a"}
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

// sectionNames returns the code spans of the table rows of one section of
// a Markdown file, sorted.
func sectionNames(t *testing.T, file, heading string) []string {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	_, section, ok := strings.Cut(string(b), "\n## "+heading+"\n")
	if !ok {
		t.Fatalf("%s has no section %q", file, heading)
	}
	section, _, _ = strings.Cut(section, "\n## ")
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
