package cli

import (
	"os"
	"regexp"
	"strings"
	"testing"

	yaml "github.com/goccy/go-yaml"
)

// These tests hold the CI integration assets (the reusable Action, the copied
// recipes and the git hooks) to the rules the secure-code skill sets for a
// workflow: it parses, its third-party actions are pinned, a job that can
// write to code scanning does not run for a fork, and the token is read-only
// by default.

const (
	ciActionFile = "../../.github/actions/cops/action.yml"
	ciDocFile    = "../../docs/ci.md"
	hookDir      = "../../tools/hooks/"
	installHook  = "../../tools/install-hooks.sh"
)

var (
	usesLine    = regexp.MustCompile(`(?m)^\s*(?:-\s*)?uses:\s*(\S+)`)
	fullSHA     = regexp.MustCompile(`^[0-9a-f]{40}$`)
	topKey      = regexp.MustCompile(`(?m)^on:`)
	jobsKey     = regexp.MustCompile(`(?m)^jobs:`)
	permsTopKey = regexp.MustCompile(`(?m)^permissions:`)
)

// pinned reports whether a `uses:` reference is allowed: a local action, a
// 40-character commit SHA, or a first-party GitHub action (the actions and
// github organisations), which GitHub publishes and pins behind its tags.
func pinned(ref string) bool {
	if strings.HasPrefix(ref, "./") || strings.HasPrefix(ref, "docker://") {
		return true
	}
	name, at, found := strings.Cut(ref, "@")
	if found && fullSHA.MatchString(at) {
		return true
	}
	org, _, _ := strings.Cut(name, "/")
	return org == "actions" || org == "github"
}

func TestCIActionIsCompositeAndPinned(t *testing.T) {
	b, err := os.ReadFile(ciActionFile)
	if err != nil {
		t.Fatal(err)
	}
	var action struct {
		Runs struct {
			Using string `yaml:"using"`
		} `yaml:"runs"`
	}
	if err := yaml.Unmarshal(b, &action); err != nil {
		t.Fatalf("%s does not parse: %v", ciActionFile, err)
	}
	if action.Runs.Using != "composite" {
		t.Errorf("%s runs.using = %q, want composite", ciActionFile, action.Runs.Using)
	}
	for _, m := range usesLine.FindAllStringSubmatch(string(b), -1) {
		if !pinned(m[1]) {
			t.Errorf("%s has an unpinned action: %s", ciActionFile, m[1])
		}
	}
}

// yamlBlocks returns the body of every ```yaml fenced block in a document.
func yamlBlocks(doc string) []string {
	var blocks []string
	var cur []string
	in := false
	for _, line := range strings.Split(doc, "\n") {
		trim := strings.TrimSpace(line)
		if !in && (trim == "```yaml" || trim == "```yml") {
			in, cur = true, nil
			continue
		}
		if in && trim == "```" {
			blocks = append(blocks, strings.Join(cur, "\n"))
			in = false
			continue
		}
		if in {
			cur = append(cur, line)
		}
	}
	return blocks
}

func TestCIRecipesParseAndAreSafe(t *testing.T) {
	doc, err := os.ReadFile(ciDocFile)
	if err != nil {
		t.Fatal(err)
	}
	blocks := yamlBlocks(string(doc))
	if len(blocks) == 0 {
		t.Fatalf("%s has no yaml recipe blocks", ciDocFile)
	}
	sawWorkflow := false
	for i, block := range blocks {
		// The pin, permission and fork rules apply to a whole GitHub workflow,
		// the block a user copies and runs. A one-line snippet that only shows
		// how to reference the Action is illustrative, not a workflow.
		if !(topKey.MatchString(block) && jobsKey.MatchString(block)) {
			continue
		}
		sawWorkflow = true
		var m any
		if err := yaml.Unmarshal([]byte(block), &m); err != nil {
			t.Errorf("%s workflow block %d does not parse: %v", ciDocFile, i, err)
		}
		for _, mm := range usesLine.FindAllStringSubmatch(block, -1) {
			if !pinned(mm[1]) {
				t.Errorf("%s workflow block %d has an unpinned action: %s", ciDocFile, i, mm[1])
			}
		}
		if strings.Contains(block, "pull_request_target") {
			t.Errorf("%s workflow block %d uses pull_request_target", ciDocFile, i)
		}
		if !permsTopKey.MatchString(block) {
			t.Errorf("%s yaml block %d has no top-level permissions: (least privilege)", ciDocFile, i)
		}
		if strings.Contains(block, "write-all") {
			t.Errorf("%s yaml block %d grants write-all", ciDocFile, i)
		}
		if strings.Contains(block, "security-events: write") &&
			!strings.Contains(block, "head.repo.full_name == github.repository") {
			t.Errorf("%s yaml block %d writes to code scanning without a fork guard", ciDocFile, i)
		}
	}
	if !sawWorkflow {
		t.Errorf("%s has no GitHub workflow recipe", ciDocFile)
	}
}

func TestCIHooksCallCopsOnce(t *testing.T) {
	for _, name := range []string{"pre-commit", "pre-push"} {
		b, err := os.ReadFile(hookDir + name)
		if err != nil {
			t.Fatal(err)
		}
		text := string(b)
		if !strings.HasPrefix(text, "#!/bin/sh\n") {
			t.Errorf("hook %s does not start with #!/bin/sh", name)
		}
		if n := strings.Count(text, "cops blue check"); n != 1 {
			t.Errorf("hook %s calls `cops blue check` %d times, want exactly 1", name, n)
		}
	}
	if _, err := os.ReadFile(installHook); err != nil {
		t.Fatalf("the hook installer is missing: %v", err)
	}
}
