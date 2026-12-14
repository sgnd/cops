package cli

import (
	"slices"
	"strings"
	"testing"
)

func TestLeafPathsAreUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, l := range Leaves() {
		if seen[l.Command()] {
			t.Errorf("leaf %q is in the table twice", l.Command())
		}
		seen[l.Command()] = true
	}
}

func TestDepthIsAtMostFourWordsBeforeName(t *testing.T) {
	for _, l := range Leaves() {
		if len(l.Path) > 4 {
			t.Errorf("%q has %d words, the limit is 4", l.Command(), len(l.Path))
		}
	}
}

func TestEveryVerbIsInTheClosedVocabulary(t *testing.T) {
	// The verbs are a closed list: a new command reuses one of them.
	closed := []string{
		"add", "create", "edit", "list", "show", "rename", "remove", "test", "check",
		"install", "uninstall", "start", "stop", "status", "export", "import",
		"get", "set", "update", "version", "schema", "doctor",
	}
	for _, l := range Leaves() {
		if !slices.Contains(closed, l.Key.Verb) {
			t.Errorf("%q uses the verb %q, which is not in the closed vocabulary", l.Command(), l.Key.Verb)
		}
	}
}

// Commands the README and the tiers rely on stay in the table.
func TestKeyLeavesExist(t *testing.T) {
	for _, path := range []string{
		"check", "list", "status", "schema", "version",
		"project git check", "project git hook install", "project folder add",
		"image oci signature check", "image docker check",
		"site http check", "cloud aws test", "cluster kubernetes show",
		"credential password add", "credential access-key remove", "credential list",
		"group create", "policy check", "engine list", "engine show", "engine test",
		"finding show", "finding add", "waiver finding create", "waiver baseline remove", "waiver list",
		"report sbom create", "report list", "config get", "agent skill uninstall", "agent mcp start",
		"audit export", "doctor", "export", "import",
	} {
		if _, ok := leafByCommand(path); !ok {
			t.Errorf("leaf %q is missing from the table", path)
		}
	}
}

func TestWordsThatAreNotInTheTable(t *testing.T) {
	// Verbs cops does not use, and retired spellings.
	for _, path := range []string{
		"project git delete", "project git scan", "finding remove", "finding create", "oops",
		// cops installs nothing: its engines are built in.
		"engine install", "engine uninstall", "engine add", "engine edit",
	} {
		if _, ok := leafByCommand(path); ok {
			t.Errorf("leaf %q must not exist", path)
		}
	}
}

func leafByCommand(path string) (Leaf, bool) {
	for _, l := range Leaves() {
		if l.Command() == path {
			return l, true
		}
	}
	return Leaf{}, false
}

func TestResolve(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		wantPath string
		wantRest []string
	}{
		{"check with a target", []string{"check", "api", "--only", "secret"}, "check", []string{"api", "--only", "secret"}},
		{"type provider verb", []string{"project", "git", "check", "api"}, "project git check", []string{"api"}},
		{"area", []string{"project", "git", "hook", "install", "api"}, "project git hook install", []string{"api"}},
		{"own noun with kind", []string{"waiver", "finding", "create", "7f3a", "--reason", "x"}, "waiver finding create", []string{"7f3a", "--reason", "x"}},
		{"noun without kind", []string{"engine", "show", "secret"}, "engine show", []string{"secret"}},
		{"ls is list", []string{"ls"}, "list", nil},
		{"ls inside a provider", []string{"project", "git", "ls"}, "project git list", nil},
		{"rm is remove", []string{"credential", "token", "rm", "gh"}, "credential token remove", []string{"gh"}},
		{"scan is check", []string{"scan", "--changed"}, "check", []string{"--changed"}},
		{"flag before the name", []string{"report", "findings", "create", "--format", "sarif"}, "report findings create", []string{"--format", "sarif"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			leaf, rest, err := Resolve(tt.args)
			if err != nil {
				t.Fatalf("Resolve(%v) = %v", tt.args, err)
			}
			if leaf.Command() != tt.wantPath {
				t.Errorf("leaf = %q, want %q", leaf.Command(), tt.wantPath)
			}
			if !slices.Equal(rest, tt.wantRest) {
				t.Errorf("rest = %v, want %v", rest, tt.wantRest)
			}
		})
	}
}

func TestResolveErrors(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		wantText string
	}{
		{"unknown word", []string{"nope"}, `unknown command: no such word after "cops"`},
		{"unknown inside a type", []string{"project", "git", "frobnicate"}, `unknown command: no such word after "cops project git"`},
		{"retired word", []string{"project", "git", "delete", "api"}, `unknown command: no such word after "cops project git"`},
		{"type alone", []string{"project"}, "incomplete command"},
		{"provider alone", []string{"project", "git"}, "incomplete command"},
		{"area alone", []string{"project", "git", "hook"}, "incomplete command"},
		{"noun with kinds alone", []string{"waiver"}, "incomplete command"},
		{"no words", nil, "incomplete command"},
		{"only a flag", []string{"--nope"}, "incomplete command"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := Resolve(tt.args)
			if err == nil {
				t.Fatalf("Resolve(%v) = nil error", tt.args)
			}
			if err.Exit != 2 || err.Code != "USAGE" {
				t.Errorf("error = %s exit %d, want USAGE exit 2", err.Code, err.Exit)
			}
			if !strings.Contains(err.Message, tt.wantText) {
				t.Errorf("message = %q, want it to contain %q", err.Message, tt.wantText)
			}
		})
	}
}
