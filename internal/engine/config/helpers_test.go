package config

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/sgnd/cops/internal/finding"
)

// write puts content at root/rel, making the folders.
func write(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// scanOK scans root with e and fails the test on an error. Every finding
// must be valid and of the engine's kind.
func scanOK(t *testing.T, e *Engine, root string) ([]finding.Finding, Summary) {
	t.Helper()
	fs, sum, err := e.Scan(context.Background(), root)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	for _, f := range fs {
		if err := f.Validate(); err != nil {
			t.Fatalf("finding %s is not valid: %v", f.Rule, err)
		}
		if f.Kind != e.kind || len(f.Engines) != 1 || f.Engines[0] != e.name {
			t.Fatalf("finding %s: kind %s engines %v from engine %s", f.Rule, f.Kind, f.Engines, e.name)
		}
	}
	return fs, sum
}

// docker runs the Dockerfile checks on src.
func docker(src string) ([]finding.Finding, error) {
	fs, _, err := checkDockerfile(context.Background(), []byte(src), "Dockerfile")
	return fs, err
}

// workflow runs the workflow checks on src.
func workflow(src string) ([]finding.Finding, error) {
	fs, _, err := checkWorkflow(context.Background(), []byte(src), ".github/workflows/ci.yml")
	return fs, err
}

// rulesOf returns the rule of each finding, sorted, each once.
func rulesOf(fs []finding.Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Rule)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// hasRule says whether a finding of rule is in fs.
func hasRule(fs []finding.Finding, rule string) bool {
	for _, f := range fs {
		if f.Rule == rule {
			return true
		}
	}
	return false
}
