package config

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/sgnd/cops/internal/finding"
)

// linearSteps fails when quadrupling the input more than quadruples the work.
// It counts the steps the hot path takes (through the stepHook seam), not the
// time: linear work grows about 4x, quadratic about 16x, so 8x is the line.
// A counted ratio is an exact integer, identical on every platform and under
// the race detector, where a clock's base can fall below a coarse timer's
// resolution and make the ratio meaningless (#114). build makes the input at
// a size; run does the work under test, at n and at 4n.
func linearSteps(t *testing.T, n int, build func(int) string, run func(string)) {
	t.Helper()
	count := func(size int) int {
		src := build(size)
		c := 0
		stepHook = func() { c++ }
		defer func() { stepHook = nil }()
		run(src)
		return c
	}
	small, large := count(n), count(4*n)
	if small < n/8 {
		t.Fatalf("base count %d is not proportional to n=%d: the counter is off the hot path", small, n)
	}
	if r := float64(large) / float64(small); r > 8 {
		t.Errorf("4x the input did %.1fx the work (%d then %d steps); linear is ~4x, quadratic ~16x", r, small, large)
	}
}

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
