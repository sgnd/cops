package config

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/cops/internal/engine"
	"github.com/sgnd/cops/internal/finding"
)

const (
	cleanDockerfile = "FROM fake/base:1.0@sha256:0000000000000000000000000000000000000000000000000000000000000000\nUSER app\n"
	cleanWorkflow   = "on: push\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: true\n"
)

// The iac engine reads Dockerfiles by their names, the workflow engine
// the files in .github/workflows; findings have relative paths and lines.
func TestScanReadsTheFiles(t *testing.T) {
	root := t.TempDir()
	write(t, root, "Dockerfile", "FROM fake/base\n")
	for _, name := range []string{
		"svc/api.Dockerfile", "svc/Dockerfile.dev", "svc/containerfile", "a/Dockerfile-prod",
		"b/Dockerfile_dev", "c/dev-Dockerfile", "d/CONTAINERFILE.ci",
	} {
		write(t, root, name, cleanDockerfile)
	}
	write(t, root, "docs/Dockerfile.md", "not a Dockerfile")
	write(t, root, "tools/lint-dockerfile.sh", "not a Dockerfile")
	write(t, root, ".github/workflows/ci.yml", wf("push", "      - uses: fake-org/fake-action@v1\n"))
	write(t, root, ".github/workflows/other.yaml", cleanWorkflow)
	write(t, root, ".github/workflows/notes.txt", "not a workflow")
	write(t, root, "sub/repo/.github/workflows/ci.yml", cleanWorkflow)
	write(t, root, ".github/workflows/sub/ignored.yml", "not read: GitHub reads only the folder itself")
	write(t, root, "node_modules/fake/Dockerfile", "garbage that would fail")
	write(t, root, ".git/Dockerfile", "garbage that would fail")

	fs, sum := scanOK(t, NewIaC(Config{}), root)
	if sum != (Summary{Files: 8}) {
		t.Errorf("iac summary %+v, want 8 files", sum)
	}
	if got, want := rulesOf(fs), []string{ruleRootUser, ruleUnpinnedBase}; !slices.Equal(got, want) {
		t.Errorf("iac rules = %v, want %v", got, want)
	}
	wfs, wsum := scanOK(t, NewWorkflow(Config{}), root)
	if wsum != (Summary{Files: 3}) {
		t.Errorf("workflow summary %+v, want 3 files", wsum)
	}
	if got := rulesOf(wfs); !slices.Equal(got, []string{ruleUnpinnedAction}) {
		t.Errorf("workflow rules = %v", got)
	}
	for _, f := range append(fs, wfs...) {
		l := f.Locations[0]
		if l.Line == 0 || (l.File != "Dockerfile" && l.File != ".github/workflows/ci.yml") {
			t.Errorf("%s at %+v", f.Rule, l)
		}
	}
	// The same scan twice gives the same findings in the same order.
	again, _ := scanOK(t, NewIaC(Config{}), root)
	if !slices.EqualFunc(fs, again, func(a, b finding.Finding) bool { return a.ID == b.ID }) {
		t.Error("the order changes between runs")
	}
}

// Each engine reads only its kind: a broken file of one kind does not
// fail the other.
func TestEnginesAreSeparate(t *testing.T) {
	root := t.TempDir()
	write(t, root, "Dockerfile", "FROM fake/base\n")
	write(t, root, ".github/workflows/ci.yml", "not: [valid")
	if fs, _, err := NewIaC(Config{}).Scan(context.Background(), root); err != nil || len(fs) == 0 {
		t.Errorf("iac = %v, %v", rulesOf(fs), err)
	}
	if _, _, err := NewWorkflow(Config{}).Scan(context.Background(), root); err != errWorkflow {
		t.Errorf("workflow = %v, want errWorkflow", err)
	}
	if NewIaC(Config{}).Spec().Name == NewWorkflow(Config{}).Spec().Name {
		t.Error("the two engines have one name")
	}
}

// Files of other CI systems and other infrastructure code are counted by
// the engine of their kind, names without case; an engine with only such
// files fails.
func TestUnsupportedFiles(t *testing.T) {
	ci := []string{
		".gitlab-ci.yaml", ".GitLab-CI.yml", "JENKINSFILE", "azure-pipelines.yml", ".circleci/config.yml",
		"Bitbucket-Pipelines.yml", ".github/workflows/Release.YML", "other/.GitHub/Workflows/ci.yml",
		".github/actions/fake/action.yml", "Action.YAML",
	}
	iac := map[string]string{
		"infra/main.tf": "", "infra/MAIN.TF.JSON": "", "chart/Chart.yaml": "", "k/kustomization.yaml": "",
		"k/deploy.yaml":         "apiVersion: apps/v1\nkind: Deployment\n",
		"k/svc.json":            `{"apiVersion": "v1", "kind": "Service"}`,
		"cfn/stack.yml":         "AWSTemplateFormatVersion: '2010-09-09'\n",
		"cfn/b.yaml":            "Resources:\n  B:\n    Type: AWS::S3::Bucket\n",
		"tpl/Dockerfile.j2":     "",
		"docs/k8s-example.yml":  "apiVersion: v1\nkind: Pod\n",
		"docker-compose.yml":    "",
		"x/compose.prod.yaml":   "",
		"x/mydockerfile":        "",
		"x/Dockerfiles.backup1": "",
	}
	t.Run("counted per kind", func(t *testing.T) {
		root := t.TempDir()
		for _, p := range ci {
			write(t, root, p, "")
		}
		for p, c := range iac {
			write(t, root, p, c)
		}
		write(t, root, "Dockerfile", cleanDockerfile)
		write(t, root, ".github/workflows/ci.yml", cleanWorkflow)
		write(t, root, "plain.yaml", "fake: value\n")
		write(t, root, "package.json", `{"name": "fake"}`)
		if _, sum := scanOK(t, NewIaC(Config{}), root); sum != (Summary{Files: 1, Unsupported: len(iac)}) {
			t.Errorf("iac summary %+v, want 1 file and %d unsupported", sum, len(iac))
		}
		if _, sum := scanOK(t, NewWorkflow(Config{}), root); sum != (Summary{Files: 1, Unsupported: len(ci)}) {
			t.Errorf("workflow summary %+v, want 1 file and %d unsupported", sum, len(ci))
		}
	})
	t.Run("only CI files of other systems", func(t *testing.T) {
		root := t.TempDir()
		write(t, root, "Jenkinsfile", "")
		write(t, root, "Dockerfile", cleanDockerfile)
		if _, _, err := NewWorkflow(Config{}).Scan(context.Background(), root); err != errUnsupported {
			t.Errorf("workflow = %v, want errUnsupported", err)
		}
		if _, sum := scanOK(t, NewIaC(Config{}), root); sum != (Summary{Files: 1}) {
			t.Errorf("iac = %+v", sum)
		}
	})
	t.Run("only a Dockerfile of another name", func(t *testing.T) {
		root := t.TempDir()
		write(t, root, "build/prod.dockerfile.tmpl", "")
		if _, _, err := NewIaC(Config{}).Scan(context.Background(), root); err != errUnsupported {
			t.Errorf("= %v, want errUnsupported", err)
		}
	})
	t.Run("nothing at all says so", func(t *testing.T) {
		root := t.TempDir()
		for _, e := range []*Engine{NewIaC(Config{}), NewWorkflow(Config{})} {
			fs, sum := scanOK(t, e, root)
			if len(fs) != 0 || sum != (Summary{NotFound: 1}) {
				t.Errorf("%s = %v %+v, want not_found 1", e.name, fs, sum)
			}
		}
	})
}

// Large files and links are counted and not read; with nothing else read
// the engine fails.
func TestLimitsAndLinks(t *testing.T) {
	root := t.TempDir()
	write(t, root, "Dockerfile", cleanDockerfile+strings.Repeat("# pad\n", 100))
	write(t, root, ".github/workflows/ci.yml", cleanWorkflow)
	if _, _, err := NewIaC(Config{MaxFileSize: 200}).Scan(context.Background(), root); err != errSkipped {
		t.Errorf("too large = %v, want errSkipped", err)
	}
	small := NewWorkflow(Config{MaxFileSize: 200})
	if _, sum := scanOK(t, small, root); sum.Files != 1 {
		t.Errorf("workflow = %+v", sum)
	}
	// A workflow over the cap is counted, and alone it fails the kind.
	write(t, root, ".github/workflows/big.yml", cleanWorkflow+strings.Repeat("# pad\n", 100))
	if _, sum := scanOK(t, small, root); sum != (Summary{Files: 1, TooLarge: 1}) {
		t.Errorf("a large workflow beside a read one = %+v", sum)
	}
	if err := os.Remove(filepath.Join(root, ".github", "workflows", "ci.yml")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := small.Scan(context.Background(), root); err != errSkipped {
		t.Errorf("only a large workflow = %v, want errSkipped", err)
	}

	root = t.TempDir()
	target := filepath.Join(t.TempDir(), "outside")
	write(t, filepath.Dir(target), "outside", "FROM fake/base\n")
	if err := os.MkdirAll(filepath.Join(root, ".github", "workflows"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(root, "Dockerfile")); err != nil {
		t.Skip("no symbolic links here")
	}
	if err := os.Symlink(target, filepath.Join(root, ".github", "workflows", "ci.yml")); err != nil {
		t.Fatal(err)
	}
	for _, e := range []*Engine{NewIaC(Config{}), NewWorkflow(Config{})} {
		if _, _, err := e.Scan(context.Background(), root); err != errSkipped {
			t.Errorf("%s with only a link = %v, want errSkipped", e.name, err)
		}
	}
	write(t, root, "svc/Dockerfile", cleanDockerfile)
	if _, sum := scanOK(t, NewIaC(Config{}), root); sum != (Summary{Files: 1, NotRegular: 1}) {
		t.Errorf("a link beside a read file = %+v", sum)
	}
	// A scan root that is a link is refused.
	link := filepath.Join(t.TempDir(), "root")
	if err := os.Symlink(root, link); err != nil {
		t.Fatal(err)
	}
	if _, _, err := NewIaC(Config{}).Scan(context.Background(), link); err != errRoot {
		t.Errorf("a linked root = %v, want errRoot", err)
	}
}

// A supported file that does not parse fails the engine, and the error
// names no path and no content.
func TestParseErrorFailsWithFixedText(t *testing.T) {
	root := t.TempDir()
	write(t, root, "fake-secret-dir/Dockerfile", "FROM a:1\nFAKE-INSTRUCTION fake-content\n")
	_, _, err := NewIaC(Config{}).Scan(context.Background(), root)
	if err != errDockerfile {
		t.Fatalf("= %v, want errDockerfile", err)
	}
	if strings.Contains(err.Error(), "fake") {
		t.Errorf("the error echoes the input: %v", err)
	}
}

func TestBadConfigAndCancel(t *testing.T) {
	root := t.TempDir()
	write(t, root, "Dockerfile", cleanDockerfile)
	if _, _, err := NewIaC(Config{MaxFileSize: -1}).Scan(context.Background(), root); err == nil {
		t.Error("a negative size limit scanned")
	}
	if _, _, err := (&Engine{}).Scan(context.Background(), root); err == nil {
		t.Error("an engine not made by a constructor scanned")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if fs, _, err := NewIaC(Config{}).Scan(ctx, root); err == nil || fs != nil {
		t.Errorf("a canceled scan = %v, %v", fs, err)
	}
	if _, _, err := NewIaC(Config{}).Scan(context.Background(), filepath.Join(root, "Dockerfile")); err != errRoot {
		t.Errorf("a file as root = %v", err)
	}
}

// Through the runner: each kind ends ok with its own counts, and a parse
// error of one kind fails only that kind.
func TestThroughTheRunner(t *testing.T) {
	root := t.TempDir()
	write(t, root, "Dockerfile", "FROM fake/base\n")
	write(t, root, ".github/workflows/ci.yml", wf("push", "      - uses: fake-org/fake-action@v1\n"))
	write(t, root, "infra/main.tf", "")
	kinds := []finding.Kind{finding.KindIaC, finding.KindWorkflow}
	run := func() map[finding.Kind]engine.KindReport {
		t.Helper()
		r, err := engine.New(2, NewIaC(Config{}), NewWorkflow(Config{}))
		if err != nil {
			t.Fatal(err)
		}
		rep, err := r.Run(context.Background(), engine.Options{Root: root, Only: kinds, Offline: true})
		if err != nil {
			t.Fatal(err)
		}
		out := map[finding.Kind]engine.KindReport{}
		for _, k := range rep.Kinds {
			out[k.Kind] = k
		}
		if len(rep.Findings) != 3 && out[finding.KindIaC].Status == engine.StatusOK {
			t.Errorf("%d findings, want 3", len(rep.Findings))
		}
		return out
	}
	got := run()
	if k := got[finding.KindIaC]; k.Status != engine.StatusOK || !maps.Equal(k.Counts, map[engine.Count]int{engine.CountFiles: 1, engine.CountUnsupported: 1}) {
		t.Errorf("iac = %s %q %v", k.Status, k.Reason, k.Counts)
	}
	if k := got[finding.KindWorkflow]; k.Status != engine.StatusOK || !maps.Equal(k.Counts, map[engine.Count]int{engine.CountFiles: 1}) {
		t.Errorf("workflow = %s %q %v", k.Status, k.Reason, k.Counts)
	}
	write(t, root, "Dockerfile", "FROM a:1\nFAKE x\n")
	got = run()
	if got[finding.KindIaC].Status != engine.StatusFailed || got[finding.KindWorkflow].Status != engine.StatusOK {
		t.Errorf("after a Dockerfile parse error: iac %s, workflow %s; want failed and ok",
			got[finding.KindIaC].Status, got[finding.KindWorkflow].Status)
	}
}
