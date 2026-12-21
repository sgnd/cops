package secret

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/cops/internal/finding"
)

// gitIn runs git to make a repository for a test; the engine never does.
func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, "GIT_") {
			cmd.Env = append(cmd.Env, e)
		}
	}
	cmd.Env = append(cmd.Env, "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@example.invalid", "GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@example.invalid")
	b, err := cmd.Output()
	if err != nil {
		t.Fatalf("git %v: %v", args, err)
	}
	return strings.TrimSpace(string(b))
}

// commitAll puts files in place ("" takes one away) and commits.
func commitAll(t *testing.T, dir string, files map[string]string) string {
	t.Helper()
	for name, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if content == "" {
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	gitIn(t, dir, "add", "-A")
	gitIn(t, dir, "commit", "-q", "-m", "x")
	return gitIn(t, dir, "rev-parse", "HEAD")
}

// places lists each place as rule@file:line@commit, the commit by its name
// in the test.
func places(fs []finding.Finding, names map[string]string) []string {
	var out []string
	for _, f := range fs {
		for _, l := range f.Locations {
			one := f
			one.Locations = []finding.Location{l}
			out = append(out, where([]finding.Finding{one})[0]+"@"+names[l.Commit])
		}
	}
	slices.Sort(out)
	return out
}

func TestHistory(t *testing.T) {
	dir := t.TempDir()
	gitIn(t, dir, "init", "-q")
	names := map[string]string{"": "now"}
	names[commitAll(t, dir, map[string]string{"gone.txt": "\n" + tok("0001") + "\n", "kept.txt": tok("0002") + "\n"})] = "one"
	// The value stays, on another line: one place in the history is enough.
	names[commitAll(t, dir, map[string]string{"kept.txt": "\n\n" + tok("0002") + "\n", "big.bin": "\x00" + strings.Repeat("x", 300)})] = "two"
	names[commitAll(t, dir, map[string]string{"gone.txt": "", "big.bin": "", "big.txt": strings.Repeat("x", 300)})] = "three"
	names[commitAll(t, dir, map[string]string{"big.txt": "", "utf16.txt": "\xff\xfea\x00", "bad.js": "x = 1;\x00 y = 2;\n"})] = "four"
	names[commitAll(t, dir, map[string]string{"utf16.txt": "", "bad.js": "", "gone.txt": tok("0003") + "\n"})] = "five"
	names[commitAll(t, dir, map[string]string{"gone.txt": "clean\n"})] = "six"

	cfg := Config{Rules: []byte(testRules), MaxFileSize: 200}
	fs, sum := scan(t, cfg, dir)
	if got := places(fs, names); !slices.Equal(got, []string{"test-token@kept.txt:3@now"}) || sum.Commits != 0 || sum.Versions != 0 {
		t.Errorf("without History: %v %+v", got, sum)
	}
	cfg.History = true
	fs, sum = scan(t, cfg, dir)
	want := []string{"test-token@gone.txt:1@five", "test-token@gone.txt:2@one", "test-token@kept.txt:1@one", "test-token@kept.txt:3@now"}
	if got := places(fs, names); !slices.Equal(got, want) || len(fs) != 3 {
		t.Errorf("found %v in %d findings, want %v in 3", got, len(fs), want)
	}
	if want := (Summary{Files: 2, Commits: 6, Versions: 6, Binary: 1, TooLarge: 1, Unreadable: 1}); sum != want {
		t.Errorf("summary %+v, want %+v", sum, want)
	}
}

// A node_modules folder someone committed is passed over in the history
// only at a commit where a package.json or a lockfile stands beside it, as
// in the folder, and a folder seen in both counts once.
func TestHistoryPassesOverNodeModules(t *testing.T) {
	dir := t.TempDir()
	gitIn(t, dir, "init", "-q")
	commitAll(t, dir, map[string]string{
		"package.json":                       `{"name": "app"}`,
		"node_modules/a/x.js":                tok("0001") + "\n",
		"lib/node_modules/b/y.js":            tok("0002") + "\n",
		"node_modules_old/z.js":              tok("0003") + "\n",
		"node_modules/a/node_modules/c/w.js": tok("0004") + "\n",
	})
	fs, sum := scan(t, Config{Rules: []byte(testRules), History: true}, dir)
	// Each finding at its place in the folder and in the commit.
	want := []string{"test-token@lib/node_modules/b/y.js:1", "test-token@lib/node_modules/b/y.js:1", "test-token@node_modules_old/z.js:1", "test-token@node_modules_old/z.js:1"}
	if got := where(fs); len(fs) != 2 || !slices.Equal(got, want) {
		t.Errorf("found %v, want %v", got, want)
	}
	if sum.Installed != 1 || sum.Versions != 3 || sum.Files != 3 {
		t.Errorf("summary %+v, want 1 installed, 3 versions, 3 files", sum)
	}
}

// What decides is the commit: a node_modules folder is read at a commit
// with no package.json and no lockfile beside it, before one was added or
// after it was taken out, though the same folder is passed over at
// another commit.
func TestHistoryReadsNodeModulesAtItsCommit(t *testing.T) {
	file := map[string]string{"node_modules/a/x.js": tok("0001") + "\n"}
	t.Run("manifest added later", func(t *testing.T) {
		dir := t.TempDir()
		gitIn(t, dir, "init", "-q")
		names := map[string]string{"": "now"}
		names[commitAll(t, dir, file)] = "one"
		names[commitAll(t, dir, map[string]string{"package.json": `{"name": "app"}`})] = "two"
		fs, sum := scan(t, Config{Rules: []byte(testRules), History: true}, dir)
		if got := places(fs, names); !slices.Equal(got, []string{"test-token@node_modules/a/x.js:1@one"}) || sum.Installed != 1 {
			t.Errorf("found %v, installed %d", got, sum.Installed)
		}
	})
	t.Run("lockfile taken out", func(t *testing.T) {
		dir := t.TempDir()
		gitIn(t, dir, "init", "-q")
		names := map[string]string{"": "now"}
		names[commitAll(t, dir, map[string]string{"yarn.lock": "# yarn lockfile v1\n", "node_modules/a/x.js": file["node_modules/a/x.js"]})] = "one"
		names[commitAll(t, dir, map[string]string{"yarn.lock": ""})] = "two"
		fs, sum := scan(t, Config{Rules: []byte(testRules), History: true}, dir)
		want := []string{"test-token@node_modules/a/x.js:1@now", "test-token@node_modules/a/x.js:1@two"}
		if got := places(fs, names); !slices.Equal(got, want) || sum.Installed != 1 {
			t.Errorf("found %v, installed %d; want %v and 1", got, sum.Installed, want)
		}
	})
}

// Allowlists and the ignore file can name a commit.
func TestHistoryLetsThroughByCommit(t *testing.T) {
	dir := t.TempDir()
	gitIn(t, dir, "init", "-q")
	one := commitAll(t, dir, map[string]string{"a.txt": tok("0001") + "\n"})
	two := commitAll(t, dir, map[string]string{"a.txt": tok("0002") + "\n"})
	commitAll(t, dir, map[string]string{"a.txt": "clean\n"})
	names := map[string]string{"": "now", one: "one", two: "two"}
	if err := os.WriteFile(filepath.Join(dir, "b.txt"), []byte(tok("0003")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := Config{Rules: []byte(testRules + "[[rules.allowlists]]\ncommits = ['', '" + strings.ToUpper(one) + "']\n"), History: true}
	fs, sum := scan(t, cfg, dir)
	if got := places(fs, names); !slices.Equal(got, []string{"test-token@a.txt:1@two", "test-token@b.txt:1@now"}) || sum.Allowed != 1 {
		t.Errorf("allowlist: %v %+v", got, sum)
	}

	cfg = Config{Rules: []byte(testRules), History: true, UseIgnoreFile: true}
	if err := os.WriteFile(filepath.Join(dir, ignoreFile), []byte(two+":a.txt:test-token:1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fs, sum = scan(t, cfg, dir)
	if got := places(fs, names); !slices.Equal(got, []string{"test-token@a.txt:1@one", "test-token@b.txt:1@now"}) || sum.Ignored != 1 || sum.IgnoreOther != 0 {
		t.Errorf("ignore file: %v %+v", got, sum)
	}
}

func TestHistoryWithoutARepositoryFails(t *testing.T) {
	if _, _, err := New(Config{History: true}).Scan(context.Background(), t.TempDir()); err == nil {
		t.Error("no error: the history was not read")
	}
}

// Values the history has shown already do not use up the cap in front of a
// new one.
func TestKnownValuesDoNotUseUpTheCap(t *testing.T) {
	dir := t.TempDir()
	gitIn(t, dir, "init", "-q")
	one := commitAll(t, dir, map[string]string{"a.txt": tok("0001") + "\n" + tok("0002") + "\n"})
	two := commitAll(t, dir, map[string]string{"a.txt": tok("0001") + "\n" + tok("0002") + "\n" + tok("0003") + "\n"})
	commitAll(t, dir, map[string]string{"a.txt": "clean\n"})
	fs, sum := scan(t, Config{Rules: []byte(testRules), History: true, MaxPerRule: 2}, dir)
	want := []string{"test-token@a.txt:1@one", "test-token@a.txt:2@one", "test-token@a.txt:3@two"}
	if got := places(fs, map[string]string{one: "one", two: "two"}); !slices.Equal(got, want) || sum.Capped != 0 {
		t.Errorf("found %v, %d capped", got, sum.Capped)
	}
}
