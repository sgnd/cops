package dependency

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

	"github.com/sgnd/cops/internal/engine"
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

// sparse makes a file of size bytes at root/rel without writing them.
func sparse(t *testing.T, root, rel string, size int64) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := f.Truncate(size); err != nil {
		t.Fatal(err)
	}
}

const (
	advNPM = `{"id": "GHSA-fake-fake-aaaa", "aliases": ["CVE-2099-0001"],
	  "summary": "Fake flaw in fake-a",
	  "database_specific": {"severity": "HIGH"},
	  "affected": [{"package": {"ecosystem": "npm", "name": "fake-a"},
	    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.2.4"}]}]}]}`
	advGo = `{"id": "GO-2099-0001", "aliases": ["CVE-2099-0002", "GHSA-fake-fake-bbbb"],
	  "summary": "Fake flaw in a fake module",
	  "affected": [{"package": {"ecosystem": "Go", "name": "example.invalid/fake/mod"},
	    "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.5.0"}, {"introduced": "2.0.0"}, {"fixed": "2.0.1"}]}]}]}`
	advOther = `{"id": "GHSA-fake-fake-cccc",
	  "affected": [{"package": {"ecosystem": "npm", "name": "fake-a"}, "versions": ["9.9.9"]},
	               {"package": {"ecosystem": "PyPI", "name": "fake-a"}, "versions": ["1.2.3"]}]}`
	lockWeb = `{"lockfileVersion": 3, "packages": {
	  "": {"name": "fake-web"},
	  "node_modules/fake-a": {"version": "1.2.3"},
	  "node_modules/fake-b/node_modules/fake-a": {"version": "1.2.3"},
	  "node_modules/fake-b": {"version": "1.0.0"}}}`
	modApp = "module example.invalid/fake/app\n\ngo 1.22\n\nrequire example.invalid/fake/mod v1.4.0\n"
)

// fixture is a scan root and a pack, laid out for the tests.
func fixture(t *testing.T) (root, pack string) {
	t.Helper()
	root, pack = t.TempDir(), t.TempDir()
	write(t, pack, "npm/GHSA-fake-fake-aaaa.json", advNPM)
	write(t, pack, "go/GO-2099-0001.json", advGo)
	write(t, pack, "GHSA-fake-fake-cccc.json", advOther)
	write(t, pack, "README.md", "not an advisory")
	write(t, root, "web/package-lock.json", lockWeb)
	write(t, root, "go.mod", modApp)
	// Not read: installed packages and the root's .git folder.
	write(t, root, "web/node_modules/fake-a/package-lock.json", `not json`)
	write(t, root, ".git/go.mod", `not a go.mod (`)
	return root, pack
}

func scan(t *testing.T, e *Engine, root string) ([]finding.Finding, Summary) {
	t.Helper()
	fs, sum, err := e.Scan(context.Background(), root)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	return fs, sum
}

func TestScanFindsCoveredPackages(t *testing.T) {
	root, pack := fixture(t)
	e := New(Config{Pack: pack})
	fs, sum := scan(t, e, root)
	if len(fs) != 2 {
		t.Fatalf("%d findings, want 2: %v", len(fs), fs)
	}
	byRule := map[string]finding.Finding{}
	for _, f := range fs {
		if err := f.Validate(); err != nil {
			t.Errorf("finding not valid: %v", err)
		}
		byRule[f.Rule] = f
	}
	n := byRule["GHSA-fake-fake-aaaa"]
	if n.Kind != finding.KindDependency || n.CVE != "CVE-2099-0001" || n.Severity != finding.SeverityHigh ||
		n.Title != "Fake flaw in fake-a" || n.Fix != "upgrade to 1.2.4 or later" ||
		!slices.Equal(n.Engines, []string{Name}) || n.Status != finding.StatusNew {
		t.Errorf("npm finding = %v", n)
	}
	if want := []finding.Location{{File: "web/package-lock.json", Package: "fake-a", Version: "1.2.3"}}; !slices.Equal(n.Locations, want) {
		t.Errorf("npm locations = %v, want one, the package once", n.Locations)
	}
	wantID, _ := finding.ID(finding.KindDependency, "GHSA-fake-fake-aaaa", "web/package-lock.json", "npm\x00fake-a\x001.2.3\x00GHSA-fake-fake-aaaa")
	if n.ID != wantID {
		t.Errorf("npm id = %s, want %s", n.ID, wantID)
	}
	g := byRule["GO-2099-0001"]
	if g.CVE != "CVE-2099-0002" || g.Severity != finding.SeverityUnrated || g.Fix != "upgrade to v1.5.0 or later" ||
		!slices.Equal(g.Locations, []finding.Location{{File: "go.mod", Package: "example.invalid/fake/mod", Version: "v1.4.0"}}) {
		t.Errorf("go finding = %v", g)
	}
	want := Summary{Files: 2, Packages: 3, Advisories: 3, GoUnknown: 1}
	if sum != want {
		t.Errorf("summary = %+v, want %+v", sum, want)
	}
	// The same input gives the same output.
	again, _ := scan(t, e, root)
	a, _ := json.Marshal(fs)
	b, _ := json.Marshal(again)
	if string(a) != string(b) {
		t.Error("two scans of the same input differ")
	}
}

func TestNotCoveredGivesNoFinding(t *testing.T) {
	root, pack := t.TempDir(), t.TempDir()
	write(t, pack, "a.json", advNPM)
	write(t, pack, "b.json", advGo)
	write(t, root, "package-lock.json", `{"lockfileVersion": 3, "packages": {"node_modules/fake-a": {"version": "1.2.4"}}}`)
	write(t, root, "go.mod", "go 1.22\nrequire example.invalid/fake/mod v2.0.1+incompatible\n")
	if fs, _ := scan(t, New(Config{Pack: pack}), root); len(fs) != 0 {
		t.Errorf("findings for fixed versions: %v", fs)
	}
}

// A lockfile that does not parse fails the engine, with fixed text that
// holds nothing of the file.
func TestBadLockfileFailsTheEngine(t *testing.T) {
	for name, c := range map[string]struct{ file, content string }{
		"npm not json":        {"package-lock.json", `{"lockfileVersion": 3, "packages": {"node_modules/fake-hostile-name": `},
		"npm path-like name":  {"package-lock.json", `{"lockfileVersion": 3, "packages": {"node_modules/../../fake-hostile-name": {"version": "1.0.0"}}}`},
		"npm control in name": {"package-lock.json", `{"lockfileVersion": 3, "packages": {"node_modules/fake-hostile-name\u001b]0;x\u0007": {"version": "1.0.0"}}}`},
		"go bad require":      {"go.mod", "require fake-hostile-name\x1b[31m v1.0.0\n"},
		"go block not closed": {"go.mod", "require (\nfake-hostile-name v1.0.0\n"},
		"shrinkwrap not json": {"npm-shrinkwrap.json", `fake-hostile-name`},
		"go.sum bad, old go":  {"go.mod", "go 1.16\n"},
	} {
		t.Run(name, func(t *testing.T) {
			root, pack := fixture(t)
			write(t, root, "sub/"+c.file, c.content)
			if name == "go.sum bad, old go" {
				write(t, root, "sub/go.sum", "fake-hostile-name v1.0.0\n")
			}
			fs, _, err := New(Config{Pack: pack}).Scan(context.Background(), root)
			if err == nil || fs != nil {
				t.Fatalf("Scan = %d findings, %v; want an error", len(fs), err)
			}
			if strings.Contains(err.Error(), "hostile") || strings.Contains(err.Error(), "sub") {
				t.Errorf("the error echoes input: %q", err)
			}
		})
	}
}

func TestPackProblems(t *testing.T) {
	root, _ := fixture(t)
	empty := t.TempDir()
	bad := t.TempDir()
	write(t, bad, "a.json", `{"id": "GHSA-fake hostile"}`)
	write(t, bad, "b.json", `not json`)
	file := filepath.Join(t.TempDir(), "pack.json")
	write(t, filepath.Dir(file), "pack.json", advNPM)
	for name, c := range map[string]struct {
		pack string
		want error
	}{
		"no pack":         {"", errNoPack},
		"missing folder":  {filepath.Join(empty, "missing"), errPackRoot},
		"a file":          {file, errPackRoot},
		"empty folder":    {empty, errPackNone},
		"only unreadable": {bad, errPackNone},
	} {
		t.Run(name, func(t *testing.T) {
			fs, _, err := New(Config{Pack: c.pack}).Scan(context.Background(), root)
			if err != c.want || fs != nil {
				t.Errorf("Scan = %v, %v; want %v", fs, err, c.want)
			}
		})
	}
}

func TestUnreadableAdvisoriesAreCounted(t *testing.T) {
	root, pack := fixture(t)
	write(t, pack, "bad/not-json.json", `{"id": `)
	// About a package in a lockfile, so it counts; its other entry is used.
	write(t, pack, "bad/bad-event.json", strings.ReplaceAll(adv("GHSA-fake-fake-dddd", `"versions": ["1.0.0"], "ranges": [{"type": "SEMVER", "events": [{"introduced": "x"}]}]`), "fake-pkg", "fake-b"))
	// About a package nobody here uses, so it does not.
	write(t, pack, "bad/not-used.json", adv("GHSA-fake-fake-eeee", `"versions": ["x"]`))
	sparse(t, pack, "bad/huge.json", 100<<20)
	if err := os.Symlink(filepath.Join(pack, "npm", "GHSA-fake-fake-aaaa.json"), filepath.Join(pack, "bad", "link.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(pack, "linked-folder")); err != nil {
		t.Fatal(err)
	}
	fs, sum := scan(t, New(Config{Pack: pack}), root)
	if sum.Unreadable != 3 || sum.NotRegular != 2 || sum.Advisories != 5 || len(fs) != 3 {
		t.Errorf("summary %+v, %d findings; want 3 unreadable, 2 not regular, 5 advisories, 3 findings", sum, len(fs))
	}
}

func TestLockfileLimitsAndLinks(t *testing.T) {
	root, pack := fixture(t)
	sparse(t, root, "big/package-lock.json", 100<<20)
	write(t, root, "linked-lock/keep", "")
	if err := os.Symlink(filepath.Join(root, "web", "package-lock.json"), filepath.Join(root, "linked-lock", "package-lock.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "web"), filepath.Join(root, "linked-folder")); err != nil {
		t.Fatal(err)
	}
	fs, sum := scan(t, New(Config{Pack: pack}), root)
	if sum.TooLarge != 1 || sum.NotRegular != 1 || sum.Files != 2 || len(fs) != 2 {
		t.Errorf("summary %+v, %d findings", sum, len(fs))
	}
	// A small limit skips the real lockfiles too: nothing was read, so
	// the engine fails.
	if _, _, err := New(Config{Pack: pack, MaxLockfileSize: 10}).Scan(context.Background(), root); err != errSkipped {
		t.Errorf("every lockfile skipped = %v, want %v", err, errSkipped)
	}
	// A scan root that is a link is refused.
	link := filepath.Join(t.TempDir(), "root")
	if err := os.Symlink(root, link); err != nil {
		t.Fatal(err)
	}
	if _, _, err := New(Config{Pack: pack}).Scan(context.Background(), link); err != errRoot {
		t.Errorf("a linked root = %v, want %v", err, errRoot)
	}
}

func TestBadConfigFailsEveryRun(t *testing.T) {
	root, pack := fixture(t)
	for _, cfg := range []Config{{Pack: pack, MaxLockfileSize: -1}, {Pack: pack, MaxAdvisorySize: -1}} {
		if _, _, err := New(cfg).Scan(context.Background(), root); err == nil {
			t.Errorf("config %+v ran", cfg)
		}
	}
}

func TestCanceledScanFails(t *testing.T) {
	root, pack := fixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if fs, _, err := New(Config{Pack: pack}).Scan(ctx, root); err == nil || fs != nil {
		t.Errorf("a canceled scan = %v, %v", fs, err)
	}
}

// Through the runner: the findings are valid for the engine, the counts
// are in the list, and a missing pack is skipped only offline.
func TestThroughTheRunner(t *testing.T) {
	root, pack := fixture(t)
	runOnce := func(e *Engine, offline bool) engine.KindReport {
		t.Helper()
		r, err := engine.New(1, e)
		if err != nil {
			t.Fatal(err)
		}
		rep, err := r.Run(context.Background(), engine.Options{Root: root, Only: []finding.Kind{finding.KindDependency}, Offline: offline})
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range rep.Kinds {
			if k.Kind == finding.KindDependency {
				return k
			}
		}
		t.Fatal("no dependency kind in the report")
		return engine.KindReport{}
	}
	kr := runOnce(New(Config{Pack: pack}), true)
	want := map[engine.Count]int{engine.CountFiles: 2, engine.CountPackages: 3, engine.CountAdvisories: 3, engine.CountGoUnknown: 1}
	if kr.Status != engine.StatusOK || !maps.Equal(kr.Counts, want) {
		t.Errorf("with a pack = %s %q %v", kr.Status, kr.Reason, kr.Counts)
	}
	if kr := runOnce(New(Config{}), true); kr.Status != engine.StatusSkipped || kr.Reason != engine.ReasonOffline {
		t.Errorf("no pack, offline = %s %q; want skipped", kr.Status, kr.Reason)
	}
	if kr := runOnce(New(Config{}), false); kr.Status != engine.StatusFailed {
		t.Errorf("no pack, online = %s %q; want failed", kr.Status, kr.Reason)
	}
	if kr := runOnce(New(Config{Pack: filepath.Join(pack, "missing")}), true); kr.Status != engine.StatusFailed {
		t.Errorf("a missing pack folder, offline = %s %q; want failed", kr.Status, kr.Reason)
	}
}

// A run that fails says why, and names the file that is the cause.
func TestRunNamesTheCause(t *testing.T) {
	_, pack := fixture(t)
	npmOnly, damaged := t.TempDir(), t.TempDir()
	write(t, npmOnly, "a.json", advNPM)
	write(t, damaged, "a.zip", "not a zip file")
	kev := filepath.Join(t.TempDir(), "kev.json")
	for _, tt := range []struct {
		name   string
		files  map[string]string
		cfg    Config
		reason engine.Reason
		file   string
	}{
		{"a broken lockfile", map[string]string{"go.mod": modApp, "web/package-lock.json": "{"}, Config{Pack: pack}, engine.ReasonLockfile, "web/package-lock.json"},
		{"a broken pom", map[string]string{"app/pom.xml": "<project>"}, Config{Pack: pack}, engine.ReasonLockfile, "app/pom.xml"},
		{"a broken go.sum", map[string]string{"sub/go.mod": "go 1.16\n", "sub/go.sum": "x\n"}, Config{Pack: pack}, engine.ReasonLockfile, "sub/go.sum"},
		{"a lockfile that is not read yet", map[string]string{"py/poetry.lock": ""}, Config{Pack: pack}, engine.ReasonNoLockfile, "py/poetry.lock"},
		{"a manifest with no lockfile", map[string]string{"web/package.json": "{}"}, Config{Pack: pack}, engine.ReasonNoLockfile, "web/package.json"},
		{"a lockfile over the limit", map[string]string{"go.mod": modApp}, Config{Pack: pack, MaxLockfileSize: 10}, engine.ReasonLeftOut, "go.mod"},
		{"no advisory folder", map[string]string{"go.mod": modApp}, Config{Pack: filepath.Join(pack, "missing")}, engine.ReasonDataFolder, ""},
		{"a damaged data file", map[string]string{"go.mod": modApp}, Config{Pack: damaged}, engine.ReasonDataDamaged, ""},
		{"no list of exploited vulnerabilities", map[string]string{"go.mod": modApp}, Config{Pack: pack, KEV: kev}, engine.ReasonDataDamaged, ""},
		{"an empty advisory folder", map[string]string{"go.mod": modApp}, Config{Pack: t.TempDir()}, engine.ReasonDataEmpty, ""},
		{"no data for the package manager", map[string]string{"sub/go.mod": modApp}, Config{Pack: npmOnly}, engine.ReasonDataOther, "sub/go.mod"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			for f, content := range tt.files {
				write(t, root, f, content)
			}
			_, err := New(tt.cfg).Run(context.Background(), engine.Target{Root: root})
			var f *engine.Failure
			if !errors.As(err, &f) || f.Reason != tt.reason || f.File != tt.file {
				t.Errorf("Run = %+v, want %q about %q", f, tt.reason, tt.file)
			}
		})
	}
}

// A link in place of the advisory folder is refused, and the reason says so.
func TestALinkedPackIsNamedAsALink(t *testing.T) {
	root, pack := fixture(t)
	link := filepath.Join(t.TempDir(), "osv")
	if err := os.Symlink(pack, link); err != nil {
		t.Fatal(err)
	}
	_, err := New(Config{Pack: link}).Run(context.Background(), engine.Target{Root: root})
	var f *engine.Failure
	if !errors.As(err, &f) || f.Reason != engine.ReasonDataLink {
		t.Errorf("Run = %v, want the reason %q", err, engine.ReasonDataLink)
	}
}

// A folder the walk cannot open stops the scan and is named.
func TestAFolderThatCannotBeReadIsNamed(t *testing.T) {
	root, pack := fixture(t)
	write(t, root, "locked/in/go.mod", modApp)
	dir := filepath.Join(root, "locked", "in")
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) }) // so the folder can be removed
	if _, err := os.ReadDir(dir); err == nil {
		t.Skip("a folder with no permissions can still be read here, as on Windows or as root")
	}
	_, err := New(Config{Pack: pack}).Run(context.Background(), engine.Target{Root: root})
	var f *engine.Failure
	if !errors.As(err, &f) || f.Reason != engine.ReasonFolder || f.File != "locked/in" {
		t.Errorf("Run = %+v, want %q about locked/in", f, engine.ReasonFolder)
	}
}

// Manifests and lockfiles cops cannot read yet, and a package.json with
// no lockfile in its folder or above, are counted, so a gate can tell
// them from clean.
func TestUnsupportedFilesAreCounted(t *testing.T) {
	root, pack := fixture(t)
	write(t, root, "web/package.json", `{}`)                  // its lockfile is beside it
	write(t, root, "web/packages/fake-ws/package.json", `{}`) // its lockfile is above it
	write(t, root, "other/yarn.lock", "")                     // +1
	write(t, root, "other/package.json", `{}`)                // yarn.lock is its lockfile
	write(t, root, "ruby/Gemfile.lock", "")                   // +1
	write(t, root, "py/setup.py", "")                         // +1
	write(t, root, "lone/package.json", `{}`)                 // +1: no lockfile
	write(t, root, "web/node_modules/fake-a/package.json", `{}`)
	fs, sum := scan(t, New(Config{Pack: pack}), root)
	if sum.Unsupported != 4 || len(fs) != 2 {
		t.Errorf("summary %+v, %d findings; want 4 unsupported, 2 findings", sum, len(fs))
	}
	res, err := New(Config{Pack: pack}).Run(context.Background(), engine.Target{Root: root})
	if err != nil || res.Counts[engine.CountUnsupported] != 4 {
		t.Errorf("run counts = %v, %v; want unsupported 4", res.Counts, err)
	}
}

// When nothing was read and such files exist, the engine fails: a gate
// cannot tell zero findings from clean.
func TestOnlyUnsupportedFails(t *testing.T) {
	_, pack := fixture(t)
	for name, files := range map[string][]string{
		"bun only":               {"bun.lock", "package.json"},
		"package.json only":      {"package.json"},
		"pnpm deep":              {"a/b/PNPM-lock.yaml"},
		"other ecosystems":       {"Cargo.toml", "poetry.lock", "Gemfile.lock", "build.gradle", "composer.json"},
		"cargo, in another case": {"cargo.lock"},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			for _, f := range files {
				write(t, root, f, "fake-hostile-name")
			}
			fs, _, err := New(Config{Pack: pack}).Scan(context.Background(), root)
			if err != errUnsupported || fs != nil {
				t.Errorf("Scan = %v, %v; want %v", fs, err, errUnsupported)
			}
		})
	}
	// A tree with nothing to check at all is not a failure.
	root := t.TempDir()
	write(t, root, "README.md", "fake")
	if fs, _ := scan(t, New(Config{Pack: pack}), root); len(fs) != 0 {
		t.Errorf("findings in an empty tree: %v", fs)
	}
}

// A pack with no advisory for the ecosystem of a lockfile that was read
// fails the engine: the match could not find anything there.
func TestPackWithoutTheEcosystemFails(t *testing.T) {
	root, _ := fixture(t)
	npmOnly := t.TempDir()
	write(t, npmOnly, "a.json", advNPM)
	if _, _, err := New(Config{Pack: npmOnly}).Scan(context.Background(), root); err != errPackEcosystem {
		t.Errorf("go.mod with an npm-only pack = %v, want %v", err, errPackEcosystem)
	}
	webOnly := t.TempDir()
	write(t, webOnly, "package-lock.json", lockWeb)
	if fs, sum := scan(t, New(Config{Pack: npmOnly}), webOnly); len(fs) != 1 || sum.Files != 1 {
		t.Errorf("npm lockfile with an npm-only pack: %d findings, %+v", len(fs), sum)
	}
}

// When every lockfile found was skipped (over the size limit, or a link)
// and none was read, the engine fails: zero findings would look clean.
func TestOnlySkippedLockfilesFail(t *testing.T) {
	_, pack := fixture(t)
	for name, setup := range map[string]func(t *testing.T, root string){
		"too large": func(t *testing.T, root string) { sparse(t, root, "package-lock.json", 100<<20) },
		"a link": func(t *testing.T, root string) {
			target := filepath.Join(t.TempDir(), "go.mod")
			write(t, filepath.Dir(target), "go.mod", modApp)
			if err := os.Symlink(target, filepath.Join(root, "go.mod")); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			setup(t, root)
			fs, _, err := New(Config{Pack: pack}).Scan(context.Background(), root)
			if err != errSkipped || fs != nil {
				t.Errorf("Scan = %v, %v; want %v", fs, err, errSkipped)
			}
		})
	}
}

// Before Go 1.17 a go.sum line the build does not use (a decoy, or one
// left after a downgrade) must not hide the version go.mod builds.
func TestGoSumDecoyDoesNotHideTheBuiltVersion(t *testing.T) {
	root, pack := t.TempDir(), t.TempDir()
	write(t, pack, "go.json", advGo)
	write(t, root, "go.mod", "module example.invalid/fake/app\ngo 1.16\nrequire example.invalid/fake/mod v1.2.0\n")
	write(t, root, "go.sum", "example.invalid/fake/mod v1.2.0 h1:fake=\nexample.invalid/fake/mod v9.9.9 h1:fake=\n")
	fs, _ := scan(t, New(Config{Pack: pack}), root)
	if len(fs) != 1 || fs[0].Locations[0].Version != "v1.2.0" {
		t.Errorf("findings = %v, want one for v1.2.0", fs)
	}
}

// Manifests and lockfiles the engine does not read are matched without
// case, and by pattern where a project names them freely.
func TestUnsupportedFileNames(t *testing.T) {
	names := []string{
		"bun.lock", "bun.lockb", "deno.lock",
		"Cargo.toml",
		"Pipfile", "Pipfile.lock", "poetry.lock", "pyproject.toml", "uv.lock", "pdm.lock", "setup.py", "setup.cfg",
		"Gemfile", "Gemfile.lock", "gems.rb", "gems.locked",
		"build.gradle", "build.gradle.kts", "gradle.lockfile",
		"app.csproj", "app.fsproj", "app.vbproj", "packages.config", "packages.lock.json", "paket.lock", "paket.dependencies",
		"mix.exs", "mix.lock", "pubspec.yaml", "pubspec.lock",
		"Package.swift", "Package.resolved", "Podfile", "Podfile.lock",
		"conanfile.txt", "conanfile.py", "conan.lock", "vcpkg.json",
		"go.work", "Gopkg.lock", "glide.lock", "Directory.Packages.props", "build.sbt", "deps.edn",
		"fake.gemspec", "environment.yml", "pnpm-lock.main.yaml",
	}
	for _, n := range names {
		for _, v := range []string{n, strings.ToUpper(n), strings.ToLower(n)} {
			if !unsupportedFile(filepath.FromSlash("sub/" + v)) {
				t.Errorf("%s is not counted as unsupported", v)
			}
		}
	}
	// Supported lockfiles in another case are not read, so they count.
	for _, n := range []string{"GO.MOD", "Package-Lock.json", "NPM-SHRINKWRAP.JSON", "Yarn.lock", "PNPM-LOCK.YAML", "POM.XML", "Composer.lock", "cargo.lock", "CARGO.LOCK", "Cargo.Lock"} {
		if !unsupportedFile(filepath.FromSlash("sub/" + n)) {
			t.Errorf("%s is not counted as unsupported", n)
		}
	}
	for _, n := range []string{"go.mod", "package-lock.json", "package.json", "Cargo.lock", "notes.txt", "requirements.md", "docs/readme.txt", "my-requirements.txt.bak"} {
		if unsupportedFile(filepath.FromSlash(n)) {
			t.Errorf("%s is counted as unsupported", n)
		}
	}
}

// Go itself is checked at the release go.mod names. All that covers it is one
// finding, which names the lowest release that is clear of everything.
func TestGoItselfIsOneFinding(t *testing.T) {
	entry := func(name string, pairs ...string) string {
		var evs []string
		for i := 0; i < len(pairs); i += 2 {
			evs = append(evs, `{"introduced": "`+pairs[i]+`"}, {"fixed": "`+pairs[i+1]+`"}`)
		}
		return `"affected": [{"package": {"ecosystem": "Go", "name": "` + name + `"}, "ranges": [{"type": "SEMVER", "events": [` + strings.Join(evs, ", ") + `]}]}]}`
	}
	pack := t.TempDir()
	write(t, pack, "a.json", `{"id": "GO-1", "aliases": ["CVE-2099-0001"], `+entry("stdlib", "0", "1.25.4", "1.26.0-0", "1.26.2"))
	write(t, pack, "b.json", `{"id": "GO-2", "aliases": ["CVE-2000-1111"], `+entry("toolchain", "0", "1.25.5", "1.26.0-0", "1.26.1"))
	write(t, pack, "c.json", `{"id": "GO-3", `+entry("stdlib", "1.25.0", "1.26.3"))
	write(t, pack, "d.json", `{"id": "GO-4", "aliases": ["CVE-2099-0004"], `+entry("stdlib", "1.27.0-0", "1.27.4"))
	write(t, pack, "e.json", `{"id": "GO-5", `+entry("stdlib", "1.28.0-0", "1.28.0-rc.2"))
	write(t, pack, "f.json", `{"id": "GO-6", "affected": [{"package": {"ecosystem": "Go", "name": "toolchain"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.29.0-0"}]}]}]}`)
	d := t.TempDir()
	write(t, d, "kev", kevList)
	write(t, d, "epss", gz(t, epssList))
	cfg := Config{Pack: pack, KEV: filepath.Join(d, "kev"), EPSS: filepath.Join(d, "epss")}
	ids := map[string]bool{}
	for _, c := range []struct {
		lines, version, known, clears, cve string
		kev                                bool
		epss                               float64
	}{
		// 1.25.4 and 1.25.5 fix two of the three, and 1.26.1 and 1.26.2 leave one.
		// 1.27.4 fixes one that 1.26.3 does not have.
		{"go 1.25.3\n", "1.25.3", "3 known vulnerabilities", "1.26.3", "CVE-2000-1111", true, 0.9},
		{"go 1.20\n", "1.20.0", "2 known vulnerabilities", "1.26.3", "CVE-2000-1111", true, 0.9},
		{"go 1.25\ntoolchain go1.26.2\n", "1.26.2", "1 known vulnerability, GO-3", "1.26.3", "", false, 0},
		{"go 1.27.0\n", "1.27.0", "1 known vulnerability, GO-4", "1.27.4", "CVE-2099-0004", false, 0},
		{"go 1.28rc1\n", "1.28.0-rc.1", "1 known vulnerability, GO-5", "1.28.0", "", false, 0},
		{"go 1.29.1\n", "1.29.1", "1 known vulnerability, GO-6", "", "", false, 0},
		{"go 1.26.3\n", "", "", "", "", false, 0},
		{"go 1.25\n", "", "", "", "", false, 0},
	} {
		root := t.TempDir()
		write(t, root, "go.mod", "module example.invalid/fake/app\n\n"+c.lines)
		fs, _ := scan(t, New(cfg), root)
		if c.version == "" {
			if len(fs) != 0 {
				t.Errorf("%q: %v, want no finding", c.lines, fs)
			}
			continue
		}
		if len(fs) != 1 {
			t.Errorf("%q: %d findings, want 1: %v", c.lines, len(fs), fs)
			continue
		}
		f := fs[0]
		if err := f.Validate(); err != nil || ids[f.ID] {
			t.Errorf("%q: not valid, or an ID of another: %v, %v", c.lines, f, err)
		}
		ids[f.ID] = true
		if f.Rule != RuleGoRelease || f.Confidence != finding.ConfidenceLow || f.Severity != finding.SeverityUnrated ||
			!slices.Equal(f.Locations, []finding.Location{{File: "go.mod", Package: "go", Version: c.version}}) ||
			!strings.HasSuffix(f.Title, " have "+c.known) ||
			f.Fix != goFixText(c.version, c.clears, 0) || f.CVE != c.cve || f.KEV != c.kev || f.EPSS != c.epss {
			t.Errorf("%q: %v; want %s, clear at %q, CVE %q, exploited %v, score %v", c.lines, f, c.known, c.clears, c.cve, c.kev, c.epss)
		}
	}
	// A newer release that is needed makes it another finding.
	root := t.TempDir()
	write(t, root, "go.mod", "module example.invalid/fake/app\n\ngo 1.25.3\n")
	write(t, pack, "c.json", `{"id": "GO-3", `+entry("stdlib", "1.25.0", "1.26.4"))
	if fs, _ := scan(t, New(cfg), root); len(fs) != 1 || ids[fs[0].ID] || !strings.Contains(fs[0].Fix, "go1.26.4") {
		t.Errorf("with a newer fix: %v, want another ID and the release 1.26.4", fs)
	}
}

// The fix names the toolchain line first, and says what each line does.
func TestGoFixText(t *testing.T) {
	got := goFixText("1.25.3", "1.26.3", 0)
	tool, line := strings.Index(got, "toolchain line of go.mod to go1.26.3"), strings.Index(got, "its go line to 1.26.3")
	if tool < 0 || line < tool || !strings.Contains(got, "every project that uses it") || !strings.Contains(got, "GOTOOLCHAIN=local") {
		t.Errorf("fix = %q", got)
	}
	if strings.Contains(got, "no fix yet") {
		t.Errorf("fix with nothing that stays = %q", got)
	}
	// Each says where the advisories can be read.
	for _, c := range []struct {
		clears string
		stay   int
		want   string
	}{
		{"", 0, "names no later Go release"}, {"1.26.3", 0, "go1.26.3"},
		{"1.26.3", 1, "1 advisory has no fix yet and covers"}, {"1.26.3", 2, "2 advisories have no fix yet and cover "},
	} {
		if got := goFixText("1.25.3", c.clears, c.stay); !strings.Contains(got, c.want) || !strings.Contains(got, "https://pkg.go.dev/vuln/") || !strings.Contains(got, "govulncheck") {
			t.Errorf("clear at %q, %d stay: %q, want %q and where to read", c.clears, c.stay, got, c.want)
		}
	}
}

// An advisory that no release fixes does not hide the release that clears the
// others. The finding says how many stay, and is another one when they change.
func TestGoReleaseBesideAnAdvisoryWithoutAFix(t *testing.T) {
	about := func(id, name, events string) string {
		return `{"id": "` + id + `", "affected": [{"package": {"ecosystem": "Go", "name": "` + name + `"}, "ranges": [{"type": "SEMVER", "events": [` + events + `]}]}]}`
	}
	const endless = `{"introduced": "0"}`
	root, pack := t.TempDir(), t.TempDir()
	write(t, root, "go.mod", "module example.invalid/fake/app\n\ngo 1.25.3\n")
	write(t, pack, "a.json", about("GO-1", "stdlib", `{"introduced": "0"}, {"fixed": "1.25.4"}`))
	write(t, pack, "b.json", about("GO-2", "toolchain", `{"introduced": "0"}, {"fixed": "1.25.5"}`))
	ids := map[string]string{}
	step := func(name, known, fix string) {
		t.Helper()
		fs, _ := scan(t, New(Config{Pack: pack}), root)
		if len(fs) != 1 || !strings.HasSuffix(fs[0].Title, known) || fs[0].Fix != fix {
			t.Fatalf("%s: %v; want %s and the fix %q", name, fs, known, fix)
		}
		if other, seen := ids[fs[0].ID]; seen {
			t.Errorf("%s: the same ID as %s", name, other)
		}
		ids[fs[0].ID] = name
	}
	step("all fixed", "2 known vulnerabilities", goFixText("1.25.3", "1.25.5", 0))
	write(t, pack, "c.json", about("GO-3", "stdlib", endless))
	step("one without a fix", "3 known vulnerabilities", goFixText("1.25.3", "1.25.5", 1))
	write(t, pack, "d.json", about("GO-4", "toolchain", endless))
	step("two without a fix", "4 known vulnerabilities", goFixText("1.25.3", "1.25.5", 2))
	// One that begins with a later Go does not cover this one, and stays.
	write(t, pack, "d.json", about("GO-4", "toolchain", `{"introduced": "1.25.5"}`))
	write(t, pack, "c.json", about("GO-3", "stdlib", `{"introduced": "0"}, {"fixed": "1.25.2"}`))
	step("one that begins later", "2 known vulnerabilities", goFixText("1.25.3", "1.25.5", 1))
	// With no release that fixes anything, each advisory is in the ID.
	for _, f := range []string{"a.json", "b.json"} {
		write(t, pack, f, about("GO-9", "stdlib", `{"introduced": "0"}, {"fixed": "1.20.0"}`))
	}
	write(t, pack, "c.json", about("GO-3", "stdlib", endless))
	write(t, pack, "d.json", about("GO-5", "stdlib", `{"introduced": "1.99.0"}`))
	step("no fix at all", "1 known vulnerability, GO-3", goFixText("1.25.3", "", 0))
	write(t, pack, "d.json", about("GO-4", "stdlib", endless))
	step("no fix at all, one more", "2 known vulnerabilities", goFixText("1.25.3", "", 0))
}

// One finding for many advisories fails the gate when one of them would.
func TestGoSeverity(t *testing.T) {
	const unrated, medium, high = finding.SeverityUnrated, finding.SeverityMedium, finding.SeverityHigh
	for _, c := range []struct {
		of   []finding.Severity
		want finding.Severity
	}{
		{[]finding.Severity{medium}, medium}, {[]finding.Severity{medium, unrated}, unrated},
		{[]finding.Severity{unrated, high}, high}, {[]finding.Severity{medium, high}, high},
	} {
		var hits []hit
		for _, s := range c.of {
			hits = append(hits, hit{a: &advisory{severity: s}})
		}
		if got := goSeverity(hits); got != c.want {
			t.Errorf("%v = %v, want %v", c.of, got, c.want)
		}
	}
}
