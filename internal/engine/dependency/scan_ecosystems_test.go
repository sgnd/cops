package dependency

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/sgnd/cops/internal/engine"
	"github.com/sgnd/cops/internal/finding"
)

const (
	advMaven = `{"id": "GHSA-fake-mvn1-aaaa", "aliases": ["CVE-2099-0101"], "summary": "Fake flaw in fake-core",
	  "database_specific": {"severity": "CRITICAL"},
	  "affected": [{"package": {"ecosystem": "Maven", "name": "org.example.invalid:fake-core"},
	    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.0-beta9"}, {"fixed": "2.15.0"}]}]}]}`
	advPyPI = `{"id": "GHSA-fake-pypi-aaaa", "summary": "Fake flaw in fake-py",
	  "affected": [{"package": {"ecosystem": "PyPI", "name": "Fake_Py"},
	    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.2rc1"}]}]},
	    {"package": {"ecosystem": "PyPI", "name": "fake-base"}, "versions": ["2.0"]}]}`
	advPackagist = `{"id": "GHSA-fake-php1-aaaa", "summary": "Fake flaw in fake-pkg",
	  "affected": [{"package": {"ecosystem": "Packagist", "name": "fake-vendor/fake-pkg"},
	    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0.0-beta1"}, {"fixed": "1.4.2"}]}]}]}`
)

// extPack is a pack with advisories for the three ecosystems, and one for
// each of Go and npm so that it is whole for them too.
func extPack(t *testing.T) string {
	t.Helper()
	pack := t.TempDir()
	write(t, pack, "maven.json", advMaven)
	write(t, pack, "pypi.json", advPyPI)
	write(t, pack, "packagist.json", advPackagist)
	write(t, pack, "npm.json", advNPM)
	write(t, pack, "go.json", advGo)
	return pack
}

func TestScanReadsMavenPipAndComposer(t *testing.T) {
	root := t.TempDir()
	write(t, root, "java/pom.xml", pom("<dependencies>"+
		"<dependency><groupId>"+fakeGroup+"</groupId><artifactId>fake-core</artifactId><version>2.14.1</version></dependency>"+
		dep("fake-core-fixed", "2.15.0")+dep("fake-unpinned", "")+"</dependencies>"))
	write(t, root, "py/requirements.txt", "Fake_Py==1.0\nfake-open>=1.0\n-r base.txt\n")
	write(t, root, "py/base.txt", "fake-base==2.0\n")
	write(t, root, "php/composer.json", `{"require": {}}`)
	write(t, root, "php/composer.lock", `{"packages": [{"name": "fake-vendor/fake-pkg", "version": "v1.4.1"}, {"name": "fake-vendor/fake-fixed", "version": "1.0.0"}], "packages-dev": []}`)
	write(t, root, "lone/composer.json", `{"require": {}}`)
	fs, sum := scan(t, New(Config{Pack: extPack(t)}), root)
	got := map[string]finding.Finding{}
	for _, f := range fs {
		if err := f.Validate(); err != nil {
			t.Errorf("finding not valid: %v", err)
		}
		got[f.Locations[0].File] = f
	}
	for file, want := range map[string]finding.Location{
		"java/pom.xml":        {File: "java/pom.xml", Package: fakeGroup + ":fake-core", Version: "2.14.1"},
		"py/requirements.txt": {File: "py/requirements.txt", Package: "fake-py", Version: "1.0"},
		"py/base.txt":         {File: "py/base.txt", Package: "fake-base", Version: "2.0"},
		"php/composer.lock":   {File: "php/composer.lock", Package: "fake-vendor/fake-pkg", Version: "v1.4.1"},
	} {
		f, ok := got[file]
		if !ok || !slices.Equal(f.Locations, []finding.Location{want}) {
			t.Errorf("%s: finding %v, want a location %v", file, f.Locations, want)
		}
	}
	if len(fs) != 4 {
		t.Errorf("%d findings, want 4: %v", len(fs), fs)
	}
	if f := got["java/pom.xml"]; f.Fix != "upgrade to 2.15.0 or later" || f.Severity != finding.SeverityCritical || f.CVE != "CVE-2099-0101" {
		t.Errorf("maven finding = %v", f)
	}
	if f := got["py/requirements.txt"]; f.Fix != "upgrade to 1.2rc1 or later" {
		t.Errorf("pypi finding = %v", f)
	}
	if f := got["php/composer.lock"]; f.Fix != "upgrade to 1.4.2 or later" {
		t.Errorf("packagist finding = %v", f)
	}
	// Three files read. One composer.json has its lock beside it; the other has
	// none, so it counts. One pom dependency and one requirement have no
	// version to look up.
	if sum.Files != 3 || sum.Unsupported != 1 || sum.Unresolved != 2 || sum.Packages != 6 {
		t.Errorf("summary = %+v", sum)
	}
	res, err := New(Config{Pack: extPack(t)}).Run(context.Background(), engine.Target{Root: root})
	if err != nil || res.Counts[engine.CountUnresolved] != 2 {
		t.Errorf("run counts = %v, %v; want unresolved 2", res.Counts, err)
	}
}

// What cannot be matched leaves the kind incomplete, so a gate never takes
// its absence of findings for clean.
func TestUnresolvedLeavesTheKindIncomplete(t *testing.T) {
	root := t.TempDir()
	write(t, root, "requirements.txt", "fake-py==1.2\nfake-open\n")
	r, err := engine.New(1, New(Config{Pack: extPack(t)}))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := r.Run(context.Background(), engine.Options{Root: root, Only: []finding.Kind{finding.KindDependency}})
	if err != nil {
		t.Fatal(err)
	}
	if inc := rep.Incomplete(); !slices.Equal(inc, []finding.Kind{finding.KindDependency}) {
		t.Errorf("incomplete = %v, want the dependency kind", inc)
	}
	write(t, root, "requirements.txt", "fake-py==1.2\n")
	rep, err = r.Run(context.Background(), engine.Options{Root: root, Only: []finding.Kind{finding.KindDependency}})
	if err != nil || len(rep.Incomplete()) != 0 {
		t.Errorf("a pinned file: incomplete %v, %v", rep.Incomplete(), err)
	}
}

func TestPackWithoutTheNewEcosystemsFails(t *testing.T) {
	npmOnly := t.TempDir()
	write(t, npmOnly, "a.json", advNPM)
	for file, content := range map[string]string{
		"pom.xml":          pom("<dependencies>" + dep("fake-a", "1.0") + "</dependencies>"),
		"requirements.txt": "fake-a==1.0\n",
		"composer.lock":    `{"packages": []}`,
	} {
		root := t.TempDir()
		write(t, root, file, content)
		if fs, _, err := New(Config{Pack: npmOnly}).Scan(context.Background(), root); err != errPackEcosystem || fs != nil {
			t.Errorf("%s with an npm-only pack = %v, %v; want %v", file, fs, err, errPackEcosystem)
		}
	}
}

func TestRequirementsAreFoundByTheirNames(t *testing.T) {
	root := t.TempDir()
	read := []string{"requirements.txt", "dev-requirements.txt", "requirements-dev.txt", "requirements_prod.txt", "other/Requirements.TXT",
		"requirements/prod.txt", "deps/requirements/base.txt", "sub/REQUIREMENTS/Dev.txt"}
	for i, f := range read {
		write(t, root, f, "fake-py=="+string(rune('1'+i))+".0\n")
	}
	for _, f := range []string{"requirements.md", "notes.txt", "docs/readme.txt", "requirements.txt.bak", "requirements.in", "constraints.txt"} {
		write(t, root, f, "fake-hostile-name==1.0\n")
	}
	fs, sum := scan(t, New(Config{Pack: extPack(t)}), root)
	if sum.Files != len(read) || sum.Packages != len(read) || sum.Unsupported != 0 || len(fs) != 1 {
		t.Errorf("summary %+v, %d findings; want %d files and packages, none unsupported, 1 finding", sum, len(fs), len(read))
	}
	// A file that is not UTF-8 is counted and not read.
	bad := t.TempDir()
	write(t, bad, "requirements.txt", "\xff\xfef\x00a\x00k\x00e\x00")
	write(t, bad, "go.mod", modApp)
	fs, sum = scan(t, New(Config{Pack: extPack(t)}), bad)
	if sum.Unsupported != 1 || sum.Files != 1 || len(fs) != 1 {
		t.Errorf("a UTF-16 file: summary %+v, %d findings", sum, len(fs))
	}
}

// The other case of a name the engine reads is not read, so it counts.
func TestFilesInAnotherCaseAreUnsupported(t *testing.T) {
	for _, n := range []string{"POM.XML", "Pom.xml", "Composer.lock", "COMPOSER.LOCK"} {
		if !unsupportedFile("sub/" + n) {
			t.Errorf("%s is not counted as unsupported", n)
		}
	}
	for _, n := range []string{"pom.xml", "composer.lock", "composer.json", "requirements.txt", "Requirements.txt", "dev-requirements.txt"} {
		if unsupportedFile("sub/" + n) {
			t.Errorf("%s is counted as unsupported", n)
		}
	}
}

// symlink makes a link, or skips the test on a system that does not allow
// one (Windows without the right).
func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
}

// Nothing a file names may be read from outside the scan root, whatever the
// way: a path with .., a link to a file, a link to a folder.
func TestFilesNamedByAFileStayInTheRoot(t *testing.T) {
	outer := t.TempDir()
	root := filepath.Join(outer, "project")
	write(t, outer, "outside.txt", "fake-py==1.0\n")
	write(t, outer, "pom.xml", pom("<groupId>"+fakeGroup+"</groupId><artifactId>fake-outer</artifactId><version>1.0</version><properties><v>2.14.1</v></properties>"))
	write(t, outer, "outside/pom.xml", pom("<groupId>"+fakeGroup+"</groupId><artifactId>fake-outer</artifactId><version>1.0</version><properties><v>2.14.1</v></properties>"))
	write(t, root, "inside.txt", "fake-in==1.0\n")
	symlink(t, filepath.Join(outer, "outside.txt"), filepath.Join(root, "link.txt"))
	symlink(t, outer, filepath.Join(root, "linkdir"))
	symlink(t, filepath.Join(root, "inside.txt"), filepath.Join(root, "inside-link.txt"))
	for name, c := range map[string]struct {
		file, content string
		unresolved    int
		notRegular    int
	}{
		"..":                 {"requirements.txt", "-r ../outside.txt\n", 1, 0},
		"a link to a file":   {"requirements.txt", "-r link.txt\n", 1, 1},
		"a link inside":      {"requirements.txt", "-r inside-link.txt\n", 1, 1},
		"a link to a folder": {"requirements.txt", "-r linkdir/outside.txt\n", 1, 0},
		"an absolute path":   {"requirements.txt", "-r " + filepath.ToSlash(filepath.Join(outer, "outside.txt")) + "\n", 1, 0},
		"a parent above":     {"pom.xml", pom(parentOf("fake-outer", "1.0", "../pom.xml"), "<dependencies>"+dep("fake-core", "${v}")+"</dependencies>"), 2, 0},
		"a parent by a link": {"pom.xml", pom(parentOf("fake-outer", "1.0", "linkdir/outside/pom.xml"), "<dependencies>"+dep("fake-core", "${v}")+"</dependencies>"), 2, 0},
	} {
		write(t, root, c.file, c.content)
		fs, sum := scan(t, New(Config{Pack: extPack(t)}), root)
		if len(fs) != 0 || sum.Unresolved != c.unresolved || sum.NotRegular != c.notRegular {
			t.Errorf("%s: %d findings, summary %+v; want none, unresolved %d, not_regular %d", name, len(fs), sum, c.unresolved, c.notRegular)
		}
		if err := os.Remove(filepath.Join(root, c.file)); err != nil {
			t.Fatal(err)
		}
	}
	// A file inside the root is read, also by a folder that is a link to
	// another folder inside it.
	write(t, root, "real/part.txt", "fake-py==1.0\n")
	symlink(t, "real", filepath.Join(root, "alias")) // a link inside the root, by a relative path
	write(t, root, "requirements.txt", "-r alias/part.txt\n")
	fs, sum := scan(t, New(Config{Pack: extPack(t)}), root)
	if len(fs) != 1 || sum.Unresolved != 0 {
		t.Errorf("a link to a folder inside: %d findings, %+v", len(fs), sum)
	}
}

func TestAnIncludeOverTheSizeLimitIsCounted(t *testing.T) {
	root := t.TempDir()
	write(t, root, "requirements.txt", "-r big.txt\n")
	sparse(t, root, "big.txt", 4<<10)
	_, sum := scan(t, New(Config{Pack: extPack(t), MaxLockfileSize: 1 << 10}), root)
	if sum.TooLarge != 1 || sum.Unresolved != 1 {
		t.Errorf("summary = %+v, want too_large 1 and unresolved 1", sum)
	}
}

func TestReadingParentsBelowTheRoot(t *testing.T) {
	root := t.TempDir()
	write(t, root, "pom.xml", pom("<groupId>"+fakeGroup+"</groupId><artifactId>fake-parent</artifactId><version>1.0</version><properties><v>2.14.1</v></properties>"))
	write(t, root, "app/pom.xml", pom(parentOf("fake-parent", "1.0"), "<dependencies>"+dep("fake-core", "${v}")+"</dependencies>"))
	fs, sum := scan(t, New(Config{Pack: extPack(t)}), root)
	if len(fs) != 1 || fs[0].Locations[0].File != "app/pom.xml" || sum.Unresolved != 0 || sum.Files != 2 {
		t.Errorf("%d findings, summary %+v", len(fs), sum)
	}
}

// composer install puts every package, with its composer.json, in vendor
// beside composer.lock, and writes vendor/composer/installed.json; the lock
// already gives their versions, so that vendor is passed over as node_modules
// is. A vendor with no lock beside it is read.
func TestVendorOfComposerIsPassedOver(t *testing.T) {
	lock := `{"packages": [{"name": "fake-vendor/fake-pkg", "version": "1.0.0"}]}`
	root := t.TempDir()
	write(t, root, "app/composer.json", `{"require": {"fake-vendor/fake-pkg": "^1.0"}}`)
	write(t, root, "app/composer.lock", lock)
	write(t, root, "app/vendor/composer/installed.json", `{"packages": []}`)
	write(t, root, "app/vendor/fake-vendor/fake-pkg/composer.json", `{"name": "fake-vendor/fake-pkg"}`)
	write(t, root, "app/vendor/fake-vendor/fake-pkg/requirements.txt", "fake-hidden==1.0\n")
	write(t, root, "other/vendor/fake-vendor/fake-pkg/composer.json", `{"name": "fake-vendor/fake-pkg"}`)
	var sum Summary
	pkgs, _, err := readLockfiles(context.Background(), root, 1<<20, &sum)
	if err != nil {
		t.Fatal(err)
	}
	if got := names(pkgs); !slices.Equal(got, []string{"fake-vendor/fake-pkg@1.0.0"}) || sum.Unsupported != 1 {
		t.Errorf("%v, %d unsupported; want the lock's package and the vendor without a lock", got, sum.Unsupported)
	}
}

// The folder passed over is the one composer.json names in config.vendor-dir
// (Config::get: relative to the folder of composer.json, "vendor" when it
// names none), and only when Composer has filled it. A folder named vendor
// that is not that one is read; so is every folder when the name is one the
// engine cannot place (a home folder, a {$setting}, a path above).
func TestVendorOfComposerIsTheFolderItNames(t *testing.T) {
	lock := `{"packages": [{"name": "fake-vendor/fake-pkg", "version": "1.0.0"}]}`
	own := map[string]string{
		"vendor/frontend/package.json":      `{"name": "fake-frontend"}`,
		"vendor/frontend/package-lock.json": `{"lockfileVersion": 3, "packages": {"node_modules/fake-a": {"version": "1.2.3"}}}`,
		"vendor/tool/requirements.txt":      "fake-tool==1.0\n",
	}
	filled := func(dir string) map[string]string {
		return map[string]string{
			dir + "/composer/installed.json":                       `{"packages": []}`,
			dir + "/fake-vendor/fake-pkg/composer.json":            `{"name": "fake-vendor/fake-pkg"}`,
			dir + "/fake-vendor/fake-pkg/requirements.txt":         "fake-installed==1.0\n",
			dir + "/fake-vendor/fake-pkg/assets/package-lock.json": `{"lockfileVersion": 3, "packages": {"node_modules/fake-c": {"version": "1.0.0"}}}`,
		}
	}
	ownPkgs := []string{"fake-a@1.2.3", "fake-tool@1.0", "fake-vendor/fake-pkg@1.0.0"}
	installedPkgs := []string{"fake-c@1.0.0", "fake-installed@1.0"}
	for name, tc := range map[string]struct {
		json        string
		filledDir   string
		want        []string
		unsupported int
	}{
		"vendor-dir lib":           {`{"config": {"vendor-dir": "lib"}}`, "lib", ownPkgs, 0},
		"vendor-dir ./lib/":        {`{"config": {"vendor-dir": "./lib/"}}`, "lib", ownPkgs, 0},
		"vendor-dir build/vendor":  {`{"config": {"vendor-dir": "build/vendor"}}`, "build/vendor", ownPkgs, 0},
		"the last vendor-dir wins": {`{"config": {"vendor-dir": "vendor", "vendor-dir": "lib"}}`, "lib", ownPkgs, 0},
		"a vendor-dir in the home": {`{"config": {"vendor-dir": "~/lib"}}`, "~/lib", append(slices.Clone(ownPkgs), installedPkgs...), 1},
		"a vendor-dir of settings": {`{"config": {"vendor-dir": "{$data-dir}/v"}}`, "lib", append(slices.Clone(ownPkgs), installedPkgs...), 1},
		"a vendor-dir above":       {`{"config": {"vendor-dir": "../lib"}}`, "lib", append(slices.Clone(ownPkgs), installedPkgs...), 1},
		"vendor, not filled":       {`{"require": {}}`, "lib", append(slices.Clone(ownPkgs), installedPkgs...), 1},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{"composer.json": tc.json, "composer.lock": lock}
			for k, v := range own {
				files[k] = v
			}
			for k, v := range filled(tc.filledDir) {
				files[k] = v
			}
			got, sum := readAll(t, files)
			want := slices.Clone(tc.want)
			slices.Sort(want)
			if !slices.Equal(got, want) || sum.Unresolved != 0 || sum.Unsupported != tc.unsupported {
				t.Errorf("%v, %d unresolved, %d unsupported; want %v, 0, %d", got, sum.Unresolved, sum.Unsupported, want, tc.unsupported)
			}
		})
	}
}

// .mvn/maven.config is read in a scan of the whole folder: its -D wins over
// the pom's property.
func TestScanReadsMavenConfig(t *testing.T) {
	root := t.TempDir()
	write(t, root, "pom.xml", pom("<groupId>"+fakeGroup+"</groupId><artifactId>fake-app</artifactId><version>1</version>",
		"<properties><fake.version>2.15.0</fake.version></properties>",
		"<dependencies>"+dep("fake-core", "${fake.version}")+"</dependencies>"))
	write(t, root, ".mvn/maven.config", "-Dfake.version=2.14.1\n")
	fs, sum := scan(t, New(Config{Pack: extPack(t)}), root)
	if len(fs) != 1 || !slices.Equal(fs[0].Locations, []finding.Location{{File: "pom.xml", Package: fakeGroup + ":fake-core", Version: "2.14.1"}}) || sum.Unresolved != 0 {
		t.Errorf("%v, summary %+v; want fake-core@2.14.1", fs, sum)
	}
	// A maven.config the engine does not read (a link, inside the root or
	// out of it) leaves the property not known.
	write(t, root, "other.config", "-Dfake.version=2.14.1\n")
	for _, target := range []string{filepath.Join("..", "other.config"), filepath.Join(root, "other.config")} {
		if err := os.Remove(filepath.Join(root, ".mvn", "maven.config")); err != nil {
			t.Fatal(err)
		}
		symlink(t, target, filepath.Join(root, ".mvn", "maven.config"))
		if fs, sum = scan(t, New(Config{Pack: extPack(t)}), root); len(fs) != 0 || sum.Unresolved != 2 {
			t.Errorf("a maven.config linked to %s: %v, summary %+v; want no finding and 2 unresolved", target, fs, sum)
		}
	}
}

// A parent pom, or a file of requirements, that many files name is read and
// parsed once a scan; what reading it counted is counted for each file that
// names it, as before.
func TestFilesNamedByManyAreReadOnce(t *testing.T) {
	tr := &tree{files: map[string]string{
		"pom.xml":  pom("<groupId>" + fakeGroup + "</groupId><artifactId>fake-parent</artifactId><version>1</version><dependencies>" + dep("fake-core", "1.0") + "</dependencies>"),
		"base.txt": "fake-base==1.0\n",
	}}
	sib := newSiblings(tr.read)
	var s Summary
	for i := range 5 {
		child := pom(parentOf("fake-parent", "1"), "<artifactId>fake-child</artifactId>")
		pkgs, err := mavenPackages([]byte(child), fmt.Sprintf("c%d/pom.xml", i), sib, &s)
		if err != nil || !slices.Equal(names(pkgs), []string{g("fake-core", "1.0")}) {
			t.Fatalf("child %d: %v, %v", i, names(pkgs), err)
		}
		if got := names(requirementsPackages([]byte("-r ../base.txt\n"), fmt.Sprintf("r%d/requirements.txt", i), sib, &s)); !slices.Equal(got, []string{"fake-base@1.0"}) {
			t.Fatalf("requirements %d: %v", i, got)
		}
	}
	if !slices.Equal(tr.asked, []string{"pom.xml", "base.txt"}) {
		t.Errorf("asked for %v, want each file once", tr.asked)
	}
	// A parent that cannot be read counts for each child that names it.
	tr = &tree{files: map[string]string{}}
	sib = newSiblings(func(rel string, s *Summary) ([]byte, bool) {
		tr.asked = append(tr.asked, rel)
		s.NotRegular++
		return nil, false
	})
	s = Summary{}
	for i := range 3 {
		if _, err := mavenPackages([]byte(pom(parentOf("fake-parent", "1"))), fmt.Sprintf("c%d/pom.xml", i), sib, &s); err != nil {
			t.Fatal(err)
		}
	}
	if len(tr.asked) != 1 || s.NotRegular != 3 || s.Unresolved != 3 {
		t.Errorf("asked %v, not regular %d, unresolved %d; want 1, 3 and 3", tr.asked, s.NotRegular, s.Unresolved)
	}
}

// In a scan of the whole folder, the .mvn of a sister folder whose pom
// builds the pom as a module counts: cd build && mvn reads build/.mvn.
func TestScanReadsTheMavenConfigOfASister(t *testing.T) {
	files := map[string]string{
		"app/pom.xml":             fakeXPom,
		"build/pom.xml":           aggregator("fake-build", false, "../app"),
		"build/.mvn/maven.config": "-Dfake.version=1.0\n",
	}
	if got, sum := readAll(t, files); got != nil || sum.Unresolved != 1 {
		t.Errorf("%v, %d unresolved; want nothing and 1", got, sum.Unresolved)
	}
	files["build/pom.xml"] = aggregator("fake-build", false, "../other")
	if got, sum := readAll(t, files); !slices.Equal(got, []string{g("fake-x", "2.0")}) || sum.Unresolved != 0 {
		t.Errorf("a sister that builds another: %v, %d unresolved; want fake-x@2.0 and 0", got, sum.Unresolved)
	}
}

// A .mvn that is a link out of the root cannot be looked into: no property
// is known, and the search for a .mvn does not go on above it.
func TestScanMavenFolderLinkedOutOfTheRoot(t *testing.T) {
	for name, target := range map[string]func(outer string) string{
		"relative": func(string) string { return filepath.Join("..", "mvn-out") },
		"absolute": func(outer string) string { return filepath.Join(outer, "mvn-out") },
	} {
		t.Run(name, func(t *testing.T) {
			outer := t.TempDir()
			root := filepath.Join(outer, "project")
			write(t, outer, "mvn-out/maven.config", "-Dfake.version=1.0\n")
			write(t, root, "pom.xml", fakeXPom)
			symlink(t, target(outer), filepath.Join(root, ".mvn"))
			var sum Summary
			pkgs, _, err := readLockfiles(context.Background(), root, 1<<20, &sum)
			if err != nil || len(pkgs) != 0 || sum.Unresolved != 2 {
				t.Errorf("%v, %d unresolved, %v; want nothing and 2", names(pkgs), sum.Unresolved, err)
			}
		})
	}
}

// Composer fills its vendor-dir with the packages its lock names, composer/
// and bin/; only those are passed over. Anything else in that folder is read,
// and a vendor-dir that leaves the folder of composer.json passes nothing over.
func TestVendorOfComposerPassesOverOnlyWhatComposerInstalls(t *testing.T) {
	lock := `{"packages": [{"name": "fake-vendor/fake-pkg", "version": "1.0.0"}]}`
	evil := `{"lockfileVersion": 3, "packages": {"node_modules/fake-evil": {"version": "6.6.6"}}}`
	installed := map[string]string{
		"composer/installed.json":               `{"packages": []}`,
		"bin/requirements.txt":                  "fake-bin==1.0\n",
		"fake-vendor/fake-pkg/requirements.txt": "fake-installed==1.0\n",
	}
	for name, tc := range map[string]struct {
		json, dir, filled string
		want              []string
	}{
		"vendor-dir web": {`{"config": {"vendor-dir": "web"}}`, ".", "web",
			[]string{"fake-evil@6.6.6", "fake-vendor/fake-pkg@1.0.0"}},
		"vendor": {`{"require": {}}`, ".", "vendor",
			[]string{"fake-evil@6.6.6", "fake-vendor/fake-pkg@1.0.0"}},
		"another vendor of the same name": {`{"require": {}}`, ".", "vendor",
			[]string{"fake-evil@6.6.6", "fake-vendor/fake-pkg@1.0.0"}},
		"vendor-dir out of its folder": {`{"config": {"vendor-dir": "../web"}}`, "app", "web",
			[]string{"fake-bin@1.0", "fake-evil@6.6.6", "fake-installed@1.0", "fake-vendor/fake-pkg@1.0.0"}},
		"vendor-dir its own folder": {`{"config": {"vendor-dir": "."}}`, "app", "app",
			[]string{"fake-bin@1.0", "fake-evil@6.6.6", "fake-installed@1.0", "fake-vendor/fake-pkg@1.0.0"}},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{
				path.Join(tc.dir, "composer.json"): tc.json,
				path.Join(tc.dir, "composer.lock"): lock,
				tc.filled + "/package.json":        `{"name": "fake-web"}`,
				tc.filled + "/package-lock.json":   evil,
			}
			for k, v := range installed {
				files[tc.filled+"/"+k] = v
			}
			if name == "another vendor of the same name" {
				delete(files, tc.filled+"/fake-vendor/fake-pkg/requirements.txt")
				files["vendor/fake-vendor/fake-other/requirements.txt"] = "fake-other==1.0\n"
				tc.want = append(tc.want, "fake-other@1.0")
				slices.Sort(tc.want)
			}
			got, sum := readAll(t, files)
			if !slices.Equal(got, tc.want) || sum.Unresolved != 0 {
				t.Errorf("%v, %d unresolved, %d unsupported; want %v and 0", got, sum.Unresolved, sum.Unsupported, tc.want)
			}
		})
	}
}

// mixedMavenTree is a small project of poms whose .mvn folders and aggregators
// say apart what a pom's properties are, with the files of extra beside them.
func mixedMavenTree(extra map[string]string) map[string]string {
	prop := func(artifact, dependency string) string {
		return pom("<groupId>"+fakeGroup+"</groupId><artifactId>"+artifact+"</artifactId><version>3.0</version>",
			"<properties><fake.version>2.0</fake.version></properties>",
			"<dependencies>"+dep(dependency, "${fake.version}")+"</dependencies>")
	}
	wrapper := func(v string) string {
		return "distributionUrl=https://repo.example.invalid/maven2/org/apache/maven/apache-maven/" + v + "/apache-maven-" + v + "-bin.zip\n"
	}
	files := map[string]string{
		"app/pom.xml": prop("fake-app", "fake-x"),
		"lib/pom.xml": pom("<groupId>" + fakeGroup + "</groupId><artifactId>fake-lib</artifactId><version>3.0</version><dependencies>" + dep("fake-y", "${fake.version}") + "</dependencies>"),
		"svc/pom.xml": prop("fake-svc", "fake-z"),
		"agg/pom.xml": aggregator("fake-agg", false, "../svc", "../mid"),
		"mid/pom.xml": aggregator("fake-mid", true, "../lib"),
		"child/pom.xml": pom(parentOf("fake-agg", "3.0", "../agg/pom.xml"), "<artifactId>fake-child</artifactId><dependencies>"+
			dep("fake-c", "${fake.version}")+"</dependencies>"),
		"solo/pom.xml": prop("fake-solo", "fake-s"),
		"old/pom.xml":  prop("fake-old", "fake-o"),
		"jvm/pom.xml":  prop("fake-jvm", "fake-j"),

		"agg/.mvn/maven.config":                      "-Dfake.version=1.0\n",
		"solo/.mvn/maven.config":                     "-Dfake.version=3.0\n",
		"solo/.mvn/wrapper/maven-wrapper.properties": wrapper("3.9.9"),
		"old/.mvn/wrapper/maven-wrapper.properties":  wrapper("4.0.0"),
		"jvm/.mvn/jvm.config":                        "-Dfake.version=9.0\n",
	}
	maps.Copy(files, extra)
	return files
}

// Poms whose modules the engine cannot place: a property, a path out of the
// root, a file of another name. Each may build any pom, so its folder may be
// the one mvn starts in, for every pom.
func wildMavenPoms(mvnConfig string) map[string]string {
	return map[string]string{
		"wild/pom.xml":            aggregator("fake-wild", false, "${fake.dir}"),
		"wild/.mvn/maven.config":  mvnConfig,
		"wild2/pom.xml":           aggregator("fake-wild2", true, "../../outside"),
		"wild2/.mvn/maven.config": "-Dother=1\n",
		"wild3/pom.xml":           aggregator("fake-wild3", false, "../app/fake-other.xml"),
		"app/fake-other.xml":      "<project/>",
	}
}

// What the engine reads from one tree does not change with how it works out
// the folders mvn may start in: the packages and every count are pinned.
func TestMavenStartsGiveTheSameFindingsAndCounts(t *testing.T) {
	for name, tc := range map[string]struct {
		extra map[string]string
		want  []string
		sum   Summary
	}{
		"no pom that may build any": {nil, []string{
			"app/pom.xml " + g("fake-x", "2.0"), "jvm/pom.xml " + g("fake-j", "2.0"), "solo/pom.xml " + g("fake-s", "3.0")},
			Summary{Files: 9, Packages: 3, Unresolved: 5}},
		"poms that may build any, one property of theirs": {wildMavenPoms("-Dother=1\n"), []string{
			"app/pom.xml " + g("fake-x", "2.0"), "jvm/pom.xml " + g("fake-j", "2.0")},
			Summary{Files: 12, Packages: 2, Unresolved: 6}},
		"poms that may build any, one that sets the property": {wildMavenPoms("-Dfake.version=1.5\n"), nil,
			Summary{Files: 12, Unresolved: 8}},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			for rel, content := range mixedMavenTree(tc.extra) {
				write(t, root, rel, content)
			}
			var sum Summary
			pkgs, _, err := readLockfiles(context.Background(), root, 1<<20, &sum)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, p := range pkgs {
				got = append(got, p.File+" "+p.Name+"@"+p.Version)
			}
			if !slices.Equal(got, tc.want) || sum != tc.sum {
				t.Errorf("%q\n%+v\nwant %q\n%+v", got, sum, tc.want, tc.sum)
			}
		})
	}
}

// A pom that builds a pom whose modules the engine cannot place may build any
// pom through it, so its folder is a folder mvn may start in too, and its
// .mvn counts for every pom.
func TestAPomThatBuildsOneThatMayBuildAnyIsAStart(t *testing.T) {
	root := t.TempDir()
	for rel, content := range map[string]string{
		"top/pom.xml":           aggregator("fake-top", false, "../wild"),
		"top/.mvn/maven.config": "-Dfake.version=1.5\n",
		"wild/pom.xml":          aggregator("fake-wild", false, "${fake.dir}"),
		"app/pom.xml":           fakeXPom,
	} {
		write(t, root, rel, content)
	}
	var sum Summary
	pkgs, _, err := readLockfiles(context.Background(), root, 1<<20, &sum)
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 0 || sum.Unresolved != 1 {
		t.Errorf("%d packages, summary %+v; want no package and one dependency not resolved", len(pkgs), sum)
	}
}

// wildPoms writes n poms whose modules the engine cannot place, each in a
// folder of its own, and returns the folder.
func wildPoms(t *testing.T, n int) string {
	t.Helper()
	root := t.TempDir()
	for i := range n {
		write(t, root, fmt.Sprintf("m%04d/pom.xml", i), pom(
			"<groupId>"+fakeGroup+"</groupId><artifactId>fake-m"+strconv.Itoa(i)+"</artifactId><version>1.0</version>",
			"<modules><module>${fake.dir}</module></modules>",
			"<dependencies>"+dep("fake-core", "2.14.1")+"</dependencies>"))
	}
	return root
}

// readWildPoms times a read of the n poms under root, and checks that each was
// read.
func readWildPoms(t *testing.T, root string, n int) time.Duration {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	start := time.Now()
	var sum Summary
	pkgs, _, err := readLockfiles(ctx, root, 1<<20, &sum)
	took := time.Since(start)
	if err != nil {
		t.Fatalf("%d poms were not read in %v: %v", n, took, err)
	}
	if len(pkgs) != n || sum.Files != n || sum.Unresolved != 0 {
		t.Fatalf("%d poms: %d packages, summary %+v; want %d packages from %d files and none unresolved", n, len(pkgs), sum, n, n)
	}
	return took
}

// A pom whose modules the engine cannot place may build any pom, so its
// folder is a folder mvn may start in for every pom. The work that takes must
// not grow faster than the poms do. The time is not held to a number of
// seconds, which a loaded machine or the race detector moves. It is held to
// at most 20 times the time for an eighth of the poms, where the poms grow 8
// times, and work that grows with their square or cube takes more than 40
// times. The two sizes are read in turn and the least of each counts, so a
// load that comes and goes meets both.
func TestManyPomsWithModulesTheEngineCannotPlace(t *testing.T) {
	const small, large, most, rounds = 100, 800, 20, 3
	smallRoot, largeRoot := wildPoms(t, small), wildPoms(t, large)
	var few, many time.Duration
	for i := range rounds {
		f, m := readWildPoms(t, smallRoot, small), readWildPoms(t, largeRoot, large)
		if i == 0 || f < few {
			few = f
		}
		if i == 0 || m < many {
			many = m
		}
	}
	t.Logf("%d poms in %v, %d poms in %v", small, few, large, many)
	if many > most*few {
		t.Errorf("%d poms took %v and %d poms took %v: %.0f times for %.1f times the poms; want at most %d times",
			small, few, large, many, float64(many)/float64(few), float64(large)/small, most)
	}
}

// mvnw reads the wrapper beside itself, which may be above the nearest .mvn,
// so a wrapper the engine cannot look into leaves no property known, also when
// a nearer .mvn is a folder it can read. A link out of the root is not
// followed, whichever part of the way to the properties it is.
func TestScanWrapperLinkedOutOfTheRoot(t *testing.T) {
	const props = "distributionUrl=https://repo.example.invalid/maven2/org/apache/maven/apache-maven/4.0.0/apache-maven-4.0.0-bin.zip\n"
	for name, tc := range map[string]struct {
		link string // what is a link, below the root
		file bool   // the link leads to the properties file, not to a folder
	}{
		"the .mvn of the root":                      {".mvn", false},
		"the wrapper folder of the root":            {".mvn/wrapper", false},
		"the properties file of the root":           {".mvn/wrapper/maven-wrapper.properties", true},
		"the .mvn of a folder in between":           {"mid/.mvn", false},
		"the wrapper folder of a folder in between": {"mid/.mvn/wrapper", false},
	} {
		for how, relative := range map[string]bool{"relative": true, "absolute": false} {
			t.Run(name+", "+how, func(t *testing.T) {
				outer := t.TempDir()
				root := filepath.Join(outer, "scan")
				write(t, outer, "out/wrapper/maven-wrapper.properties", props)
				write(t, root, "mid/app/pom.xml", fakeXPom)
				write(t, root, "mid/app/.mvn/maven.config", "-B\n") // the nearest .mvn, a folder the engine reads
				target := filepath.Join(outer, "out")
				if tc.file {
					target = filepath.Join(target, "wrapper", "maven-wrapper.properties")
				}
				at := filepath.Join(root, filepath.FromSlash(tc.link))
				if err := os.MkdirAll(filepath.Dir(at), 0o755); err != nil {
					t.Fatal(err)
				}
				if relative {
					var err error
					if target, err = filepath.Rel(filepath.Dir(at), target); err != nil {
						t.Fatal(err)
					}
				}
				symlink(t, target, at)
				var sum Summary
				pkgs, _, err := readLockfiles(context.Background(), root, 1<<20, &sum)
				if err != nil || len(pkgs) != 0 || sum.Unresolved != 2 {
					t.Errorf("%v, %d unresolved, %v; want nothing and 2", names(pkgs), sum.Unresolved, err)
				}
			})
		}
	}
}

const advCrates = `{"id": "RUSTSEC-2099-0001", "aliases": ["CVE-2099-0301"], "summary": "Fake flaw in fake-crate",
	  "database_specific": {"severity": "HIGH"},
	  "affected": [{"package": {"ecosystem": "crates.io", "name": "fake-crate"},
	    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0.0.0-0"}, {"fixed": "1.4.2"}]}]}]}`

// cratesLock is a Cargo.lock with one crate that advCrates covers (1.4.1), one
// it does not, the project itself and a crate from git.
const cratesLock = "version = 4\n\n" +
	"[[package]]\nname = \"fake-app\"\nversion = \"0.1.0\"\ndependencies = [\"fake-crate\", \"fake-fixed\"]\n\n" +
	"[[package]]\nname = \"fake-crate\"\nversion = \"1.4.1\"\nsource = \"" + cratesSparse + "\"\n\n" +
	"[[package]]\nname = \"fake-fixed\"\nversion = \"1.0.0\"\nsource = \"" + cratesGit + "\"\n\n" +
	"[[package]]\nname = \"fake-git\"\nversion = \"1.0.0\"\nsource = \"git+https://git.example.invalid/fake.git#abc\"\n"

func cratesPack(t *testing.T) string {
	t.Helper()
	pack := t.TempDir()
	write(t, pack, "crates.json", advCrates)
	return pack
}

func TestScanReadsCargoLock(t *testing.T) {
	root := t.TempDir()
	write(t, root, "app/Cargo.toml", "[package]\nname = \"fake-app\"\n\n[workspace]\nmembers = [\"crates/member\"]\n")
	write(t, root, "app/Cargo.lock", cratesLock)
	write(t, root, "app/crates/member/Cargo.toml", "[package]\nname = \"fake-member\"\n") // a member: the lock of its workspace is above it
	write(t, root, "lone/Cargo.toml", "[package]\nname = \"fake-lone\"\n")                // no lock
	fs, sum := scan(t, New(Config{Pack: cratesPack(t)}), root)
	if len(fs) != 1 {
		t.Fatalf("%d findings, want 1: %v", len(fs), fs)
	}
	f := fs[0]
	if err := f.Validate(); err != nil {
		t.Errorf("finding not valid: %v", err)
	}
	wantID, _ := finding.ID(finding.KindDependency, "RUSTSEC-2099-0001", "app/Cargo.lock", "crates.io\x00fake-crate\x001.4.1\x00RUSTSEC-2099-0001")
	if want := []finding.Location{{File: "app/Cargo.lock", Package: "fake-crate", Version: "1.4.1"}}; !slices.Equal(f.Locations, want) ||
		f.ID != wantID || f.Rule != "RUSTSEC-2099-0001" || f.CVE != "CVE-2099-0301" || f.Severity != finding.SeverityHigh ||
		f.Fix != "upgrade to 1.4.2 or later" || f.Title != "Fake flaw in fake-crate" {
		t.Errorf("finding = %v", f)
	}
	// One lock read. The project and the crate from git are not from the
	// registry. The manifest beside the lock and the one below it are covered
	// by it; the one with no lock counts.
	if sum.Files != 1 || sum.Packages != 2 || sum.NotRegistry != 2 || sum.Unsupported != 1 || sum.Unresolved != 0 {
		t.Errorf("summary = %+v", sum)
	}
	res, err := New(Config{Pack: cratesPack(t)}).Run(context.Background(), engine.Target{Root: root})
	if err != nil || res.Counts[engine.CountUnsupported] != 1 || res.Counts[engine.CountNotRegistry] != 2 || res.Counts[engine.CountPackages] != 2 {
		t.Errorf("run counts = %v, %v", res.Counts, err)
	}
}

// A Cargo.toml is covered by the Cargo.lock beside it, whatever it says; or,
// when it declares no [workspace] itself, by the lock beside the nearest
// manifest above it that declares [workspace], when it is a member there: not
// excluded, and listed or named by the lock. Every other
// manifest counts as unsupported.
func TestCargoManifestIsCoveredByALock(t *testing.T) {
	const (
		crate    = "[package]\nname = \"fake-crate\"\nversion = \"0.1.0\"\n"
		members  = "[workspace]\nmembers = [\"a\", \"a/b\", \"m/*\"]\n"
		excludes = "[workspace]\nmembers = [\"a\"]\nexclude = [\"x\"]\n"
		inline   = "workspace = { members = [\"a\"] }\n"
		dotted   = "workspace.members = [\"a\"]\n"
		fakeApp  = "[package]\nname = \"fake-app\"\n" // the lock names it without a source
	)
	for name, c := range map[string]struct {
		files map[string]string
		want  int // manifests counted as unsupported
	}{
		"beside":                                {map[string]string{"Cargo.toml": crate, "Cargo.lock": cratesLock}, 0},
		"beside, whatever the manifest says":    {map[string]string{"Cargo.toml": inline + "\x01", "Cargo.lock": cratesLock}, 0},
		"a member one level down":               {map[string]string{"Cargo.toml": members, "Cargo.lock": cratesLock, "a/Cargo.toml": crate}, 0},
		"members one and two levels down":       {map[string]string{"Cargo.toml": members, "Cargo.lock": cratesLock, "a/Cargo.toml": crate, "a/b/Cargo.toml": crate, "m/c/Cargo.toml": crate}, 0},
		"a root that is a package too":          {map[string]string{"Cargo.toml": crate + members, "Cargo.lock": cratesLock, "a/Cargo.toml": crate}, 0},
		"a member with its own workspace":       {map[string]string{"Cargo.toml": members, "Cargo.lock": cratesLock, "a/Cargo.toml": crate + "[workspace]\n"}, 1},
		"a member with its own workspace, lock": {map[string]string{"Cargo.toml": members, "Cargo.lock": cratesLock, "a/Cargo.toml": crate + "[workspace]\n", "a/Cargo.lock": cratesLock}, 0},
		"a workspace with exclude":              {map[string]string{"Cargo.toml": excludes, "Cargo.lock": cratesLock, "a/Cargo.toml": crate, "x/Cargo.toml": crate}, 1},
		"two levels below an exclude":           {map[string]string{"Cargo.toml": excludes, "Cargo.lock": cratesLock, "x/y/Cargo.toml": crate}, 1},
		"a workspace further down with exclude": {map[string]string{"w/Cargo.toml": excludes, "w/Cargo.lock": cratesLock, "w/a/Cargo.toml": crate, "w/x/Cargo.toml": crate}, 1},
		"neither listed nor excluded":           {map[string]string{"Cargo.toml": excludes, "Cargo.lock": cratesLock, "z/Cargo.toml": crate}, 1},
		"not listed, no exclude":                {map[string]string{"Cargo.toml": members, "Cargo.lock": cratesLock, "z/Cargo.toml": crate}, 1},
		"not listed, a path crate of the lock":  {map[string]string{"Cargo.toml": excludes, "Cargo.lock": cratesLock, "z/Cargo.toml": "[package]\nname = \"fake-app\"\n"}, 0},
		"excluded, with a name of the lock":     {map[string]string{"Cargo.toml": excludes, "Cargo.lock": cratesLock, "x/Cargo.toml": "[package]\nname = \"fake-app\"\n"}, 1},
		"a copy with the name of a member":      {map[string]string{"Cargo.toml": excludes, "Cargo.lock": cratesLock, "a/Cargo.toml": fakeApp, "z/Cargo.toml": fakeApp}, 1},
		"a copy with the name of the root":      {map[string]string{"Cargo.toml": fakeApp + excludes, "Cargo.lock": cratesLock, "z/Cargo.toml": fakeApp}, 1},
		"two with a name of the lock":           {map[string]string{"Cargo.toml": excludes, "Cargo.lock": cratesLock, "y/Cargo.toml": fakeApp, "z/Cargo.toml": fakeApp}, 2},
		"a path crate and an excluded copy":     {map[string]string{"Cargo.toml": excludes, "Cargo.lock": cratesLock, "x/Cargo.toml": fakeApp, "z/Cargo.toml": fakeApp}, 1},
		"a path crate and a copy with a lock":   {map[string]string{"Cargo.toml": excludes, "Cargo.lock": cratesLock, "y/Cargo.toml": fakeApp, "y/Cargo.lock": cratesLock, "z/Cargo.toml": fakeApp}, 0},
		"a byte order mark in both":             {map[string]string{"Cargo.toml": "\ufeff" + members, "Cargo.lock": cratesLock, "a/Cargo.toml": "\ufeff" + crate}, 0},
		"below a plain package":                 {map[string]string{"Cargo.toml": crate, "Cargo.lock": cratesLock, "a/Cargo.toml": crate}, 1},
		"below a plain package, two down":       {map[string]string{"Cargo.toml": crate, "Cargo.lock": cratesLock, "a/b/Cargo.toml": crate}, 1},
		"an inline workspace above":             {map[string]string{"Cargo.toml": inline, "Cargo.lock": cratesLock, "a/Cargo.toml": crate}, 1},
		"a member that names its workspace":     {map[string]string{"Cargo.toml": members, "Cargo.lock": cratesLock, "a/Cargo.toml": crate + "workspace = \"..\"\n"}, 1},
		"names its workspace, a lock beside":    {map[string]string{"Cargo.toml": members, "Cargo.lock": cratesLock, "a/Cargo.toml": crate + "workspace = \"..\"\n", "a/Cargo.lock": cratesLock}, 0},
		"a dotted workspace above":              {map[string]string{"Cargo.toml": dotted, "Cargo.lock": cratesLock, "a/Cargo.toml": crate}, 1},
		"an inline workspace in the member":     {map[string]string{"Cargo.toml": members, "Cargo.lock": cratesLock, "a/Cargo.toml": inline + crate}, 1},
		"a manifest above that is not valid":    {map[string]string{"Cargo.toml": members + "x = \"\n", "Cargo.lock": cratesLock, "a/Cargo.toml": crate}, 1},
		"a member that is not valid":            {map[string]string{"Cargo.toml": members, "Cargo.lock": cratesLock, "a/Cargo.toml": crate + "x = \"\n"}, 1},
		"a manifest between that is not valid":  {map[string]string{"Cargo.toml": members, "Cargo.lock": cratesLock, "a/Cargo.toml": "x = [\n", "a/b/Cargo.toml": crate}, 2},
		"a plain package between":               {map[string]string{"Cargo.toml": members, "Cargo.lock": cratesLock, "a/Cargo.toml": crate, "a/b/Cargo.toml": crate}, 0},
		"a nested workspace between":            {map[string]string{"Cargo.toml": members, "Cargo.lock": cratesLock, "a/Cargo.toml": "[workspace]\n", "a/b/Cargo.toml": crate}, 2},
		"a stale lock between":                  {map[string]string{"a/Cargo.lock": cratesLock, "a/b/Cargo.toml": crate}, 1},
		"a stale lock between, workspace above": {map[string]string{"Cargo.toml": members, "a/Cargo.lock": cratesLock, "a/b/Cargo.toml": crate}, 2},
		"a workspace above without a lock":      {map[string]string{"Cargo.toml": members, "a/Cargo.toml": crate, "z/Cargo.lock": cratesLock}, 2},
		"a lock below":                          {map[string]string{"a/Cargo.toml": crate, "a/b/Cargo.lock": cratesLock}, 1},
		"a lock in a sibling":                   {map[string]string{"a/Cargo.toml": crate, "b/Cargo.lock": cratesLock}, 1},
		"one covered, one not":                  {map[string]string{"a/Cargo.toml": crate, "a/Cargo.lock": cratesLock, "b/Cargo.toml": crate}, 1},
		"in another case":                       {map[string]string{"Cargo.toml": members, "Cargo.lock": cratesLock, "x/cargo.toml": crate}, 1},
		"a lock in another case":                {map[string]string{"Cargo.toml": members, "Cargo.lock": cratesLock, "x/Cargo.toml": crate, "x/cargo.lock": ""}, 2}, // the crate, which is no member, and the lock
		"a lock in another case in a member":    {map[string]string{"Cargo.toml": members, "Cargo.lock": cratesLock, "a/Cargo.toml": crate, "a/cargo.lock": ""}, 1},
	} {
		root := t.TempDir()
		for rel, content := range c.files {
			write(t, root, rel, content)
		}
		_, sum := scan(t, New(Config{Pack: cratesPack(t)}), root)
		if sum.Unsupported != c.want {
			t.Errorf("%s: %d unsupported, want %d", name, sum.Unsupported, c.want)
		}
	}
	// A workspace manifest above that is a link or too large is not read: the
	// member below it is not covered. The manifest itself is, by its lock.
	for name, put := range map[string]func(t *testing.T, root string){
		"a link": func(t *testing.T, root string) {
			elsewhere := t.TempDir()
			write(t, elsewhere, "Cargo.toml", members)
			if err := os.Symlink(filepath.Join(elsewhere, "Cargo.toml"), filepath.Join(root, "Cargo.toml")); err != nil {
				t.Fatal(err)
			}
		},
		"too large": func(t *testing.T, root string) { sparse(t, root, "Cargo.toml", 100<<20) },
	} {
		root := t.TempDir()
		put(t, root)
		write(t, root, "Cargo.lock", cratesLock)
		write(t, root, "a/Cargo.toml", crate)
		_, sum := scan(t, New(Config{Pack: cratesPack(t)}), root)
		if sum.Unsupported != 1 || sum.NotRegular != 0 || sum.TooLarge != 0 {
			t.Errorf("%s above: summary = %+v, want one unsupported and nothing skipped", name, sum)
		}
	}
	// A manifest alone fails the engine: nothing was read, and zero findings
	// would look clean.
	root := t.TempDir()
	write(t, root, "Cargo.toml", "[package]\nname = \"fake-app\"\n")
	if _, _, err := New(Config{Pack: cratesPack(t)}).Scan(context.Background(), root); err != errUnsupported {
		t.Errorf("a manifest and no lock = %v, want %v", err, errUnsupported)
	}
}

// A crate that cargo vendor wrote is no member of the workspace. It is covered
// when a lock above it gives it, at that version, with a source.
func TestVendoredCratesAreCoveredByTheLock(t *testing.T) {
	const (
		root     = "[package]\nname = \"fake-app\"\nversion = \"0.1.0\"\n\n[workspace]\nmembers = [\"a\"]\n"
		checksum = `{"files": {}, "package": null}`
	)
	crate := func(name, version string) string {
		return "[package]\nedition = \"2021\"\nname = \"" + name + "\"\nversion = \"" + version + "\"\n"
	}
	for name, c := range map[string]struct {
		files map[string]string // beside the manifest and the lock of the workspace
		want  int
	}{
		"a crate of the lock":               {map[string]string{"vendor/fake-crate/Cargo.toml": crate("fake-crate", "1.4.1"), "vendor/fake-crate/.cargo-checksum.json": checksum}, 0},
		"a crate from git":                  {map[string]string{"vendor/fake-git/Cargo.toml": crate("fake-git", "1.0.0"), "vendor/fake-git/.cargo-checksum.json": checksum}, 0},
		"in another folder, further down":   {map[string]string{"third/party/x/Cargo.toml": crate("fake-crate", "1.4.1"), "third/party/x/.cargo-checksum.json": checksum}, 0},
		"vendor excluded":                   {map[string]string{"Cargo.toml": root + "exclude = [\"vendor\"]\n", "vendor/x/Cargo.toml": crate("fake-crate", "1.4.1"), "vendor/x/.cargo-checksum.json": checksum}, 0},
		"a workspace of its own":            {map[string]string{"vendor/x/Cargo.toml": crate("fake-crate", "1.4.1") + "[workspace]\n", "vendor/x/.cargo-checksum.json": checksum}, 0},
		"a key with an escape further down": {map[string]string{"vendor/x/Cargo.toml": crate("fake-crate", "1.4.1") + "[target.\"cfg(target_os = \\\"windows\\\")\".dependencies]\nfake-a = \"1\"\n", "vendor/x/.cargo-checksum.json": checksum}, 0},
		"another version":                   {map[string]string{"vendor/x/Cargo.toml": crate("fake-crate", "1.4.0"), "vendor/x/.cargo-checksum.json": checksum}, 1},
		"not in the lock":                   {map[string]string{"vendor/x/Cargo.toml": crate("fake-other", "1.4.1"), "vendor/x/.cargo-checksum.json": checksum}, 1},
		"no version":                        {map[string]string{"vendor/x/Cargo.toml": "[package]\nname = \"fake-crate\"\n", "vendor/x/.cargo-checksum.json": checksum}, 1},
		"no checksum file":                  {map[string]string{"vendor/x/Cargo.toml": crate("fake-crate", "1.4.1")}, 1},
		"without a source in the lock":      {map[string]string{"vendor/x/Cargo.toml": crate("fake-app", "0.1.0"), "vendor/x/.cargo-checksum.json": checksum}, 1},
		"beside a path crate of that name": {map[string]string{"Cargo.lock": cratesLock + "\n[[package]]\nname = \"fake-crate\"\nversion = \"0.1.0\"\n",
			"z/Cargo.toml": crate("fake-crate", "0.1.0"), "vendor/x/Cargo.toml": crate("fake-crate", "1.4.1"), "vendor/x/.cargo-checksum.json": checksum}, 0},
	} {
		dir := t.TempDir()
		write(t, dir, "Cargo.toml", root)
		write(t, dir, "Cargo.lock", cratesLock)
		for rel, content := range c.files {
			write(t, dir, rel, content)
		}
		fs, sum := scan(t, New(Config{Pack: cratesPack(t)}), dir)
		if len(fs) != 1 || sum.Unsupported != c.want || sum.Installed != 1-c.want {
			t.Errorf("%s: %d findings, %d unsupported, %d installed; want the one of the lock, %d and %d", name, len(fs), sum.Unsupported, sum.Installed, c.want, 1-c.want)
		}
	}
	// A lock beside the folder, and none above it, covers nothing.
	dir := t.TempDir()
	write(t, dir, "app/Cargo.toml", root)
	write(t, dir, "app/Cargo.lock", cratesLock)
	write(t, dir, "vendor/x/Cargo.toml", crate("fake-crate", "1.4.1"))
	write(t, dir, "vendor/x/.cargo-checksum.json", checksum)
	if _, sum := scan(t, New(Config{Pack: cratesPack(t)}), dir); sum.Unsupported != 1 {
		t.Errorf("a lock that is not above: %d unsupported, want 1", sum.Unsupported)
	}
}

// The usual layout of cargo vendor: a crate ships a Cargo.lock of its own, and
// other files. Cargo uses none of them, so they say nothing of the project. In
// a crate that no lock above it gives they are read, as anywhere else.
func TestTheLockAVendoredCrateShipsIsNotRead(t *testing.T) {
	shipped := "[[package]]\nname = \"fake-crate\"\nversion = \"1.0.0\"\nsource = \"" + cratesSparse + "\"\n" // advCrates covers it
	for name, c := range map[string]struct {
		version                       string
		findings, files, installed, n int // n: unsupported
	}{
		"given by the lock above":     {"1.4.1", 1, 1, 1, 0},
		"not given by the lock above": {"1.4.0", 2, 2, 0, 1},
	} {
		root := t.TempDir()
		write(t, root, "Cargo.toml", "[package]\nname = \"fake-app\"\nversion = \"0.1.0\"\n")
		write(t, root, "Cargo.lock", cratesLock)
		write(t, root, "vendor/fake-crate/Cargo.toml", "[package]\nname = \"fake-crate\"\nversion = \""+c.version+"\"\n")
		write(t, root, "vendor/fake-crate/.cargo-checksum.json", `{"files": {}, "package": null}`)
		write(t, root, "vendor/fake-crate/Cargo.lock", shipped)
		write(t, root, "vendor/fake-crate/site/package.json", "{}")
		res, err := New(Config{Pack: cratesPack(t)}).Run(context.Background(), engine.Target{Root: root})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Findings) != c.findings || res.Counts[engine.CountFiles] != c.files || res.Counts[engine.CountInstalled] != c.installed || res.Counts[engine.CountUnsupported] != c.n {
			t.Errorf("%s: %d findings, counts %v; want %+v", name, len(res.Findings), res.Counts, c)
		}
		if want := []string{"vendor/fake-crate"}; c.installed == 1 && !slices.Equal(res.Installed, want) {
			t.Errorf("%s: named %v, want %v", name, res.Installed, want)
		}
	}
}

// go mod vendor copies every file beside a package, and below Go 1.17 the
// go.mod of each module. A module that modules.txt and the go.mod of the project
// both name is passed over; anything else in vendor is read.
func TestVendoredGoModulesArePassedOver(t *testing.T) {
	const modules = "# example.invalid/fake/mod v1.4.0\n## explicit\nexample.invalid/fake/mod\n# example.invalid/fake/other v1.0.0\nexample.invalid/fake/other\n"
	files := map[string]string{
		"go.mod":                                         modApp,
		"vendor/modules.txt":                             modules,
		"vendor/example.invalid/fake/mod/go.mod":         "module example.invalid/fake/mod\n\ngo 1.22\n\nrequire example.invalid/fake/deep v1.0.0\n",
		"vendor/example.invalid/fake/mod/package.json":   "{}",
		"vendor/example.invalid/fake/other/package.json": "{}", // go.mod does not name it
	}
	for name, c := range map[string]struct {
		without                string
		pkgs                   []string
		unsupported, installed int
	}{
		"vendored":            {"", []string{"example.invalid/fake/mod@v1.4.0"}, 1, 1},
		"no modules.txt":      {"vendor/modules.txt", []string{"example.invalid/fake/mod@v1.4.0", "example.invalid/fake/deep@v1.0.0"}, 2, 0},
		"no go.mod beside it": {"go.mod", []string{"example.invalid/fake/deep@v1.0.0"}, 2, 0},
	} {
		root := t.TempDir()
		for rel, content := range files {
			if rel != c.without {
				write(t, root, rel, content)
			}
		}
		var sum Summary
		pkgs, m, err := readLockfiles(context.Background(), root, 1<<20, &sum)
		if err != nil || !slices.Equal(names(pkgs), c.pkgs) || sum.Unsupported != c.unsupported || sum.Installed != c.installed || len(m.copies) != c.installed {
			t.Errorf("%s: %v, %+v, passed over %v, %v; want %v, %d unsupported, %d installed", name, names(pkgs), sum, m.copies, err, c.pkgs, c.unsupported, c.installed)
		}
	}
}

// What the packages in a Python virtual environment ship says nothing of the
// project, and is passed over where pip puts it. Everything else in the folder
// of the environment is read, as a project may keep its own files there.
func TestVirtualEnvironments(t *testing.T) {
	const (
		home  = "home = /usr/bin\n"
		lock  = `{"lockfileVersion": 3, "packages": {"node_modules/fake-a": {"version": "1.2.3"}}}`
		pin   = "fake-py==1.0\n"
		fills = "lib/python3.12/site-packages/fake_lab/package.json"
	)
	for name, c := range map[string]struct {
		files       map[string]string
		pkgs        []string
		envs        []string // passed over, and a requirements file speaks for it
		unsupported []string
	}{
		"requirements beside it":          {map[string]string{"requirements.txt": pin, ".venv/pyvenv.cfg": home, ".venv/" + fills: "{}"}, []string{"fake-py@1.0"}, []string{".venv"}, nil},
		"requirements above it":           {map[string]string{"requirements.txt": pin, "a/b/env/pyvenv.cfg": home, "a/b/env/" + fills: "{}"}, []string{"fake-py@1.0"}, []string{"a/b/env"}, nil},
		"a requirements folder beside it": {map[string]string{"requirements/dev.txt": pin, ".venv/pyvenv.cfg": home, ".venv/" + fills: "{}"}, []string{"fake-py@1.0"}, []string{".venv"}, nil},
		"every folder pip fills, once": {map[string]string{"requirements.txt": pin, "e/pyvenv.cfg": home, "e/" + fills: "{}", "e/lib64/pypy3.10/site-packages/x/uv.lock": "",
			"e/share/jupyter/lab/staging/package.json": "{}", "e/share/jupyter/lab/staging/yarn.lock": "x"}, []string{"fake-py@1.0"}, []string{"e"}, nil},
		"the layout of Windows": {map[string]string{"requirements.txt": pin, "e/pyvenv.cfg": home, "e/Lib/site-packages/x/package.json": "{}"}, []string{"fake-py@1.0"}, []string{"e"}, nil},
		"made in the folder of the project": {map[string]string{"backend/pyvenv.cfg": home, "backend/" + fills: "{}", "backend/requirements.txt": pin, "backend/package-lock.json": lock,
			"backend/lib/own/uv.lock": "", "backend/share/own/package-lock.json": lock}, []string{"fake-a@1.2.3", "fake-py@1.0", "fake-a@1.2.3"}, []string{"backend"}, []string{"backend/lib/own/uv.lock"}},
		"the scan root": {map[string]string{"pyvenv.cfg": home, fills: "{}", "requirements.txt": pin}, []string{"fake-py@1.0"}, []string{"lib/python3.12/site-packages"}, nil},
		"no requirements file": {map[string]string{"go.mod": modApp, ".venv/pyvenv.cfg": home, ".venv/" + fills: "{}", ".venv/share/jupyter/x/package.json": "{}"},
			[]string{"example.invalid/fake/mod@v1.4.0"}, nil, []string{".venv"}},
		"requirements in another folder":               {map[string]string{"web/requirements.txt": pin, "api/env/pyvenv.cfg": home, "api/env/" + fills: "{}"}, []string{"fake-py@1.0"}, nil, []string{"api/env"}},
		"requirements further down":                    {map[string]string{"b/requirements.txt": pin, ".venv/pyvenv.cfg": home, ".venv/" + fills: "{}"}, []string{"fake-py@1.0"}, []string{".venv"}, nil},
		"requirements two levels down":                 {map[string]string{"a/x/y/requirements.txt": pin, "a/.venv/pyvenv.cfg": home, "a/.venv/" + fills: "{}"}, []string{"fake-py@1.0"}, []string{"a/.venv"}, nil},
		"requirements beside the folder that holds it": {map[string]string{"b/requirements.txt": pin, "a/.venv/pyvenv.cfg": home, "a/.venv/" + fills: "{}"}, []string{"fake-py@1.0"}, nil, []string{"a/.venv"}},
		"requirements inside another environment": {map[string]string{"b/requirements.txt": pin, "b/pyvenv.cfg": home, "b/" + fills: "{}", ".venv/pyvenv.cfg": home, ".venv/" + fills: "{}"},
			[]string{"fake-py@1.0"}, []string{"b"}, []string{".venv"}},
		"requirements further down in it": {map[string]string{"e/src/requirements.txt": pin, "e/pyvenv.cfg": home, "e/" + fills: "{}"}, []string{"fake-py@1.0"}, nil, []string{"e"}},
		"requirements of an installed package": {map[string]string{"package-lock.json": lock, "node_modules/x/requirements.txt": pin, ".venv/pyvenv.cfg": home, ".venv/" + fills: "{}"},
			[]string{"fake-a@1.2.3"}, nil, []string{".venv"}},
		"requirements of a package in it": {map[string]string{"go.mod": modApp, "e/pyvenv.cfg": home, "e/lib/python3.12/site-packages/x/requirements.txt": pin}, []string{"example.invalid/fake/mod@v1.4.0"}, nil, []string{"e"}},
		"the scan root, no requirements":  {map[string]string{"go.mod": modApp, "pyvenv.cfg": home, fills: "{}"}, []string{"example.invalid/fake/mod@v1.4.0"}, nil, []string{"lib/python3.12/site-packages"}},
		"a marker without a home":         {map[string]string{"requirements.txt": pin, "e/pyvenv.cfg": "version = 3.12\n", "e/" + fills: "{}"}, []string{"fake-py@1.0"}, nil, []string{"e/" + fills}},
		"an environment with no packages": {map[string]string{"go.mod": modApp, "e/pyvenv.cfg": home}, []string{"example.invalid/fake/mod@v1.4.0"}, nil, nil},
		"site-packages in another place":  {map[string]string{"requirements.txt": pin, "e/pyvenv.cfg": home, "e/site-packages/package.json": "{}"}, []string{"fake-py@1.0"}, nil, []string{"e/site-packages/package.json"}},
	} {
		root := t.TempDir()
		for rel, content := range c.files {
			write(t, root, rel, content)
		}
		var sum Summary
		pkgs, m, err := readLockfiles(context.Background(), root, 1<<20, &sum)
		if err != nil || !slices.Equal(names(pkgs), c.pkgs) || !slices.Equal(m.envs, c.envs) || sum.Installed != len(c.envs) || !slices.Equal(m.unsupported, c.unsupported) || sum.Unsupported != len(c.unsupported) {
			t.Errorf("%s: %v, %+v, environments %v, unsupported %v, %v; want %+v", name, names(pkgs), sum, m.envs, m.unsupported, err, c)
		}
	}
}

// At most ten folders that were passed over are named, and environments are
// named before the others, as no lockfile gives what is in them.
func TestEnvironmentsAreNamedFirst(t *testing.T) {
	root, pack := t.TempDir(), cratesPack(t)
	write(t, pack, "py.json", `{"id": "GHSA-fake-py", "affected": [{"package": {"ecosystem": "PyPI", "name": "fake-other"}, "versions": ["1.0"]}]}`)
	write(t, root, "Cargo.lock", cratesLock)
	write(t, root, "requirements.txt", "fake-py==1.0\n")
	write(t, root, "more/requirements-dev.txt", "fake-py==1.0\n")
	want := []string{"z1", "z2"}
	for _, env := range want {
		write(t, root, env+"/pyvenv.cfg", "home = /usr/bin\n")
		write(t, root, env+"/lib/python3.12/site-packages/x/package.json", "{}")
	}
	for i := range 11 {
		dir := fmt.Sprintf("vendor/c%02d", i)
		write(t, root, dir+"/Cargo.toml", "[package]\nname = \"fake-crate\"\nversion = \"1.4.1\"\n")
		write(t, root, dir+"/.cargo-checksum.json", "{}")
		if len(want) < engine.MaxInstalled {
			want = append(want, dir)
		}
	}
	res, err := New(Config{Pack: pack}).Run(context.Background(), engine.Target{Root: root})
	if err != nil || res.Counts[engine.CountInstalled] != 13 || !slices.Equal(res.Installed, want) {
		t.Errorf("%d passed over, named %v, %v; want 13 and %v", res.Counts[engine.CountInstalled], res.Installed, err, want)
	}
	// Both files speak for both environments, and each counts once.
	if want := (engine.Pins{File: "more/requirements-dev.txt", More: 1}); res.Pins != want {
		t.Errorf("requirements files %+v, want %+v", res.Pins, want)
	}
}

// The go.mod beside a vendor folder speaks for it, and no other.
func TestAnotherModuleDoesNotSpeakForAVendorFolder(t *testing.T) {
	root := t.TempDir()
	write(t, root, "a/go.mod", modApp)
	write(t, root, "b/go.mod", "module example.invalid/fake/b\n\ngo 1.22\n")
	write(t, root, "b/vendor/modules.txt", "# example.invalid/fake/mod v1.4.0\n")
	write(t, root, "b/vendor/example.invalid/fake/mod/package.json", "{}")
	var sum Summary
	if _, m, err := readLockfiles(context.Background(), root, 1<<20, &sum); err != nil || sum.Installed != 0 || !slices.Equal(m.unsupported, []string{"b/vendor/example.invalid/fake/mod/package.json"}) {
		t.Errorf("%+v, unsupported %v, %v; want the package.json read", sum, m.unsupported, err)
	}
}

// What was not read is named, sorted, and at most ten are.
func TestUnsupportedFilesAreNamed(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", modApp)
	write(t, root, "web/package.json", "{}")
	write(t, root, "rust/Cargo.toml", "[package]\nname = \"fake-app\"\n")
	write(t, root, "php/composer.json", "{}")
	write(t, root, "b/yarn.lock", "\n")
	pack := t.TempDir()
	write(t, pack, "go.json", advGo)
	names := func() ([]string, int) {
		t.Helper()
		res, err := New(Config{Pack: pack}).Run(context.Background(), engine.Target{Root: root})
		if err != nil {
			t.Fatal(err)
		}
		return res.Unsupported, res.Counts[engine.CountUnsupported]
	}
	if got, n := names(); n != 4 || !slices.Equal(got, []string{"b/yarn.lock", "php/composer.json", "rust/Cargo.toml", "web/package.json"}) {
		t.Errorf("%d unsupported, named %v", n, got)
	}
	for i := range 11 {
		write(t, root, fmt.Sprintf("a%02d/uv.lock", i), "")
	}
	if got, n := names(); n != 15 || len(got) != engine.MaxUnsupported || got[0] != "a00/uv.lock" || got[9] != "a09/uv.lock" {
		t.Errorf("%d unsupported, named %v; want 15 and the first ten", n, got)
	}
}

// A settings file of Cargo that may make it use other crates than the lock
// gives is counted once, wherever Cargo may be started to read it. The lock
// is read all the same.
func TestCargoSettingsThatMoveCratesAreUnresolved(t *testing.T) {
	const moves, plain = "paths = [\"../fake\"]\n", "[source.crates-io]\nreplace-with = \"vendored\"\n"
	for name, c := range map[string]struct {
		files map[string]string
		want  int
	}{
		"none":                          {nil, 0},
		"a replaced source":             {map[string]string{"app/.cargo/config.toml": plain}, 0},
		"beside the lock":               {map[string]string{"app/.cargo/config.toml": moves}, 1},
		"by its old name":               {map[string]string{"app/.cargo/config": moves}, 1},
		"by both names":                 {map[string]string{"app/.cargo/config": moves, "app/.cargo/config.toml": moves}, 1},
		"above the lock":                {map[string]string{".cargo/config.toml": moves}, 1},
		"below the lock":                {map[string]string{"app/crates/a/.cargo/config.toml": moves}, 1},
		"beside the folder of the lock": {map[string]string{"other/.cargo/config.toml": moves, "app2/.cargo/config.toml": moves}, 0},
		"another file of the folder":    {map[string]string{"app/.cargo/audit.toml": moves}, 0},
		"a file that does not parse":    {map[string]string{"app/.cargo/config.toml": "[build\n"}, 1},
	} {
		root := t.TempDir()
		write(t, root, "app/Cargo.lock", cratesLock)
		for rel, content := range c.files {
			write(t, root, rel, content)
		}
		fs, sum := scan(t, New(Config{Pack: cratesPack(t)}), root)
		if len(fs) != 1 || sum.Unresolved != c.want || sum.Unsupported != 0 {
			t.Errorf("%s: %d findings, %+v; want 1 finding and %d unresolved", name, len(fs), sum, c.want)
		}
	}
	// A link is not read, as a file or as the folder, so it is not known.
	elsewhere := t.TempDir()
	write(t, elsewhere, "config.toml", plain)
	for at, target := range map[string]string{"app/.cargo": elsewhere, "app/.cargo/config.toml": filepath.Join(elsewhere, "config.toml")} {
		root := t.TempDir()
		write(t, root, "app/Cargo.lock", cratesLock)
		p := filepath.Join(root, filepath.FromSlash(at))
		if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o755), os.Symlink(target, p)); err != nil {
			t.Fatal(err)
		}
		if _, sum := scan(t, New(Config{Pack: cratesPack(t)}), root); sum.Unresolved != 1 || sum.NotRegular != 0 {
			t.Errorf("a link at %s: %+v, want one unresolved", at, sum)
		}
	}
}

// A Cargo.lock that cannot be read fails the scan, even where other
// lockfiles were read: it is never taken for a lock with no packages.
func TestCargoLockThatCannotBeReadFailsTheScan(t *testing.T) {
	pack := t.TempDir()
	write(t, pack, "crates.json", advCrates)
	write(t, pack, "go.json", advGo)
	for name, src := range map[string]string{
		"not TOML":       "{\"packages\": []}\n",
		"empty":          "",
		"a new version":  "version = 5\n[[package]]\nname = \"fake-crate\"\nversion = \"1.4.1\"\nsource = \"" + cratesSparse + "\"\n",
		"a bad version":  "[[package]]\nname = \"fake-crate\"\nversion = \"^1.4\"\nsource = \"" + cratesSparse + "\"\n",
		"a package gone": "[[package]]\nname = \"fake-crate\"\nsource = \"" + cratesSparse + "\"\n",
	} {
		root := t.TempDir()
		write(t, root, "go.mod", modApp)
		write(t, root, "rust/Cargo.lock", src)
		if fs, _, err := New(Config{Pack: pack}).Scan(context.Background(), root); err != errCargo || fs != nil {
			t.Errorf("%s: Scan = %v, %v; want %v", name, fs, err, errCargo)
		}
	}
}

// A Cargo.lock over the size limit or a link is counted and not read; with
// no other lockfile read, the scan fails.
func TestCargoLockSkippedFails(t *testing.T) {
	pack := cratesPack(t)
	root := t.TempDir()
	sparse(t, root, "Cargo.lock", 100<<20)
	if _, _, err := New(Config{Pack: pack}).Scan(context.Background(), root); err != errSkipped {
		t.Errorf("too large: %v, want %v", err, errSkipped)
	}
	root = t.TempDir()
	target := filepath.Join(t.TempDir(), "Cargo.lock")
	write(t, filepath.Dir(target), "Cargo.lock", cratesLock)
	if err := os.Symlink(target, filepath.Join(root, "Cargo.lock")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := New(Config{Pack: pack}).Scan(context.Background(), root); err != errSkipped {
		t.Errorf("a link: %v, want %v", err, errSkipped)
	}
	// Beside a lockfile that was read, the skipped one is counted.
	root = t.TempDir()
	write(t, root, "go.mod", modApp)
	sparse(t, root, "rust/Cargo.lock", 100<<20)
	goPack := t.TempDir()
	write(t, goPack, "go.json", advGo)
	_, sum := scan(t, New(Config{Pack: goPack}), root)
	if sum.TooLarge != 1 || sum.Files != 1 {
		t.Errorf("summary = %+v, want one too large and one read", sum)
	}
}

// A pack with no advisory for crates.io, or one whose ecosystems leave it out,
// fails the engine when a Cargo.lock was read: it could find nothing there.
func TestCargoLockNeedsTheCratesIOData(t *testing.T) {
	root := t.TempDir()
	write(t, root, "Cargo.lock", cratesLock)
	npmOnly := t.TempDir()
	write(t, npmOnly, "a.json", advNPM)
	if _, _, err := New(Config{Pack: npmOnly}).Scan(context.Background(), root); err != errPackEcosystem {
		t.Errorf("a pack of npm only = %v, want %v", err, errPackEcosystem)
	}
	if _, _, err := New(Config{Pack: cratesPack(t), Ecosystems: []string{"Go", "npm", "Maven", "PyPI", "Packagist"}}).Scan(context.Background(), root); err != errPackEcosystem {
		t.Errorf("ecosystems without crates.io = %v, want %v", err, errPackEcosystem)
	}
	if fs, _ := scan(t, New(Config{Pack: cratesPack(t), Ecosystems: []string{"crates.io"}}), root); len(fs) != 1 {
		t.Errorf("with crates.io: %d findings, want 1", len(fs))
	}
}
