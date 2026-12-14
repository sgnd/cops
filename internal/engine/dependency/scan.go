package dependency

import (
	"cmp"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/sgnd/cops/internal/finding"
)

// The scan's errors. They are fixed text: no path, no content.
var (
	errRoot     = errors.New("dependency engine: the scan root is not a folder")
	errWalk     = errors.New("dependency engine: a folder under the scan root cannot be read")
	errRead     = errors.New("dependency engine: a lockfile cannot be read")
	errPath     = errors.New("dependency engine: a file path cannot be made relative to the scan root")
	errNoPack   = errors.New("dependency engine: no advisory data pack is set, and fetching the data is not supported")
	errPackRoot = errors.New("dependency engine: the advisory data pack is not a folder")
	errPackRead = errors.New("dependency engine: a folder or file of the advisory data pack cannot be read")
	errPackNone = errors.New("dependency engine: the advisory data pack holds no advisory that parses")
	errMerge    = errors.New("dependency engine: two findings with one ID do not merge")

	errUnsupported   = errors.New("dependency engine: no lockfile was read, and the scan root has manifests or lockfiles the engine does not read")
	errSkipped       = errors.New("dependency engine: no lockfile was read, and lockfiles were skipped for their size or as links")
	errPackEcosystem = errors.New("dependency engine: the advisory data pack has no advisory for the ecosystem of a lockfile that was read")
)

// lockfileNames are the files the walk reads, and the ecosystem of each.
var lockfileNames = map[string]string{"go.mod": ecosystemGo, "package-lock.json": ecosystemNPM, "npm-shrinkwrap.json": ecosystemNPM}

// unsupportedNames are manifests and lockfiles the engine does not read
// yet, in lower case. Each one the walk meets is counted, so a scan that
// left them out says so. unsupportedFile adds the patterns.
var unsupportedNames = map[string]bool{
	"yarn.lock": true, "pnpm-lock.yaml": true, "bun.lock": true, "bun.lockb": true, "deno.lock": true,
	"cargo.toml": true, "cargo.lock": true,
	"pipfile": true, "pipfile.lock": true, "poetry.lock": true, "pyproject.toml": true,
	"uv.lock": true, "pdm.lock": true, "setup.py": true, "setup.cfg": true,
	"gemfile": true, "gemfile.lock": true, "gems.rb": true, "gems.locked": true,
	"composer.json": true, "composer.lock": true,
	"pom.xml": true, "build.gradle": true, "build.gradle.kts": true, "gradle.lockfile": true,
	"packages.config": true, "packages.lock.json": true, "paket.lock": true, "paket.dependencies": true,
	"mix.exs": true, "mix.lock": true, "pubspec.yaml": true, "pubspec.lock": true,
	"package.swift": true, "package.resolved": true, "podfile": true, "podfile.lock": true,
	"conanfile.txt": true, "conanfile.py": true, "conan.lock": true, "vcpkg.json": true,
	"go.work": true, "gopkg.lock": true, "glide.lock": true, "directory.packages.props": true,
	"build.sbt": true, "deps.edn": true, "environment.yml": true,
}

// unsupportedFile says whether the file at rel, relative to the scan
// root, is a manifest or lockfile the engine does not read yet. Names
// match without case. Patterns: requirements*.txt, any .txt under a
// folder named requirements, and *.csproj, *.fsproj, *.vbproj, *.gemspec. A
// lockfile the engine reads, named in another case, is not read, so it
// counts here.
func unsupportedFile(rel string) bool {
	rel = filepath.ToSlash(rel)
	base := path.Base(rel)
	name := strings.ToLower(base)
	if _, known := lockfileNames[name]; known {
		return base != name
	}
	if unsupportedNames[name] {
		return true
	}
	switch path.Ext(name) {
	case ".csproj", ".fsproj", ".vbproj", ".gemspec":
		return true
	case ".txt":
		if strings.HasPrefix(name, "requirements") {
			return true
		}
		for _, dir := range strings.Split(strings.ToLower(path.Dir(rel)), "/") {
			if dir == "requirements" {
				return true
			}
		}
	}
	return false
}

// npmLockNames are the lockfiles of a package.json, read or not: a
// package.json with none in its folder or a folder above it is counted
// as unsupported.
var npmLockNames = map[string]bool{
	"package-lock.json": true, "npm-shrinkwrap.json": true, "yarn.lock": true,
	"pnpm-lock.yaml": true, "bun.lock": true, "bun.lockb": true,
}

// Scan loads the pack, reads the lockfiles under root and returns the
// findings, merged by ID and sorted, and the summary. An error means the
// scan did not finish: it returns no findings.
func (e *Engine) Scan(ctx context.Context, root string) ([]finding.Finding, Summary, error) {
	if e.err != nil {
		return nil, Summary{}, e.err
	}
	if e.pack == "" {
		return nil, Summary{}, errNoPack
	}
	var sum Summary
	index, perEco, err := loadPack(ctx, e.pack, e.maxAdv, &sum)
	if err != nil {
		return nil, Summary{}, err
	}
	packSkips := sum.TooLarge + sum.NotRegular // the pack's links, before the walk
	pkgs, read, err := readLockfiles(ctx, root, e.maxLock, &sum)
	if err != nil {
		return nil, Summary{}, err
	}
	// Nothing read while something was found is not a clean scan.
	if sum.Files == 0 && sum.TooLarge+sum.NotRegular > packSkips {
		return nil, Summary{}, errSkipped
	}
	if sum.Files == 0 && sum.Unsupported > 0 {
		return nil, Summary{}, errUnsupported
	}
	for eco := range read {
		if perEco[eco] == 0 {
			return nil, Summary{}, errPackEcosystem
		}
	}
	var set finding.Set
	for _, p := range pkgs {
		if err := ctx.Err(); err != nil {
			return nil, Summary{}, err
		}
		if err := matchPackage(p, index[p.Ecosystem+"\x00"+p.Name], &set); err != nil {
			return nil, Summary{}, err
		}
	}
	return set.List(), sum, nil
}

// matchPackage adds a finding for each advisory that covers p.
func matchPackage(p Package, advs []*advisory, set *finding.Set) error {
	v, err := parseVersion(p.Version)
	if err != nil {
		return errRead // the readers have checked it; this does not happen
	}
	for _, a := range advs {
		hit, fix := false, ""
		for _, af := range a.affected {
			if af.ecosystem != p.Ecosystem || af.name != p.Name {
				continue
			}
			h, f := af.affects(v)
			hit = hit || h
			if h && f != "" && (fix == "" || compareVersion(mustParse(f), mustParse(fix)) < 0) {
				fix = f
			}
		}
		if !hit {
			continue
		}
		f, err := newFinding(p, a, fix)
		if err != nil {
			return err
		}
		if err := set.Add(f); err != nil {
			return errMerge
		}
	}
	return nil
}

// mustParse parses a version that has passed parseVersion before.
func mustParse(s string) version {
	v, _ := parseVersion(s)
	return v
}

// newFinding builds the finding of package p and advisory a. The place of
// its ID is the lockfile; the content is the ecosystem, name, version and
// advisory ID, so the same package in two lockfiles is two findings.
func newFinding(p Package, a *advisory, fix string) (finding.Finding, error) {
	content := strings.Join([]string{p.Ecosystem, p.Name, p.Version, a.id}, "\x00")
	id, err := finding.ID(finding.KindDependency, a.id, p.File, content)
	if err != nil {
		return finding.Finding{}, errPath
	}
	return finding.Finding{
		ID:         id,
		Kind:       finding.KindDependency,
		Rule:       a.id,
		Severity:   a.severity,
		Confidence: finding.ConfidenceHigh,
		Engines:    []string{Name},
		CVE:        a.cve,
		Locations:  []finding.Location{{File: p.File, Package: p.Name, Version: p.Version}},
		Title:      a.title,
		Fix:        fixText(p.Ecosystem, fix),
		Reachable:  finding.ReachableUnknown,
		Status:     finding.StatusNew,
	}, nil
}

// readLockfiles walks root and reads every lockfile. The packages come
// back sorted, each once per lockfile, with the ecosystems of the
// lockfiles read. Manifests and lockfiles it does not read are counted.
func readLockfiles(ctx context.Context, root string, max int64, sum *Summary) ([]Package, map[string]bool, error) {
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() {
		return nil, nil, errRoot
	}
	clean := filepath.Clean(root)
	var pkgs []Package
	read := map[string]bool{}
	lockDirs := map[string]bool{} // folders, relative to root, with an npm lockfile
	var manifests []string        // folders, relative to root, with a package.json
	walkErr := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if err != nil {
			return errWalk
		}
		if d.IsDir() {
			// Only node_modules and the root's .git are skipped. testdata
			// and fixture folders are walked: a repository's own test data
			// may hold real manifests, so their lockfiles give findings and
			// their package.json files count as unsupported. That fails
			// closed; a list of folders to leave out is a later change.
			// A vendor folder made by go mod vendor holds no go.mod (only
			// the packages and modules.txt, which is not read; the go.mod
			// at the root lists the same versions). A go.mod copied into
			// vendor by hand is read like any other and can only add
			// findings.
			if d.Name() == "node_modules" || (d.Name() == ".git" && filepath.Dir(p) == clean) {
				return fs.SkipDir
			}
			return nil
		}
		name := d.Name()
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return errPath
		}
		rel = filepath.ToSlash(rel)
		eco, known := lockfileNames[name]
		if !known && name != "package.json" && !unsupportedFile(rel) {
			return nil
		}
		if npmLockNames[name] {
			lockDirs[path.Dir(rel)] = true
		}
		switch {
		case name == "package.json":
			manifests = append(manifests, path.Dir(rel))
			return nil
		case !known:
			sum.Unsupported++
			return nil
		case !d.Type().IsRegular():
			sum.NotRegular++
			return nil
		}
		files := sum.Files
		got, err := readLockfile(p, rel, d, max, sum)
		if err != nil {
			return err
		}
		if sum.Files > files {
			read[eco] = true
		}
		pkgs = append(pkgs, got...)
		return nil
	})
	if walkErr != nil {
		if cerr := ctx.Err(); cerr != nil {
			return nil, nil, cerr
		}
		return nil, nil, walkErr
	}
	for _, dir := range manifests {
		if !locked(dir, lockDirs) {
			sum.Unsupported++
		}
	}
	slices.SortFunc(pkgs, comparePackage)
	pkgs = slices.CompactFunc(pkgs, func(a, b Package) bool { return comparePackage(a, b) == 0 })
	sum.Packages = len(pkgs)
	return pkgs, read, nil
}

// locked says whether dir, or a folder above it inside the scan root, has
// an npm lockfile. dir is relative to the root, "." for the root.
func locked(dir string, lockDirs map[string]bool) bool {
	for {
		if lockDirs[dir] {
			return true
		}
		if dir == "." {
			return false
		}
		dir = path.Dir(dir)
	}
}

func comparePackage(a, b Package) int {
	return cmp.Or(cmp.Compare(a.File, b.File), cmp.Compare(a.Ecosystem, b.Ecosystem),
		cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version))
}

// readLockfile reads one lockfile, and for go.mod the go.sum beside it.
func readLockfile(p, rel string, d fs.DirEntry, max int64, sum *Summary) ([]Package, error) {
	info, err := d.Info()
	if err != nil {
		return nil, errRead
	}
	if info.Size() > max {
		sum.TooLarge++
		return nil, nil
	}
	src, ok, err := readRegular(p, info, max)
	if err != nil {
		return nil, errRead
	}
	if !ok {
		sum.TooLarge++
		return nil, nil
	}
	sum.Files++
	if d.Name() != "go.mod" {
		return npmPackages(src, rel, sum)
	}
	mf, err := parseGoMod(src)
	if err != nil {
		return nil, err
	}
	var goSum map[string][]string
	if !prunedGraph(mf.goLine) {
		if goSum, err = readGoSum(filepath.Join(filepath.Dir(p), "go.sum"), max, sum); err != nil {
			return nil, err
		}
	}
	return goPackages(mf, goSum, rel, sum), nil
}

// readGoSum reads the go.sum file at p, if there is one. A go.sum that is
// not a regular file, or is too large, is counted and not read.
func readGoSum(p string, max int64, sum *Summary) (map[string][]string, error) {
	info, err := os.Lstat(p)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, nil
	case err != nil:
		return nil, errRead
	case !info.Mode().IsRegular():
		sum.NotRegular++
		return nil, nil
	case info.Size() > max:
		sum.TooLarge++
		return nil, nil
	}
	src, ok, err := readRegular(p, info, max)
	if err != nil {
		return nil, errRead
	}
	if !ok {
		sum.TooLarge++
		return nil, nil
	}
	sum.Files++
	return parseGoSum(src)
}

// readRegular reads the file at p, which the walk saw as info. It refuses
// a file that was swapped for another (a link, say) since the walk, and
// says false when the file grew past max.
func readRegular(p string, info fs.FileInfo, max int64) ([]byte, bool, error) {
	if again, err := os.Lstat(p); err != nil || !again.Mode().IsRegular() || !os.SameFile(info, again) {
		return nil, false, errRead
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, false, errRead
	}
	defer f.Close()
	now, err := f.Stat()
	if err != nil || !now.Mode().IsRegular() || !os.SameFile(info, now) {
		return nil, false, errRead
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, false, errRead
	}
	if int64(len(b)) > max {
		return nil, false, nil
	}
	return b, true, nil
}

// loadPack reads every .json file under the pack folder and indexes the
// advisories by ecosystem and package name, and counts the advisories of
// each ecosystem. Files are read in path order, so the index is the same
// on every run. A link in the pack, to a file or a folder, is counted as
// not regular and not followed.
func loadPack(ctx context.Context, dir string, max int64, sum *Summary) (map[string][]*advisory, map[string]int, error) {
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return nil, nil, errPackRoot
	}
	index := map[string][]*advisory{}
	perEco := map[string]int{}
	walkErr := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if err != nil {
			return errPackRead
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			sum.NotRegular++
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".json") {
			return nil
		}
		a, err := readAdvisory(p, d, max)
		if err != nil {
			if errors.Is(err, errPackRead) {
				return err
			}
			sum.Unreadable++
			return nil
		}
		sum.Advisories++
		seen := map[string]bool{}
		for _, af := range a.affected {
			k := af.ecosystem + "\x00" + af.name
			if !seen[af.ecosystem] {
				seen[af.ecosystem] = true
				perEco[af.ecosystem]++
			}
			if !seen[k] {
				seen[k] = true
				index[k] = append(index[k], a)
			}
		}
		return nil
	})
	if walkErr != nil {
		if cerr := ctx.Err(); cerr != nil {
			return nil, nil, cerr
		}
		return nil, nil, walkErr
	}
	if sum.Advisories == 0 {
		return nil, nil, errPackNone
	}
	return index, perEco, nil
}

// errUnusable marks an advisory file that is counted and not used.
var errUnusable = errors.New("dependency engine: an advisory file is not used")

// readAdvisory reads and parses one regular advisory file. A file over
// max is unusable; one that cannot be opened stops the load.
func readAdvisory(p string, d fs.DirEntry, max int64) (*advisory, error) {
	info, err := d.Info()
	if err != nil {
		return nil, errPackRead
	}
	if info.Size() > max {
		return nil, errUnusable
	}
	src, ok, err := readRegular(p, info, max)
	if err != nil {
		return nil, errPackRead
	}
	if !ok {
		return nil, errUnusable
	}
	return parseAdvisory(src)
}

// sortedKeys returns the keys of m in order.
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
