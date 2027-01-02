package dependency

import (
	"bytes"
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

	"github.com/sgnd/cops/internal/engine"
	"github.com/sgnd/cops/internal/finding"
	"github.com/sgnd/cops/internal/openfile"
)

// The scan's errors. They are fixed text: no path, no content.
var (
	errRoot     = errors.New("dependency engine: the scan root is not a folder")
	errWalk     = errors.New("dependency engine: a folder under the scan root cannot be read")
	errRead     = errors.New("dependency engine: a lockfile cannot be read")
	errPath     = errors.New("dependency engine: a file path cannot be made relative to the scan root")
	errNoPack   = errors.New("dependency engine: no advisory data is given")
	errPackRoot = errors.New("dependency engine: the advisory data pack is not a folder")
	errPackLink = errors.New("dependency engine: the advisory data pack is a link")
	errPackRead = errors.New("dependency engine: a folder or file of the advisory data pack cannot be read")
	errPackNone = errors.New("dependency engine: the advisory data pack holds no advisory that parses")
	errMerge    = errors.New("dependency engine: two findings with one ID do not merge")

	errUnsupported   = errors.New("dependency engine: no lockfile was read, and the scan root has manifests or lockfiles the engine does not read")
	errSkipped       = errors.New("dependency engine: no lockfile was read, and lockfiles were skipped for their size or as links")
	errPackEcosystem = errors.New("dependency engine: the advisory data pack has no advisory for the ecosystem of a lockfile that was read")

	// ErrPackMixed is for a file of the advisories of one ecosystem of which
	// fewer than half of the entries name it.
	ErrPackMixed = errors.New("dependency engine: fewer than half of the entries of an advisory file name its ecosystem")
)

// lockfileNames are the files the walk reads by their name, and the ecosystem
// of each. The requirements files of pip are read by a pattern
// (requirementsFile).
var lockfileNames = map[string]string{
	"go.mod":            ecosystemGo,
	"package-lock.json": ecosystemNPM, "npm-shrinkwrap.json": ecosystemNPM,
	"pnpm-lock.yaml": ecosystemNPM, "yarn.lock": ecosystemNPM,
	"pom.xml":       ecosystemMaven,
	"composer.lock": ecosystemPackagist,
	"Cargo.lock":    ecosystemCratesIO,
}

// lockfileFold maps the lower case of each name above to the name itself, so
// that a lockfile the engine reads, written in another case, is told from it.
var lockfileFold = func() map[string]string {
	m := make(map[string]string, len(lockfileNames))
	for n := range lockfileNames {
		m[strings.ToLower(n)] = n
	}
	return m
}()

// lockfileEcosystem says whether the engine reads the file at rel, and the
// ecosystem of what it holds.
func lockfileEcosystem(rel string) (string, bool) {
	if eco, ok := lockfileNames[path.Base(rel)]; ok {
		return eco, true
	}
	if requirementsFile(rel) {
		return ecosystemPyPI, true
	}
	return "", false
}

// requirementsFile says whether the file at rel is a requirements file of pip,
// by its name: requirements*.txt and *requirements.txt, and any .txt file
// under a folder named requirements, without case.
func requirementsFile(rel string) bool {
	rel = filepath.ToSlash(rel)
	name := strings.ToLower(path.Base(rel))
	if path.Ext(name) != ".txt" {
		return false
	}
	if strings.HasPrefix(name, "requirements") || strings.HasSuffix(name, "requirements.txt") {
		return true
	}
	for _, dir := range strings.Split(strings.ToLower(path.Dir(rel)), "/") {
		if dir == "requirements" {
			return true
		}
	}
	return false
}

// unsupportedNames are manifests and lockfiles the engine does not read
// yet, in lower case. Each one the walk meets is counted, so a scan that
// left them out says so. unsupportedFile adds the patterns. A Cargo.toml of
// that exact name is left to the walk, which counts it unless a Cargo.lock
// covers it; it is here for the same name in another case.
var unsupportedNames = map[string]bool{
	"bun.lock": true, "bun.lockb": true, "deno.lock": true, "cargo.toml": true,
	"pipfile": true, "pipfile.lock": true, "poetry.lock": true, "pyproject.toml": true,
	"uv.lock": true, "pdm.lock": true, "setup.py": true, "setup.cfg": true,
	"gemfile": true, "gemfile.lock": true, "gems.rb": true, "gems.locked": true,
	"build.gradle": true, "build.gradle.kts": true, "gradle.lockfile": true,
	"packages.config": true, "packages.lock.json": true, "paket.lock": true, "paket.dependencies": true,
	"mix.exs": true, "mix.lock": true, "pubspec.yaml": true, "pubspec.lock": true,
	"package.swift": true, "package.resolved": true, "podfile": true, "podfile.lock": true,
	"conanfile.txt": true, "conanfile.py": true, "conan.lock": true, "vcpkg.json": true,
	"go.work": true, "gopkg.lock": true, "glide.lock": true, "directory.packages.props": true,
	"build.sbt": true, "deps.edn": true, "environment.yml": true,
}

// unsupportedFile says whether the file at rel, relative to the scan
// root, is a manifest or lockfile the engine does not read yet. Names
// match without case. Patterns: *.csproj, *.fsproj, *.vbproj, *.gemspec,
// pnpm-lock.<branch>.yaml. A lockfile the engine reads, named in another
// case, is not read, so it counts here. The requirements files are read, in
// any case, so they do not.
func unsupportedFile(rel string) bool {
	rel = filepath.ToSlash(rel)
	base := path.Base(rel)
	name := strings.ToLower(base)
	if exact, known := lockfileFold[name]; known {
		return base != exact
	}
	if unsupportedNames[name] {
		return true
	}
	if strings.HasPrefix(name, "pnpm-lock.") && strings.HasSuffix(name, ".yaml") {
		return true // pnpm-lock.<branch>.yaml
	}
	switch path.Ext(name) {
	case ".csproj", ".fsproj", ".vbproj", ".gemspec":
		return true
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
	fs, sum, _, err := e.scan(ctx, root, new(leftOut))
	return fs, sum, err
}

// leftOut names what a scan left out, the first of each sort, sorted.
type leftOut struct {
	noEnd       []string // the advisories Summary.NoEnd counts, at most engine.MaxNoEnd
	unsupported []string // the files Summary.Unsupported counts, at most engine.MaxUnsupported
}

// firstFiles are the first engine.MaxUnsupported of files, sorted. One whose
// name the report cannot hold is counted and not named.
func firstFiles(files []string) []string {
	out := slices.DeleteFunc(slices.Clone(files), func(f string) bool { return !engine.InstalledFolder(f) })
	slices.Sort(out)
	return out[:min(len(out), engine.MaxUnsupported)]
}

// scan is Scan, and names the file or folder an error is about, relative to
// root, or "" when it is about none. It names in left what it left out.
func (e *Engine) scan(ctx context.Context, root string, left *leftOut) (_ []finding.Finding, _ Summary, file string, _ error) {
	if e.err != nil {
		return nil, Summary{}, "", e.err
	}
	if e.pack == "" {
		return nil, Summary{}, "", errNoPack
	}
	var sum Summary
	pkgs, met, err := readLockfiles(ctx, root, e.maxLock, &sum)
	if err != nil {
		return nil, Summary{}, met.failed, err
	}
	// Nothing read while something was found is not a clean scan.
	if sum.Files == 0 && sum.TooLarge+sum.NotRegular > 0 {
		return nil, Summary{}, met.skipped, errSkipped
	}
	if sum.Files == 0 && sum.Unsupported > 0 {
		return nil, Summary{}, met.unsupported[0], errUnsupported // what counts one names it
	}
	if sum.Files == 0 {
		return nil, sum, "", nil // no package to look up
	}
	left.unsupported = firstFiles(met.unsupported)
	p, err := e.load(ctx, pkgs, met.goMods, &sum)
	if err != nil {
		return nil, Summary{}, "", err
	}
	for _, eco := range sortedKeys(met.read) {
		if p.perEco[eco] == 0 || (e.ecos != nil && !slices.Contains(e.ecos, eco)) {
			return nil, Summary{}, met.read[eco], errPackEcosystem
		}
	}
	var set finding.Set
	for _, pkg := range pkgs {
		if err := ctx.Err(); err != nil {
			return nil, Summary{}, "", err
		}
		match := p.match
		switch {
		case pkg.Ecosystem == ecosystemGo && pkg.Name == goStdlib:
			match = p.matchGo // for both packages of Go itself
		case pkg.Ecosystem == ecosystemGo && pkg.Name == goToolchain:
			continue
		}
		if err := match(pkg, &set); err != nil {
			return nil, Summary{}, "", err
		}
	}
	sum.Unreadable += len(p.unclear)
	sum.NoEnd = len(p.endless)
	left.noEnd = sortedKeys(p.endless)[:min(len(p.endless), engine.MaxNoEnd)]
	return set.List(), sum, "", nil
}

// hit is an advisory that covers a package, and the version that fixes it.
type hit struct {
	a     *advisory
	fix   string
	below bool // only an entry about a package of the module covers it
}

// match adds a finding for each advisory that covers pkg.
func (p *pack) match(pkg Package, set *finding.Set) error {
	hits, err := p.hits(pkg)
	if err != nil {
		return err
	}
	for _, h := range hits {
		f, err := p.newFinding(pkg, h.a, h.fix)
		if err != nil {
			return err
		}
		if h.below {
			f.Confidence = finding.ConfidenceMedium
		}
		if err := set.Add(f); err != nil {
			return errMerge
		}
	}
	return nil
}

// hits are the advisories that cover pkg, without those another one tells.
func (p *pack) hits(pkg Package) ([]hit, error) {
	v, err := parseVersionIn(pkg.Ecosystem, pkg.Version)
	if err != nil {
		return nil, errRead // the readers have checked it; this does not happen
	}
	var all []hit
	for _, a := range p.index[key(pkg.Ecosystem, pkg.Name)] {
		h := hit{a: a, below: true}
		covers, unclear, endless := false, false, false
		for _, af := range a.affected {
			if af.ecosystem != pkg.Ecosystem || af.name != pkg.Name {
				continue
			}
			in, f := af.affects(v)
			switch {
			case in && af.endless:
				endless = true
				continue
			case in && af.unclear:
				unclear = true
				continue
			}
			covers = covers || in
			h.below = h.below && (af.below || !in)
			if in && f != "" && (h.fix == "" || compareVersion(mustParseIn(pkg.Ecosystem, f), mustParseIn(pkg.Ecosystem, h.fix)) < 0) {
				h.fix = f
			}
		}
		switch {
		case covers:
			all = append(all, h)
		case unclear:
			p.unclear[a.id] = true
		case endless:
			p.endless[a.id] = true
		}
	}
	var out []hit
	for _, h := range all {
		if slices.ContainsFunc(all, func(o hit) bool { return told(h.a, o.a) }) {
			continue
		}
		// Another entry that names the module itself, and is told by this one,
		// makes it as sure.
		h.below = h.below && !slices.ContainsFunc(all, func(o hit) bool { return !o.below && told(o.a, h.a) })
		out = append(out, h)
	}
	return out, nil
}

// told says whether GitHub's advisory o tells the same as a, so that a need
// not be a finding of its own: one of the two names the other, and o is not
// less severe and has every CVE of a. GitHub's are kept since they have a severity. Two that only
// share a third name stay apart, and malware is not told by an advisory
// that does not call it so.
func told(a, o *advisory) bool {
	return strings.HasPrefix(o.id, "GHSA-") && !strings.HasPrefix(a.id, "GHSA-") && o.severity >= a.severity && (o.malware || !a.malware) &&
		!slices.ContainsFunc(a.cves, func(c string) bool { return !slices.Contains(o.cves, c) }) &&
		(slices.Contains(a.aliases, o.id) || slices.Contains(o.aliases, a.id))
}

// newFinding builds the finding of package p and advisory a. The place of
// its ID is the lockfile; the content is the ecosystem, name, version and
// advisory ID, so the same package in two lockfiles is two findings.
func (d *pack) newFinding(p Package, a *advisory, fix string) (finding.Finding, error) {
	content := strings.Join([]string{p.Ecosystem, p.Name, p.Version, a.id}, "\x00")
	id, err := finding.ID(finding.KindDependency, a.id, p.File, content)
	if err != nil {
		return finding.Finding{}, errPath
	}
	cve, kev, epss := d.threat(a)
	cwe := ""
	if a.malware {
		cwe = finding.CWEMalware
	}
	return finding.Finding{
		ID:         id,
		Kind:       finding.KindDependency,
		Rule:       a.id,
		Severity:   a.severity,
		Confidence: finding.ConfidenceHigh,
		Engines:    []string{Name},
		CVE:        cve,
		Locations:  []finding.Location{{File: p.File, Package: p.Name, Version: p.Version}},
		Title:      a.title,
		Fix:        fixText(p.Ecosystem, p.Version, fix, a.malware),
		CWE:        cwe,
		KEV:        kev,
		EPSS:       epss,
		Reachable:  finding.ReachableUnknown,
		Status:     finding.StatusNew,
	}, nil
}

// met names files the walk met, relative to the root, so an error can say
// which one it is about. Each is the first of its sort, where it is not a list.
type met struct {
	read        map[string]string // a lockfile that was read, by ecosystem
	failed      string            // the lockfile or folder that stopped the walk
	skipped     string            // a lockfile that is a link or over the size limit
	unsupported []string          // the manifests and lockfiles that are not read, all of them
	goMods      map[string]bool   // the Go modules the go.mod files name
}

// first sets at to rel when it names nothing yet.
func first(at *string, rel string) {
	if *at == "" {
		*at = rel
	}
}

// readLockfiles walks root and reads every lockfile. The packages come
// back sorted, each once per lockfile, with the files it met, also on an
// error. Manifests and lockfiles it does not read are counted.
func readLockfiles(ctx context.Context, root string, max int64, sum *Summary) ([]Package, met, error) {
	m := met{read: map[string]string{}}
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() {
		return nil, m, errRoot
	}
	clean := filepath.Clean(root)
	below, err := openfile.Root(clean)
	if err != nil {
		return nil, m, errRoot
	}
	defer below.Close()
	rr := rootReader{below, max}
	sib := newSiblings(rr.read)
	sib.kind = rr.kind
	m.goMods = sib.goMods
	var pkgs []Package
	installed := newInstalled(sib)
	lockDirs := map[string]bool{}     // folders, relative to root, with an npm lockfile
	var manifests []string            // folders, relative to root, with a package.json
	composerDirs := map[string]bool{} // folders, relative to root, with a composer.lock
	var composerManifests []string    // folders, relative to root, with a composer.json
	cargoDirs := map[string]bool{}    // folders, relative to root, with a Cargo.lock
	var cargoManifests []string       // folders, relative to root, with a Cargo.toml
	var cargoConfigs []string         // folders, relative to root, with a .cargo folder, or a link of that name
	// A pom is read after the walk: which .mvn folders count for it depends on
	// every pom that may build it as a module (mavenUserOf).
	var poms []walked
	readOne := func(w walked, eco string) error {
		before := *sum
		got, err := readLockfile(w.p, w.rel, eco, w.d, max, sib, sum)
		switch {
		case err == errGoSum:
			m.failed = path.Join(path.Dir(w.rel), "go.sum")
			return err
		case err != nil:
			m.failed = w.rel
			return err
		case sum.Files > before.Files:
			if m.read[eco] == "" {
				m.read[eco] = w.rel
			}
		case sum.TooLarge > before.TooLarge:
			first(&m.skipped, w.rel)
		default:
			m.unsupported = append(m.unsupported, w.rel)
		}
		pkgs = append(pkgs, got...)
		return nil
	}
	walkErr := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		rel, rerr := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if err != nil {
			m.failed = rel
			return errWalk
		}
		if rerr != nil {
			return errPath
		}
		if d.Name() == ".cargo" && (d.IsDir() || d.Type()&fs.ModeSymlink != 0) {
			cargoConfigs = append(cargoConfigs, path.Dir(rel))
		}
		if d.IsDir() {
			// node_modules and the root's .git are skipped. testdata
			// and fixture folders are walked: a repository's own test data
			// may hold real manifests, so their lockfiles give findings and
			// their package.json files count as unsupported. That fails
			// closed; a list of folders to leave out is a later change.
			// A vendor folder made by go mod vendor holds no go.mod (only
			// the packages and modules.txt, which is not read; the go.mod
			// at the root lists the same versions). A go.mod copied into
			// vendor by hand is read like any other and can only add
			// findings.
			// What composer install puts in its vendor-dir is passed over
			// too: the composer.lock gives the version of every package in
			// it. The vendor-dir is the folder below it that the
			// composer.json beside that lock names, once Composer has filled
			// it (composer/installed.json); in it, only composer/, bin/ and
			// the folder of each package of the lock are passed over, and
			// anything else in it is read.
			// node_modules is the folder npm, pnpm and Yarn fill from the
			// lockfile of its folder or of one above it; one with no such
			// lockfile holds packages that no lockfile gives, and counts as
			// unsupported once.
			switch {
			case d.Name() == ".git" && filepath.Dir(p) == clean:
				return fs.SkipDir
			case d.Name() == "node_modules":
				if !npmLockAbove(path.Dir(rel), sib) {
					sum.Unsupported++
					m.unsupported = append(m.unsupported, rel)
				}
				return fs.SkipDir
			case installed.Folder(p, rel):
				return fs.SkipDir
			}
			return nil
		}
		name := d.Name()
		eco, known := lockfileEcosystem(rel)
		if !known && name != "package.json" && name != "composer.json" && name != "Cargo.toml" && !unsupportedFile(rel) {
			return nil
		}
		if npmLockNames[name] {
			lockDirs[path.Dir(rel)] = true
		}
		if name == "composer.lock" {
			composerDirs[path.Dir(rel)] = true
		}
		if name == "Cargo.lock" {
			cargoDirs[path.Dir(rel)] = true
		}
		switch {
		case name == "package.json":
			manifests = append(manifests, path.Dir(rel))
			return nil
		case name == "composer.json":
			composerManifests = append(composerManifests, path.Dir(rel))
			return nil
		case name == "Cargo.toml":
			cargoManifests = append(cargoManifests, path.Dir(rel))
			return nil
		case !known:
			sum.Unsupported++
			m.unsupported = append(m.unsupported, rel)
			return nil
		}
		if name == "pom.xml" {
			sib.pomFiles = append(sib.pomFiles, rel)
		}
		switch {
		case !d.Type().IsRegular():
			sum.NotRegular++
			first(&m.skipped, rel)
			return nil
		case eco == ecosystemMaven:
			poms = append(poms, walked{p, rel, d}) // read once every pom is known
			return nil
		}
		return readOne(walked{p, rel, d}, eco)
	})
	if walkErr == nil {
		slices.Sort(sib.pomFiles)
		for _, w := range poms {
			if walkErr = ctx.Err(); walkErr != nil {
				break
			}
			if walkErr = readOne(w, ecosystemMaven); walkErr != nil {
				break
			}
		}
	}
	if walkErr != nil {
		if cerr := ctx.Err(); cerr != nil {
			return nil, m, cerr
		}
		return nil, m, walkErr
	}
	for _, dir := range manifests {
		if !locked(dir, lockDirs) {
			sum.Unsupported++
			m.unsupported = append(m.unsupported, path.Join(dir, "package.json"))
		}
	}
	for _, dir := range composerManifests {
		if !composerDirs[dir] { // composer.lock is in the folder of its composer.json
			sum.Unsupported++
			m.unsupported = append(m.unsupported, path.Join(dir, "composer.json"))
		}
	}
	manifestDirs := make(map[string]bool, len(cargoManifests))
	for _, dir := range cargoManifests {
		manifestDirs[dir] = true
	}
	workspaces := map[string]cargoManifest{}
	workspaceOf := func(dir string) cargoManifest {
		m, seen := workspaces[dir]
		if !seen {
			var counted Summary // the manifest itself is counted as unsupported, not as skipped
			if src, ok := sib.read(path.Join(dir, "Cargo.toml"), &counted); ok {
				m = cargoWorkspace(src)
			}
			workspaces[dir] = m
		}
		return m
	}
	cargoLocks := map[string]cargoLock{} // by the folder of a Cargo.lock
	lockOf := func(dir string) cargoLock {
		l, seen := cargoLocks[dir]
		if !seen {
			var counted Summary // the walk has counted the lock
			src, _ := sib.read(path.Join(dir, "Cargo.lock"), &counted)
			l = readCargoLock(src)
			cargoLocks[dir] = l
		}
		return l
	}
	// vendored says whether cargo vendor wrote the crate in dir, and a lock above
	// gives that crate, at that version, with a source: its advisories are then
	// looked up through the lock. Such a crate is no member of a workspace.
	vendored := func(dir string) bool {
		if sib.kindOf(path.Join(dir, ".cargo-checksum.json")) != kindFile {
			return false
		}
		var counted Summary
		src, _ := sib.read(path.Join(dir, "Cargo.toml"), &counted)
		name, version := cargoPackage(src)
		if name == "" || version == "" {
			return false
		}
		for dir != "." {
			if dir = path.Dir(dir); cargoDirs[dir] && lockOf(dir).sourced[cargoAt(name, version)] {
				return true
			}
		}
		return false
	}
	var own []string               // the folders of the manifests that are not vendored
	named := map[string][]string{} // of those, by the name of their package
	for _, dir := range cargoManifests {
		if vendored(dir) {
			continue
		}
		own = append(own, dir)
		if name := workspaceOf(dir).name; name != "" {
			named[name] = append(named[name], dir)
		}
	}
	local := func(lock, from string) bool {
		name := workspaceOf(from).name
		// The name says nothing when another manifest there has it too: one of
		// the two is a copy. One with its own lock, or one that is excluded, is
		// not there.
		return lockOf(lock).local[name] && !slices.ContainsFunc(named[name], func(dir string) bool {
			return dir != from && pathUnder(dir, lock) &&
				(dir == lock || !cargoDirs[dir] && !workspaceOf(lock).excludes(cargoBelow(dir, lock)))
		})
	}
	for _, dir := range own {
		if !cargoCovered(dir, cargoDirs, manifestDirs, workspaceOf, local) {
			sum.Unsupported++
			m.unsupported = append(m.unsupported, path.Join(dir, "Cargo.toml"))
		}
	}
	for _, dir := range cargoConfigs {
		if cargoConfigUnclear(dir, cargoDirs, sib) {
			sum.Unresolved++
		}
	}
	slices.SortFunc(pkgs, comparePackage)
	pkgs = slices.CompactFunc(pkgs, func(a, b Package) bool { return comparePackage(a, b) == 0 })
	sum.Packages = len(pkgs)
	return pkgs, m, nil
}

// walked is a file the walk met: its path, its path relative to the root and
// its entry.
type walked struct {
	p, rel string
	d      fs.DirEntry
}

// npmLockAbove says whether dir, or a folder above it inside the scan root,
// has an npm lockfile, looked at on the disk: the walk may not have met it
// yet.
func npmLockAbove(dir string, sib *siblings) bool {
	for {
		for name := range npmLockNames {
			if sib.kindOf(path.Join(dir, name)) != kindNone {
				return true
			}
		}
		if dir == "." {
			return false
		}
		dir = path.Dir(dir)
	}
}

// regularFile says whether p is a regular file, not a link.
func regularFile(p string) bool {
	info, err := os.Lstat(p)
	return err == nil && info.Mode().IsRegular()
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

// cargoCovered says whether the Cargo.toml in dir is covered by a Cargo.lock:
// the one beside it, whatever the manifest says; or, when the manifest
// declares no [workspace], the one beside the nearest manifest above it that
// declares [workspace], when dir is a member there: its "exclude" does not leave
// it out, and its "members" lists it or that lock names its package as one
// without a source and no other manifest there has that name (local). Cargo does not build another crate there, so the
// lock says nothing of it. A manifest on the way whose workspace is not known
// covers nothing. dir is relative to the root, "." for the root; locks and
// manifests are the folders with a Cargo.lock and with a Cargo.toml.
func cargoCovered(dir string, locks, manifests map[string]bool, workspaceOf func(string) cargoManifest, local func(lock, from string) bool) bool {
	if locks[dir] {
		return true
	}
	for from := dir; ; {
		if manifests[dir] {
			switch m := workspaceOf(dir); {
			case !m.known:
				return false
			case m.declared:
				rel := cargoBelow(from, dir)
				return locks[dir] && !m.excludes(rel) && (m.lists(rel) || local(dir, from))
			}
		}
		if dir == "." {
			return false
		}
		dir = path.Dir(dir)
	}
}

// cargoBelow is the path of the folder dir below the folder of a workspace.
func cargoBelow(dir, workspace string) string { return strings.TrimPrefix(dir, workspace+"/") }

// cargoConfigUnclear says whether the settings files in the .cargo folder of
// dir may make Cargo use other crates than a Cargo.lock gives. Cargo reads the
// .cargo folder of the folder it is started in and of every folder above it,
// so they count for a lock in dir, below it or above it; locks are the
// folders with one. A settings file that cannot be read counts as well.
func cargoConfigUnclear(dir string, locks map[string]bool, sib *siblings) bool {
	near := false
	for lock := range locks {
		near = near || pathUnder(lock, dir) || pathUnder(dir, lock)
	}
	if !near {
		return false
	}
	for _, name := range []string{"config.toml", "config"} { // the second is its name before Cargo 1.39
		rel := path.Join(dir, ".cargo", name)
		if sib.kindOf(rel) == kindNone {
			continue
		}
		var counted Summary // it is counted as unresolved, not as skipped
		if src, ok := sib.read(rel, &counted); !ok || !cargoConfigPlain(src) {
			return true
		}
	}
	return false
}

func comparePackage(a, b Package) int {
	return cmp.Or(cmp.Compare(a.File, b.File), cmp.Compare(a.Ecosystem, b.Ecosystem),
		cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version))
}

// readLockfile reads one lockfile of ecosystem eco, and for go.mod the go.sum
// beside it. sib reads the files that a requirements file or a pom names.
func readLockfile(p, rel, eco string, d fs.DirEntry, max int64, sib *siblings, sum *Summary) ([]Package, error) {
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
	if d.Name() == "yarn.lock" && len(bytes.TrimSpace(src)) == 0 {
		// Made by hand to mark the root of a project: it says nothing about
		// its packages.
		sum.Unsupported++
		return nil, nil
	}
	if _, ok := requirementsText(src); eco == ecosystemPyPI && !ok {
		sum.Unsupported++ // UTF-16 or another text: nothing of it is known
		return nil, nil
	}
	sum.Files++
	switch eco {
	case ecosystemPyPI:
		return requirementsPackages(src, rel, sib, sum), nil
	case ecosystemMaven:
		return mavenPackages(src, rel, sib, sum)
	}
	var read func([]byte, string, *Summary) ([]Package, error)
	switch d.Name() {
	case "composer.lock":
		read = composerPackages
	case "Cargo.lock":
		read = cargoPackages
	case "package-lock.json", "npm-shrinkwrap.json":
		read = npmPackages
	case "pnpm-lock.yaml":
		read = pnpmPackages
	case "yarn.lock":
		read = yarnPackages
	}
	if read != nil {
		pkgs, err := read(src, rel, sum)
		if err == nil && lockfilePassedOver(rel, sib) {
			sum.Unresolved++ // the package manager may not read this lockfile
		}
		return pkgs, err
	}
	mf, err := parseGoMod(src)
	if err != nil {
		return nil, err
	}
	var goSum map[string][]string
	if !prunedGraph(mf.goLine) {
		if goSum, err = readGoSum(filepath.Join(filepath.Dir(p), "go.sum"), max, sum); err != nil {
			return nil, errGoSum
		}
	}
	for _, p := range goModules(mf, goSum) {
		sib.goMods[p] = true
	}
	return append(goPackages(mf, goSum, rel, sum), goItself(mf, rel, sum)...), nil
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
	f, err := openfile.Open(p)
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

// rootReader reads the files a file names, below the scan root. It opens
// them through the root (os.Root), so a path with "..", a link that leads out
// and an absolute path cannot reach a file outside, and reads a regular file
// of at most max bytes: a link is counted as not regular, a file over the limit
// as too large.
type rootReader struct {
	root *os.Root
	max  int64
}

func (r rootReader) read(rel string, s *Summary) ([]byte, bool) {
	if !belowRoot(rel) {
		return nil, false
	}
	name := filepath.FromSlash(rel)
	info, err := r.root.Lstat(name)
	switch {
	case err != nil:
		return nil, false // not there, or leads out of the root
	case !info.Mode().IsRegular():
		s.NotRegular++
		return nil, false
	}
	f, err := openfile.In(r.root, name)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	now, err := f.Stat()
	if err != nil || !now.Mode().IsRegular() || !os.SameFile(info, now) {
		return nil, false
	}
	b, err := io.ReadAll(io.LimitReader(f, r.max+1))
	if err != nil {
		return nil, false
	}
	if int64(len(b)) > r.max {
		s.TooLarge++
		return nil, false
	}
	return b, true
}

// kind is what is at rel below the root. A link is followed inside the root,
// as the package managers follow it; one that leads out, or that cannot be
// looked at, is kindOther.
func (r rootReader) kind(rel string) fileKind {
	if !belowRoot(rel) {
		return kindOther
	}
	name := filepath.FromSlash(rel)
	info, err := r.root.Lstat(name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return kindNone
	case err != nil:
		return kindOther
	case info.Mode()&fs.ModeSymlink != 0:
		if info, err = r.root.Stat(name); err != nil {
			return kindOther
		}
	}
	switch {
	case info.Mode().IsRegular():
		return kindFile
	case info.IsDir():
		return kindDir
	}
	return kindOther
}

// belowRoot says whether rel is a path of forward slashes that names a file
// below the root.
func belowRoot(rel string) bool {
	return rel != "" && rel != "." && rel != ".." && !strings.HasPrefix(rel, "../") && !path.IsAbs(rel) && !strings.ContainsAny(rel, "\\:\x00")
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
