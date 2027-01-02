package dependency

import (
	"bytes"
	"cmp"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
)

var (
	errGoMod = errors.New("dependency engine: a go.mod or go.sum file does not parse")
	errGoSum = errors.New("dependency engine: a go.sum file cannot be read or does not parse")
)

// modulePathRe is the shape of a module path the engine takes: ASCII
// letters, digits and "-._~+", in elements split by single slashes. A
// path with "." or ".." as an element is refused in goPath.
var modulePathRe = regexp.MustCompile(`^[A-Za-z0-9._~+-]+(/[A-Za-z0-9._~+-]+)*$`)

const maxModulePath = 500

// goPath checks a module path: Go's own check, and the shape above.
func goPath(p string) bool {
	if len(p) > maxModulePath || !modulePathRe.MatchString(p) || module.CheckPath(p) != nil {
		return false
	}
	for _, e := range strings.Split(p, "/") {
		if e == "." || e == ".." {
			return false
		}
	}
	return true
}

// goVersion checks a module version: a valid, canonical semantic version
// with its "v", as Go writes it, that the engine's comparison reads too.
func goVersion(v string) bool {
	if !semver.IsValid(v) || semver.Canonical(v) != strings.TrimSuffix(v, "+incompatible") {
		return false
	}
	_, err := parseVersion(v)
	return err == nil
}

// goRequire is one module a go.mod file needs.
type goRequire struct {
	path, version string
	indirect      bool
}

// goReplace is one replace directive. An empty newVersion means the new
// module is a folder on disk.
type goReplace struct {
	oldPath, oldVersion string
	newPath, newVersion string
}

// goModFile is what the engine reads from a go.mod file.
type goModFile struct {
	module    string // the path of the module itself, "" without one
	goLine    string // the version on the go line, "" without one
	toolchain string // the name on the toolchain line, "" without one
	requires  []goRequire
	replaces  []goReplace
}

// parseGoMod reads a go.mod file with Go's own parser, in its strict
// mode, so the engine reads exactly what the toolchain reads: an error
// there (a byte order mark, a second module line, an unknown directive)
// is an error here. Of what it parsed, the engine takes the go line, the
// toolchain line, the require directives and the replace directives, and checks each path
// and version again. Every error is the one fixed text: Go's message
// quotes the file.
func parseGoMod(src []byte) (goModFile, error) {
	f, err := modfile.Parse("go.mod", src, nil)
	if err != nil {
		return goModFile{}, errGoMod
	}
	var mf goModFile
	if f.Module != nil {
		mf.module = f.Module.Mod.Path
	}
	if f.Go != nil {
		mf.goLine = f.Go.Version
	}
	if f.Toolchain != nil {
		mf.toolchain = f.Toolchain.Name
	}
	for _, r := range f.Require {
		if !goPath(r.Mod.Path) || !goVersion(r.Mod.Version) {
			return goModFile{}, errGoMod
		}
		mf.requires = append(mf.requires, goRequire{r.Mod.Path, r.Mod.Version, r.Indirect})
	}
	for _, r := range f.Replace {
		rep := goReplace{oldPath: r.Old.Path, oldVersion: r.Old.Version, newPath: r.New.Path, newVersion: r.New.Version}
		if !goPath(rep.oldPath) || (rep.oldVersion != "" && !goVersion(rep.oldVersion)) {
			return goModFile{}, errGoMod
		}
		// A new module without a version is a folder; its path is never used.
		if rep.newVersion != "" && (!goPath(rep.newPath) || !goVersion(rep.newVersion)) {
			return goModFile{}, errGoMod
		}
		mf.replaces = append(mf.replaces, rep)
	}
	return mf, nil
}

// parseGoSum reads the modules of a go.sum file whose code was
// downloaded: lines "path version h1:hash", without the lines for a
// go.mod file alone. It gives every version of each module, once, in
// version order.
func parseGoSum(src []byte) (map[string][]string, error) {
	out := map[string][]string{}
	for _, raw := range bytes.Split(src, []byte("\n")) {
		f := strings.Fields(string(bytes.TrimSuffix(raw, []byte("\r"))))
		if len(f) == 0 {
			continue
		}
		if len(f) != 3 || !goPath(f[0]) || !strings.HasPrefix(f[2], "h1:") {
			return nil, errGoMod
		}
		if strings.HasSuffix(f[1], "/go.mod") {
			if !goVersion(strings.TrimSuffix(f[1], "/go.mod")) {
				return nil, errGoMod
			}
			continue
		}
		if !goVersion(f[1]) {
			return nil, errGoMod
		}
		if !slices.Contains(out[f[0]], f[1]) {
			out[f[0]] = append(out[f[0]], f[1])
		}
	}
	for _, vs := range out {
		slices.SortFunc(vs, func(a, b string) int { return compareVersion(mustParse(a), mustParse(b)) })
	}
	return out, nil
}

// prunedGraph says whether a go line is 1.17 or later: from then on
// go.mod lists every module the build needs, so go.sum is not read.
func prunedGraph(goLine string) bool {
	parts := strings.SplitN(goLine, ".", 3)
	if len(parts) < 2 {
		return false
	}
	major, err1 := strconv.Atoi(parts[0])
	digits := strings.IndexFunc(parts[1], func(r rune) bool { return r < '0' || r > '9' })
	if digits < 0 {
		digits = len(parts[1])
	}
	minor, err2 := strconv.Atoi(parts[1][:digits])
	if err1 != nil || err2 != nil {
		return false
	}
	return major > 1 || major == 1 && minor >= 17
}

// The names the Go database gives Go itself: the packages of the standard
// library, and the go command with its tools. No module has them: the path of
// one starts with a name that has a dot.
const (
	goStdlib    = "stdlib"
	goToolchain = "toolchain"
)

// goReleaseRe is a Go version: 1.22, 1.22.3 or 1.22rc1.
var goReleaseRe = regexp.MustCompile(`^([1-9][0-9]*\.(?:0|[1-9][0-9]*))(\.(?:0|[1-9][0-9]*))?(?:([a-z]+)([0-9]+))?$`)

// goRelease is a Go version as a semantic version, which is how the Go
// database writes it: 1.22rc1 is 1.22.0-rc.1. named says whether it names a
// release. From Go 1.21 on "1.22" does not, it is the language: in Go's own
// order it comes before every release of 1.22, and is 1.22.0-0 here. Before,
// "1.20" is the first release of 1.20. ver is "" for what is no
// version of Go's, such as one with the suffix of a changed toolchain.
func goRelease(s string) (ver string, named bool) {
	m := goReleaseRe.FindStringSubmatch(s)
	if m == nil {
		return "", false
	}
	ver = m[1] + cmp.Or(m[2], ".0")
	v, err := parseVersion(ver)
	if err != nil {
		return "", false // too long
	}
	named = m[2] != "" || m[3] != "" || compareVersion(v, mustParse("1.21.0")) < 0
	switch {
	case m[3] != "":
		ver += "-" + m[3] + "." + m[4]
	case !named:
		ver += "-0"
	}
	if _, err := parseVersion(ver); err != nil {
		return "", false // too long
	}
	return ver, named
}

// goLowest is the lowest Go release the go command builds the module with by
// what go.mod says: the later of its go line and its toolchain line. An older
// go command fetches that release, and a newer one is used as it is. Only the
// go line is enforced: with GOTOOLCHAIN=local, which is not in the file, the
// toolchain line is ignored, and a build may use an older Go than this. It is
// false when the file names no release.
func goLowest(mf goModFile) (string, bool) {
	ver, named := goRelease(mf.goLine)
	if mf.toolchain == "" || mf.toolchain == "default" {
		return ver, named
	}
	tool, toolNamed := goRelease(strings.TrimPrefix(mf.toolchain, "go"))
	switch {
	case tool == "":
		return "", false
	case ver == "" || compareVersion(mustParse(tool), mustParse(ver)) > 0:
		return tool, toolNamed
	}
	return ver, named
}

// goItself is the standard library and the toolchain as packages, at the
// release goLowest gives. A file that names none is counted.
func goItself(mf goModFile, file string, s *Summary) []Package {
	ver, ok := goLowest(mf)
	if !ok {
		s.GoUnknown++
		return nil
	}
	var out []Package
	for _, name := range []string{goStdlib, goToolchain} {
		out = append(out, Package{Ecosystem: ecosystemGo, Name: name, Version: ver, PURL: purlOf(ecosystemGo, name, ver), File: file})
	}
	return out
}

// goModules are the paths of the modules a go.mod file and its go.sum file
// name: the module itself, those it needs, and both sides of a replace. A
// package belongs to the one with the longest path.
func goModules(mf goModFile, sum map[string][]string) []string {
	paths := append(sortedKeys(sum), mf.module)
	for _, r := range mf.requires {
		paths = append(paths, r.path)
	}
	for _, r := range mf.replaces {
		paths = append(paths, r.oldPath)
		if r.newVersion != "" { // else it is a folder
			paths = append(paths, r.newPath)
		}
	}
	return paths
}

// goPackages turns a go.mod file, and its go.sum file when the go line is
// older than 1.17, into the modules to check. Before 1.17 go.mod's
// version is kept, and every version go.sum holds is checked too, for the
// modules go.mod lists and those it does not. Go does not use a go.sum
// line the build does not need, so such a line (left after a downgrade,
// or a decoy) can only add a finding, never hide the version that is
// built. A replace with a
// version swaps the module; a replace with a folder makes it a module
// that is not from a registry, counted and not matched.
func goPackages(mf goModFile, sum map[string][]string, file string, s *Summary) []Package {
	var reqs []goRequire
	old := !prunedGraph(mf.goLine)
	listed := map[string]bool{}
	for _, r := range mf.requires {
		listed[r.path] = true
		reqs = append(reqs, r)
		if !old {
			continue
		}
		for _, v := range sum[r.path] {
			if v != r.version {
				reqs = append(reqs, goRequire{r.path, v, true})
			}
		}
	}
	if old {
		for _, p := range sortedKeys(sum) {
			if !listed[p] {
				for _, v := range sum[p] {
					reqs = append(reqs, goRequire{p, v, true})
				}
			}
		}
	}
	var out []Package
	for _, r := range reqs {
		path, ver, local := goReplaced(mf.replaces, r.path, r.version)
		if local {
			s.NotRegistry++
			continue
		}
		out = append(out, Package{
			Ecosystem: ecosystemGo, Name: path, Version: ver,
			PURL: purlOf(ecosystemGo, path, ver), File: file, Indirect: r.indirect,
		})
	}
	return out
}

// goReplaced applies the replace directives, as Go does: one for this
// exact version wins over one for every version.
func goReplaced(rs []goReplace, path, ver string) (string, string, bool) {
	var hit *goReplace
	for i := range rs {
		r := &rs[i]
		if r.oldPath != path {
			continue
		}
		if r.oldVersion == ver {
			hit = r
			break
		}
		if r.oldVersion == "" {
			hit = r
		}
	}
	switch {
	case hit == nil:
		return path, ver, false
	case hit.newVersion == "":
		return "", "", true
	}
	return hit.newPath, hit.newVersion, false
}
