package dependency

import (
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// copies knows the folders below a scan root that hold copies of packages,
// which their package manager put there and the project does not read a
// lockfile of. What such a package ships beside its code, a Cargo.lock or a
// package.json of its own, says nothing of the project:
//
//   - a crate cargo vendor wrote, with a .cargo-checksum.json beside its
//     Cargo.toml, when a Cargo.lock above it gives it, at that version, with a
//     source. Cargo takes the versions from the lock of the project, and never
//     from the one a crate ships;
//   - a module go mod vendor wrote: a folder that vendor/modules.txt names, for
//     a module that the go.mod or go.sum beside vendor names. Every file beside
//     a package is copied, and below Go 1.17 the go.mod and go.sum as well;
//   - the folders of a Python virtual environment that pip fills (envOf). The
//     environment may be a folder of the project, so the rest of it is read.
//
// Any other copy is read like the rest of the folder.
type copies struct {
	sib     *siblings
	root    string          // the scan root
	modules map[string]bool // the folders of the modules in a vendor folder of Go
	passed  []string        // the crates and modules that were passed over

	isEnv    map[string]bool     // by folder: whether it is a virtual environment
	envs     map[string]string   // the environments of which a folder was passed over, and the name each has in a report
	required map[string][]string // the requirements files, by the folder each stands for
}

func newCopies(sib *siblings, root string) *copies {
	return &copies{sib: sib, root: root, modules: map[string]bool{}, isEnv: map[string]bool{}, envs: map[string]string{}, required: map[string][]string{}}
}

// folder says whether to pass over the folder at p, and keeps it; rel is its
// path below the scan root. Call it for every folder in the order
// filepath.WalkDir meets them: the go.mod beside a vendor folder has then been
// read. The scan root itself is never such a folder.
func (c *copies) folder(p, rel string) bool {
	if rel == "." {
		return false
	}
	if path.Base(rel) == "vendor" {
		c.goVendor(rel)
	}
	if c.modules[rel] || c.crate(p, rel) {
		c.passed = append(c.passed, rel)
		return true
	}
	env, ok := envOf(rel)
	if !ok || !c.environment(env) {
		return false
	}
	if _, seen := c.envs[env]; !seen {
		c.envs[env] = env
		if env == "." {
			c.envs[env] = rel // the scan root has no name
		}
	}
	return true
}

// requirements keeps that there is a requirements file at rel (speaksFor). One
// in a folder named requirements stands for the folder that holds that one.
func (c *copies) requirements(rel string) {
	dir := path.Dir(rel)
	for d := dir; d != "."; d = path.Dir(d) {
		if strings.EqualFold(path.Base(d), "requirements") {
			dir = path.Dir(d)
		}
	}
	c.required[dir] = append(c.required[dir], rel)
}

// count adds to sum and m what was passed over, when the walk is done. An
// environment that no requirements file speaks for holds packages that nothing
// gives, and counts as unsupported, as a node_modules folder does.
func (c *copies) count(sum *Summary, m *met) {
	m.copies = c.passed
	for _, env := range sortedKeys(c.envs) {
		given := false
		for dir, files := range c.required {
			if c.speaksFor(dir, env) {
				given = true
				m.pins = append(m.pins, files...)
			}
		}
		if given {
			m.envs = append(m.envs, c.envs[env])
		} else {
			sum.Unsupported++
			m.unsupported = append(m.unsupported, c.envs[env])
		}
	}
	slices.Sort(m.pins)
	m.pins = slices.Compact(m.pins) // one may speak for several
	sum.Installed += len(m.copies) + len(m.envs)
}

// speaksFor says whether a requirements file in dir may give the packages of
// the environment env: it is in the folder of the environment or above it, or
// anywhere below the folder that holds the environment, but not inside an
// environment there. A project often has its environment at the top and its
// requirements file further down.
func (c *copies) speaksFor(dir, env string) bool {
	if pathUnder(env, dir) {
		return true
	}
	if !pathUnder(dir, path.Dir(env)) {
		return false
	}
	for d := dir; d != path.Dir(env) && d != "."; d = path.Dir(d) {
		if c.environment(d) {
			return false
		}
	}
	return env != "." // what is below a scan root that is one is inside it
}

// envOf is the folder that is a virtual environment when rel is one of those
// pip fills there: lib/python3.N/site-packages (lib64 and PyPy too),
// Lib/site-packages on Windows, and share/jupyter, where packages put the
// sources of their extensions.
func envOf(rel string) (string, bool) {
	e := strings.Split(rel, "/")
	n := len(e)
	up := 0
	switch {
	case n > 2 && e[n-1] == "site-packages" && (e[n-3] == "lib" || e[n-3] == "lib64") && (strings.HasPrefix(e[n-2], "python") || strings.HasPrefix(e[n-2], "pypy")):
		up = 3
	case n > 1 && e[n-1] == "site-packages" && strings.EqualFold(e[n-2], "lib"):
		up = 2
	case n > 1 && e[n-1] == "jupyter" && e[n-2] == "share":
		up = 2
	default:
		return "", false
	}
	return path.Join(".", path.Join(e[:n-up]...)), true
}

// environment says whether the folder at dir, a path below the scan root or
// ".", is a virtual environment, looked at once a scan.
func (c *copies) environment(dir string) bool {
	is, seen := c.isEnv[dir]
	if !seen {
		is = VirtualEnvironment(filepath.Join(c.root, filepath.FromSlash(dir)))
		c.isEnv[dir] = is
	}
	return is
}

// goVendor keeps the folders of the modules in the vendor folder at rel.
func (c *copies) goVendor(rel string) {
	list := path.Join(rel, "modules.txt")
	if c.sib.kindOf(path.Join(path.Dir(rel), "go.mod")) != kindFile || c.sib.kindOf(list) != kindFile {
		return
	}
	given := c.sib.goBeside[path.Dir(rel)]
	var counted Summary // not a lockfile: one that is not read passes nothing over
	src, _ := c.sib.read(list, &counted)
	for line := range strings.Lines(string(src)) {
		// "# example.com/mod v1.2.3", with "=> ..." after it for a replaced one.
		rest, ok := strings.CutPrefix(line, "# ")
		f := strings.Fields(rest)
		if ok && len(f) > 1 && goPath(f[0]) && given[f[0]] {
			c.modules[path.Join(rel, f[0])] = true
		}
	}
}

// crate says whether the folder at p is a crate that cargo vendor wrote and a
// lock above it gives.
func (c *copies) crate(p, rel string) bool {
	if !regularFile(filepath.Join(p, ".cargo-checksum.json")) {
		return false
	}
	var counted Summary // the walk counts a manifest that is not covered
	src, _ := c.sib.read(path.Join(rel, "Cargo.toml"), &counted)
	name, version := cargoPackage(src)
	if name == "" || version == "" {
		return false
	}
	for dir := rel; dir != "."; {
		dir = path.Dir(dir)
		if c.sib.cargoLock(dir).sourced[cargoAt(name, version)] {
			return true
		}
	}
	return false
}

// cargoLock is the Cargo.lock in the folder dir, read once a scan, and empty
// when there is none or it is not read.
func (c *siblings) cargoLock(dir string) cargoLock {
	l, seen := c.cargoLocks[dir]
	if !seen {
		var counted Summary // the walk counts the lock
		src, _ := c.read(path.Join(dir, "Cargo.lock"), &counted)
		l = readCargoLock(src)
		c.cargoLocks[dir] = l
	}
	return l
}

// venvMarkerMax is the largest pyvenv.cfg that marks a virtual environment;
// the one Python writes is a few lines.
const venvMarkerMax = 4 << 10

// VirtualEnvironment says whether the folder dir is a Python virtual
// environment: it holds a regular file pyvenv.cfg of at most venvMarkerMax bytes
// with a home line that names a folder. Its name does not decide.
func VirtualEnvironment(dir string) bool {
	p := filepath.Join(dir, "pyvenv.cfg")
	info, err := os.Lstat(p)
	if err != nil || !info.Mode().IsRegular() || info.Size() > venvMarkerMax {
		return false
	}
	b, whole, err := readRegular(p, info, venvMarkerMax)
	if err != nil || !whole {
		return false
	}
	for line := range strings.Lines(string(b)) {
		key, value, ok := strings.Cut(line, "=")
		if ok && strings.TrimSpace(key) == "home" && strings.TrimSpace(value) != "" {
			return true
		}
	}
	return false
}
