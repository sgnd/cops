package dependency

import (
	"os"
	"path"
	"path/filepath"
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
//   - a Python virtual environment (VirtualEnvironment).
//
// Any other copy is read like the rest of the folder.
type copies struct {
	sib     *siblings
	modules map[string]bool // the folders of the modules in a vendor folder of Go
}

// folder says whether the folder at p holds such a copy, and whether that is a
// virtual environment; rel is its path below the scan root. Call it for every
// folder in the order filepath.WalkDir meets them: the go.mod beside a vendor
// folder has then been read. The scan root itself is never such a folder.
func (c *copies) folder(p, rel string) (is, env bool) {
	if rel == "." {
		return false, false
	}
	if path.Base(rel) == "vendor" {
		c.goVendor(rel)
	}
	if c.modules[rel] || c.crate(p, rel) {
		return true, false
	}
	env = VirtualEnvironment(p)
	return env, env
}

// goVendor keeps the folders of the modules in the vendor folder at rel.
func (c *copies) goVendor(rel string) {
	list := path.Join(rel, "modules.txt")
	if c.sib.kindOf(path.Join(path.Dir(rel), "go.mod")) != kindFile || c.sib.kindOf(list) != kindFile {
		return
	}
	var counted Summary // not a lockfile: one that is not read passes nothing over
	src, _ := c.sib.read(list, &counted)
	for line := range strings.Lines(string(src)) {
		// "# example.com/mod v1.2.3", with "=> ..." after it for a replaced one.
		rest, ok := strings.CutPrefix(line, "# ")
		f := strings.Fields(rest)
		if ok && len(f) > 1 && goPath(f[0]) && c.sib.goMods[f[0]] {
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
