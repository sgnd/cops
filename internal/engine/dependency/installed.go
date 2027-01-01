package dependency

import (
	"os"
	"path"
	"path/filepath"

	"github.com/sgnd/cops/internal/openfile"
)

// Installed knows the folders below a scan root that a package manager
// filled from a lockfile: a node_modules folder beside a package.json or an
// npm, pnpm, Yarn or Bun lockfile (see NodeModulesInstalled), and in a
// vendor-dir Composer filled from the composer.lock beside its
// composer.json (it holds composer/installed.json), composer/, bin/ and the
// folder of each package of that lock. The secret engine passes over these
// folders. The dependency walk asks it for Composer's folders only: it
// never walks a node_modules folder, and counts one with no lockfile beside
// or above it as unsupported.
type Installed struct {
	sib        *siblings
	root       *os.Root          // nil when sib belongs to the dependency walk
	vendorDirs map[string]string // vendor-dirs a composer.json names, and the lock beside it
	folders    map[string]bool   // folders Composer fills from a lock
}

// OpenInstalled is the Installed of the folder root. It reads composer.json
// and composer.lock files below root, each up to DefaultMaxLockfileSize
// bytes, and never a file outside root. Close it when the walk is done.
func OpenInstalled(root string) (*Installed, error) {
	r, err := openfile.Root(filepath.Clean(root))
	if err != nil {
		return nil, errRoot
	}
	rr := rootReader{r, DefaultMaxLockfileSize}
	sib := newSiblings(rr.read)
	sib.kind = rr.kind
	in := newInstalled(sib)
	in.root = r
	return in, nil
}

func newInstalled(sib *siblings) *Installed {
	return &Installed{sib: sib, vendorDirs: map[string]string{}, folders: map[string]bool{}}
}

// Close lets go of the folder OpenInstalled opened.
func (in *Installed) Close() error {
	if in.root == nil {
		return nil
	}
	return in.root.Close()
}

// Folder says whether the folder at p holds installed packages; rel is its
// path below the scan root in forward slashes. Call it for every folder in
// the order filepath.WalkDir meets them, and do not walk a folder it says
// yes to: a vendor-dir is known once the folder of its composer.lock has been
// met. The scan root itself is never such a folder.
func (in *Installed) Folder(p, rel string) bool {
	if rel == "." {
		in.note(p, rel)
		return false
	}
	if path.Base(rel) == "node_modules" && NodeModulesInstalled(func(name string) bool {
		return regularFile(filepath.Join(filepath.Dir(p), name))
	}) || in.folders[rel] {
		return true
	}
	in.note(p, rel)
	return false
}

// NodeModulesInstalled says whether a folder named node_modules holds
// packages a package manager installed: whether the folder that holds it
// has a package.json or an npm, pnpm, Yarn or Bun lockfile, as beside says
// for a file name. Another folder of that name holds a project's own code.
func NodeModulesInstalled(beside func(name string) bool) bool {
	if beside("package.json") {
		return true
	}
	for name := range npmLockNames {
		if beside(name) {
			return true
		}
	}
	return false
}

// note keeps what the folder at p, rel, says about the folders below it: a
// vendor-dir its composer.lock fills, or, for a vendor-dir Composer has
// filled, the folders of its packages.
func (in *Installed) note(p, rel string) {
	if lock, ok := in.vendorDirs[rel]; ok && regularFile(filepath.Join(p, "composer", "installed.json")) {
		for _, dir := range composerInstalled(in.sib, rel, lock) {
			in.folders[dir] = true
		}
	}
	if regularFile(filepath.Join(p, "composer.lock")) {
		if v := composerVendor(in.sib, rel); v != "" {
			in.vendorDirs[v] = path.Join(rel, "composer.lock")
		}
	}
}
