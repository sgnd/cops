// Package dependency is the dependency engine of cops: it reads the
// lockfiles under a folder, and reports each package whose version a
// known advisory covers as a dependency finding. It is written for cops.
// It reads the OSV advisory format, so advisory data in that open format
// works with it. It never runs a package manager or another scanner: it
// only reads files.
//
// # The lockfiles
//
//   - Go: go.mod, read with Go's own parser (golang.org/x/mod/modfile) in
//     its strict mode, so it reads exactly what the toolchain reads; the
//     require directives with their versions, // indirect
//     marked, replace directives applied (a module replaced by a folder is
//     not from a registry: counted, not matched). For a go.mod whose go
//     line is older than 1.17, or that has none, every version the go.sum
//     next to it holds is checked as well as go.mod's: a go.sum line the
//     build does not use can only add a finding, never hide one.
//     Go itself counts as two packages, the standard library and the
//     toolchain, at the later of the go line and the toolchain line. That is
//     the lowest Go a build uses by what the file says: a machine may have a
//     newer one, and GOTOOLCHAIN=local ignores the toolchain line. Everything
//     known of that release is one finding (gorelease.go), of confidence low.
//     A go line without a third number (1.22), from Go 1.21 on, names no
//     release: with no toolchain line
//     Go itself is not checked, and the file is counted (go_unknown). An
//     advisory that begins with a later Go than the file names is not
//     reported.
//   - npm: package-lock.json and npm-shrinkwrap.json, lockfile version 2
//     and 3 from "packages", version 1 from "dependencies". Links, folders
//     and git sources are not from a registry: counted, not matched. A
//     registry entry without a version does not parse.
//   - pnpm: pnpm-lock.yaml of version 5, 6 and 9, from "packages" and
//     "snapshots". An entry counts by its key, of the npm registry or of
//     another one, and by its fields name and version as well. One whose
//     resolution has a type (a folder, git, a runtime) is counted and not
//     looked up; one without that says no version does not parse.
//   - Yarn: yarn.lock of Yarn 1, and of Yarn 2 and later from "resolution".
//     A patched package counts as the package it is made from. An entry of
//     Yarn 1 fetched from an address that is not a folder or git is looked
//     up by its name, and by the name in the address of a tarball. A file
//     that is empty is counted as unsupported.
//   - Maven: pom.xml (maven.go). There is no lockfile, so it is the
//     dependencies a pom declares, with the version each has once the pom
//     is put together with its parents below the scan root and its
//     properties are replaced.
//   - pip: requirements files (requirements*.txt, *requirements.txt and any
//     .txt under a folder named requirements; requirements.go). A
//     requirement is a package when it pins a version with == or ===; -r
//     files below the scan root are read as part of it.
//   - Composer: composer.lock, from "packages" and "packages-dev", and the
//     packages a package replaces at its own version (composer.go). A
//     composer.json beside a composer.lock is covered by it; one without is
//     counted as unsupported.
//   - Cargo: Cargo.lock of lock version 1 to 4, from its [[package]] tables
//     (cargo.go). A package whose source is one of the two Cargo writes for
//     crates.io, its git index and its sparse index, is looked up; any other
//     registry source on a host of the crates.io index is an error. One from
//     a git repository, a registry on another host or no source (the project
//     itself and the crates it has by path) is counted as not from a
//     registry. The lock is read as the part of TOML Cargo writes it in; any
//     other form is an error. A Cargo.toml is covered by the Cargo.lock
//     beside it; or, when it declares no [workspace] itself, by the lock
//     beside the nearest Cargo.toml above it that declares [workspace], when
//     it is a member there: "exclude" does not leave it out, and "members"
//     lists it or the lock names its package and no other manifest there has
//     that name. Nothing else is read from
//     a manifest (cargoWorkspace); one where this cannot be told for sure
//     covers nothing. A .cargo/config.toml that may make Cargo use other
//     crates than the lock gives (cargoConfigPlain) counts as unresolved.
//     Every other Cargo.toml is counted as unsupported.
//
// The yarn, pnpm and npm readers are read line by line, in the form their
// package manager writes. Another form is meant not to parse, so that it
// cannot hide a package.
//
// # What cannot be told
//
// Maven, pip and Composer name dependencies without always naming a version.
// A dependency with none that can be told (a requirement that is not pinned,
// a version range, LATEST, a property that is not defined, a version managed
// by a parent or a BOM that is not read, a branch, a line that is not
// understood) is not matched and is counted as unresolved, never taken for
// safe; a kind with any unresolved is incomplete for a gate. A parent pom that
// is not read is counted once for what it may add. What these files hold and
// the package managers decide is not resolved: no dependency of a dependency,
// no marker (a requirement under a marker counts on every machine), no
// profile (those of a pom count as active), no network.
//
// # The files these readers name
//
// A requirements file names others (-r), and a pom its parent. These come
// from the repository that is scanned, so they are read as hostile: only a
// regular file below the scan root, opened through os.Root so that a path
// with "..", an absolute path or a link that leads out cannot reach any
// other; each once, to a depth and a number of files that are limited; a pom
// with a document type, which is where an entity would be declared, is an
// error, and the size a property can grow to is limited.
//
// A lockfile is trusted as written: the engine checks its shape, not
// that it matches what is installed (npm's "name" field, for one, can
// replace the name its path gives).
//
// A name or version out of shape (a name that looks like a path, a
// control character, a version that is not a semantic version) is not
// echoed or cleaned: the lockfile does not parse, and the engine fails.
// The same package twice in one lockfile is one package.
//
// The walk does not follow symbolic links (a scan root that is a link is
// refused), skips the .git folder at the root and every node_modules
// folder, passes over and counts the copies of packages that cargo vendor and
// go mod vendor write and that pip puts in a Python virtual environment
// (copies), and counts lockfiles over the size limit and lockfiles that are
// not regular files. When no lockfile was read and some were skipped so, the
// engine fails.
//
// Manifests and lockfiles the engine does not read yet (bun.lock, poetry.lock,
// Gemfile.lock, build.gradle, *.csproj and the like, matched
// without case, and a lockfile it reads named in another case), each
// package.json with no npm lockfile in its folder or a folder above it, each
// Cargo.toml that no Cargo.lock covers (as above),
// each composer.json with no composer.lock beside it, and each virtual
// environment that no requirements file speaks for (copies.speaksFor)
// are counted as unsupported. When no lockfile was read and some are
// unsupported, the engine fails: zero findings there would look clean. A
// requirements file that is not UTF-8 is counted as unsupported too.
//
// # The advisory data
//
// Config.Pack is a local folder of OSV files, one advisory per .json file,
// in any sub-folder or in a .zip file, as OSV gives them out. It is read on
// every run that found a package; nothing is downloaded here (package
// advisory does that). A file that does not parse or is over the size limit
// is counted as unreadable and not used. An advisory with a range or a
// version that does not parse is counted so only when it is about a package
// that was read, and the rest of it is used. A version that lacks its last
// numbers is read with zeros there, and as the highest such version where
// it is the last affected one. A link, to a file or a folder, is counted as
// not regular and not followed. A pack folder that is missing, cannot be
// read, or holds no advisory that parses fails the engine, and so does a
// pack with no advisory for the ecosystem of a lockfile that was read. In the
// data cops fetched, a file where fewer than half of the entries name its
// ecosystem fails the engine as well. Without a pack the engine would need the network to fetch the
// data, so its Spec says so: an offline run skips the kind, and any
// other run fails it.
//
// Config.KEV and Config.EPSS add, by CVE, whether a vulnerability is known
// to be exploited and how likely that is.
//
// # The match
//
// A package matches an advisory entry of its ecosystem with the same
// name when a SEMVER or ECOSYSTEM range covers its version, or the
// entry's version list holds it. Versions compare by semantic versioning
// for Go, npm and crates.io (Go pseudo-versions included; build metadata, and so
// +incompatible, is not part of the order), and in the order of their own
// for the others: Maven's ComparableVersion, PEP 440 for PyPI, and Composer's
// for Packagist (extversion.go). A PyPI name is compared as PEP 503 writes it,
// and a Packagist name in lower case. A Go advisory that names a package below
// a module (example.com/mod/pkg) is about the module read with the longest
// path the package is below; the finding has confidence medium. A path the
// lockfiles or the Go database know as a module, or that goes on with another
// major version (/v2), is not taken for a package. Where the path may as well
// be a module, the advisory counts as unreadable instead (loader.place), and a
// range without an end is left out and counted (no_end). In a range, introduced "0" is the lowest
// version, fixed is exclusive and last_affected inclusive.
//
// A finding's severity is the highest CVSS 3 base score of the advisory,
// computed here, or else the severity word of its database_specific, or
// else unrated. An advisory of the malicious packages database
// (MAL-) is critical. Its CVE is an exploited one, or else the lowest, among
// the ID and the aliases; its title is the advisory's summary, cleaned of control,
// bidi and zero-width characters and cut short; its fix names the lowest
// fixed version above the package's. Text of the advisory data never
// goes into an error.
//
// GitHub's advisory and another database's on the same problem, where one
// names the other, are one finding: GitHub's, unless the other is more
// severe.
//
// # Not here
//
// Licences, an SBOM in or out, other
// ecosystems (Gradle and the rest, and the lockfiles of Python
// other than requirements files), reachability and the store are later changes. The engine makes no network call and starts no other
// program; a test reads its imports to keep it so.
package dependency

import (
	"context"
	"errors"

	"github.com/sgnd/cops/internal/engine"
	"github.com/sgnd/cops/internal/finding"
)

// Name is the engine's name in a finding and a report.
const Name = "dependency"

// The limits when Config leaves them zero.
const (
	DefaultMaxLockfileSize = 64 << 20 // bytes; a larger lockfile is skipped and counted
	DefaultMaxAdvisorySize = 4 << 20  // bytes; a larger advisory file is counted unreadable
)

// Config is how the engine is set up.
type Config struct {
	// Pack is the folder of OSV advisory files. Empty means no local data:
	// the engine then needs the network (see the package doc).
	Pack string
	// Ecosystems are those Pack is known to be whole for; a lockfile of
	// another one fails the engine. Entries alone do not tell: an advisory
	// about several ecosystems is in the file of each. A zip file with the
	// name of one (npm.zip) must be about it by half of its entries. Nil means
	// it is not known, and one entry for the ecosystem is enough.
	Ecosystems []string
	// KEV is the file of CISA's known exploited vulnerabilities, and EPSS
	// the file of FIRST's exploit scores. Empty means not used. One that is
	// named and cannot be read fails the engine.
	KEV, EPSS string
	// MaxLockfileSize is the largest lockfile read, in bytes. Zero means
	// DefaultMaxLockfileSize; a negative size is refused.
	MaxLockfileSize int64
	// MaxAdvisorySize is the largest advisory file read, in bytes. Zero
	// means DefaultMaxAdvisorySize; a negative size is refused.
	MaxAdvisorySize int64
}

// Engine is the dependency engine. It is safe for use by several
// goroutines at once.
type Engine struct {
	pack    string
	ecos    []string
	kev     string
	epss    string
	maxLock int64
	maxAdv  int64
	err     error // a bad setting: every Run fails with it
}

// New returns the engine. It does not fail: a bad setting makes every Run
// return the error, so the runner reports the engine failed and never
// clean.
func New(cfg Config) *Engine {
	e := &Engine{pack: cfg.Pack, ecos: cfg.Ecosystems, kev: cfg.KEV, epss: cfg.EPSS, maxLock: cfg.MaxLockfileSize, maxAdv: cfg.MaxAdvisorySize}
	switch {
	case cfg.MaxLockfileSize < 0:
		e.err = errors.New("dependency engine: the lockfile size limit is negative")
	case cfg.MaxAdvisorySize < 0:
		e.err = errors.New("dependency engine: the advisory size limit is negative")
	}
	if e.maxLock == 0 {
		e.maxLock = DefaultMaxLockfileSize
	}
	if e.maxAdv == 0 {
		e.maxAdv = DefaultMaxAdvisorySize
	}
	return e
}

// Spec says the engine checks the dependency kind. Without a pack it
// needs the network, so an offline run skips it.
func (e *Engine) Spec() engine.Spec {
	return engine.Spec{Name: Name, Kinds: []finding.Kind{finding.KindDependency}, Network: e.pack == ""}
}

// Run scans t.Root and returns the findings and the Summary as counts.
func (e *Engine) Run(ctx context.Context, t engine.Target) (engine.Result, error) {
	var left leftOut
	fs, sum, file, err := e.scan(ctx, t.Root, &left)
	if err != nil {
		return engine.Result{}, &engine.Failure{Err: err, Reason: reasonOf(err, file), File: file}
	}
	return engine.Result{Findings: fs, Counts: sum.counts(), NoEnd: left.noEnd, Unsupported: left.unsupported, Installed: left.installed, Pins: left.pins}, nil
}

// reasonOf says why a scan ended with err. file is the one it is about, "" for
// none.
func reasonOf(err error, file string) engine.Reason {
	switch err {
	case errWalk:
		return engine.ReasonFolder
	case errUnsupported:
		return engine.ReasonNoLockfile
	case errSkipped:
		return engine.ReasonLeftOut
	case errPackRoot:
		return engine.ReasonDataFolder
	case errPackLink:
		return engine.ReasonDataLink
	case errPackRead, errKEV, errEPSS:
		return engine.ReasonDataDamaged
	case ErrPackMixed:
		return engine.ReasonDataMixed
	case errPackNone:
		return engine.ReasonDataEmpty
	case errPackEcosystem:
		return engine.ReasonDataOther
	}
	if file != "" {
		return engine.ReasonLockfile // any error of a lockfile's reader
	}
	return engine.ReasonError
}

// Package is one package a lockfile names.
type Package struct {
	Ecosystem string // "Go", "npm", "Maven", "PyPI", "Packagist" or "crates.io", as OSV names them
	Name      string // the module path (or stdlib and toolchain, for Go itself), the npm name, group:artifact, the PEP 503 name, vendor/name or the crate name
	Version   string // as the lockfile gives it
	PURL      string // the package URL
	File      string // the lockfile, relative to the scan root, with forward slashes
	Indirect  bool   // marked // indirect in go.mod; npm lockfiles do not say
}

// Summary counts what a scan read, skipped and dropped. It holds numbers
// only.
type Summary struct {
	Files       int `json:"files"`        // lockfiles read
	TooLarge    int `json:"too_large"`    // lockfiles over the size limit, not read
	NotRegular  int `json:"not_regular"`  // lockfiles, and entries of the pack, that are links, devices and the like
	Packages    int `json:"packages"`     // packages read, each once per lockfile
	NotRegistry int `json:"not_registry"` // packages from a folder, a link or git, not matched
	Advisories  int `json:"advisories"`   // advisories read from the pack
	Unreadable  int `json:"unreadable"`   // advisories that did not parse and are, or may be, about a package read
	Unsupported int `json:"unsupported"`  // manifests and lockfiles not read yet
	Unresolved  int `json:"unresolved"`   // dependencies named without a version cops can tell, so not matched
	NoEnd       int `json:"no_end"`       // advisories that name a package below a module read, left out as their range has no end
	Installed   int `json:"installed"`    // vendored crates and modules, and virtual environments, whose packages were not walked (copies)
	GoUnknown   int `json:"go_unknown"`   // go.mod files that name no Go release, so Go itself was not checked for them
}

// counts are the Summary as the run report's counts; a zero is left out.
func (s Summary) counts() map[engine.Count]int {
	all := map[engine.Count]int{
		engine.CountFiles: s.Files, engine.CountTooLarge: s.TooLarge,
		engine.CountNotRegular: s.NotRegular, engine.CountPackages: s.Packages,
		engine.CountNotRegistry: s.NotRegistry, engine.CountAdvisories: s.Advisories,
		engine.CountUnreadable: s.Unreadable, engine.CountUnsupported: s.Unsupported,
		engine.CountUnresolved: s.Unresolved, engine.CountGoUnknown: s.GoUnknown, engine.CountNoEnd: s.NoEnd,
		engine.CountInstalled: s.Installed,
	}
	out := map[engine.Count]int{}
	for c, n := range all {
		if n > 0 {
			out[c] = n
		}
	}
	return out
}
