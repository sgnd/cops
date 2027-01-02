// Package engine is the core every scan engine of cops plugs into: the
// Engine interface, the runner that runs the engines for the kinds asked
// for, and the report of what each kind's engines did.
//
// The rule this package keeps: a kind is ok only when every engine of it
// returned without an error, in time, with findings that are valid. An
// error, a panic, a timeout, a bad finding, a merge conflict or a kind with
// no engine is failed, never clean. Only the runner decides a skip, and only
// for a kind not asked for or an engine that needs the network in an
// offline run.
//
// The core makes no network call and starts no other program; a test reads
// its imports to keep it so.
package engine

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/sgnd/cops/internal/finding"
)

// Engine is one scanner inside cops.
type Engine interface {
	// Spec says what the engine is. The runner reads it once, in New.
	Spec() Spec
	// Run scans t.Root for t.Kinds and returns its findings. It must stop
	// when ctx is done. An error means the scan did not finish: none of
	// its findings are used. An engine that does not return soon after
	// ctx is done is reported failed, but its goroutine runs on until it
	// returns; one that never returns leaks it, once per run.
	Run(ctx context.Context, t Target) (Result, error)
}

// Spec is the name of an engine and what it covers.
type Spec struct {
	// Name is lowercase letters, digits, dots, dashes and underscores, as a
	// finding's engine name is. It is unique among the engines of a run.
	Name string
	// Kinds are the kinds the engine checks, at least one, each once.
	Kinds []finding.Kind
	// Network is true for an engine that needs the network. In an offline
	// run it does not run, and its kinds say so.
	Network bool
}

// Target is what one engine scans.
type Target struct {
	Root    string         // the scan root
	Kinds   []finding.Kind // the kinds asked for that this engine covers
	Offline bool           // the run makes no network call
	Timeout time.Duration  // the time this engine has; ctx carries it too
}

// Result is what an engine found. It carries no status: the runner decides
// the status from how Run returned, so an engine cannot call itself ok or
// skipped. Every finding must be valid, of a kind in Target.Kinds, name
// this engine, and only it, in Engines, have status new and leave the
// first-seen and last-seen times zero; else the engine is failed.
//
// Counts say what the engine read, skipped or dropped, so a scan that left
// something out says so. Every name is one of the Count constants and
// every number is zero or more; else the engine is failed. They reach the
// report only for an engine that returned in time with valid findings.
//
// Installed are folders below the scan root the engine passed over as
// installed (CountInstalled), at most MaxInstalled of them, each once: clean
// slash paths, relative to the root. They are text from the scanned folder.
// A list that is longer, or holds any other path, fails the engine as a bad
// count.
//
// NoEnd are the IDs of the advisories the engine left out (CountNoEnd), at most
// MaxNoEnd of them, each once. They are text from the advisory data. A longer
// list, or an ID of another shape, fails the engine as a bad count.
//
// Unsupported are files and folders the engine does not read or has no lockfile
// for (CountUnsupported), at most MaxUnsupported of them, under the rules of
// Installed.
//
// Pins are the requirements files that speak for the Python virtual
// environments in Installed. File is under the rules of Installed, and More is
// not below zero.
//
// Stopped is set by an engine that stopped at a limit before its checks were
// done, with a nil error. Its findings are kept, also when the limit was its
// timeout, and the runner counts it as capped, so its kinds are incomplete. So
// is an engine that did ask everything and was refused each time (StopRefused).
//
// Forbidden is set by an engine whose checks were answered by 403 pages alone.
// Such a page may be a closed door of the application or a filter in front of
// all of it. The report decides: with no page of the application from another
// engine of the run, it is StopRefused.
type Result struct {
	Findings    []finding.Finding
	Counts      map[Count]int
	Installed   []string
	NoEnd       []string
	Unsupported []string
	Pins        Pins
	Stopped     Stop
	Forbidden   bool
}

// Pins names the first of some requirements files, "" when the report cannot
// hold its name, and says how many more there are.
type Pins struct {
	File string
	More int
}

// MaxInstalled is how many folders passed over as installed an engine, and
// a kind, name at most. The count says how many there were.
const MaxInstalled = 10

// MaxUnsupported is how many unsupported files an engine, and a kind, name at
// most. The count says how many there were.
const MaxUnsupported = MaxInstalled

// MaxNoEnd is how many advisories left out an engine, and a kind, name at most.
// The count says how many there were.
const MaxNoEnd = 10

// Count names a number an engine reports about its scan. The list is
// closed, so a count name never carries text from a scan.
type Count string

// The counts. An engine reports those that apply to it.
const (
	CountFiles        Count = "files"         // files read and checked
	CountTooLarge     Count = "too_large"     // files over the size limit, not read
	CountBinary       Count = "binary"        // binary files, not checked
	CountNotRegular   Count = "not_regular"   // links, devices and the like, not read
	CountCapped       Count = "capped"        // findings over a cap, not reported, findings whose places past a cap are not listed, and 1 for an engine with a Result.Stopped
	CountAllowed      Count = "allowed"       // matches an allowlist let through
	CountAllowedFiles Count = "allowed_files" // whole files and links an allowlist let through by path
	CountIgnored      Count = "ignored"       // findings an ignore file dropped
	CountIgnoreOther  Count = "ignore_other"  // lines of an ignore file that did not apply
	CountUnknownKeys  Count = "unknown_keys"  // keys of a rule file that were ignored
	CountPackages     Count = "packages"      // packages read from lockfiles
	CountNotRegistry  Count = "not_registry"  // packages from a folder, a link or git, not matched
	CountAdvisories   Count = "advisories"    // advisories read from a data pack
	CountUnreadable   Count = "unreadable"    // files of a data pack that did not parse, not used; text files with a NUL byte, not checked; response headers that did not come or did not parse
	CountUnsupported  Count = "unsupported"   // manifests, lockfiles, CI and infrastructure files and UTF-32 text no engine reads yet
	CountUnresolved   Count = "unresolved"    // dependencies a manifest names without a version cops can tell, so not matched
	CountNoEnd        Count = "no_end"        // advisories that name a package below a module read and no version where the flaw ends, not reported
	CountGoUnknown    Count = "go_unknown"    // go.mod files that name no Go release, so the standard library and the toolchain were not checked for them
	CountRequests     Count = "requests"      // requests and connections made to the target
	CountNoAnswer     Count = "no_answer"     // of those, the ones nothing answered at all
	CountNotSeen      Count = "not_seen"      // ports that could not be judged: no way there, or a host that is silent; and requests of a check that got no whole answer, or a compressed one (CountCompressed)
	CountCut          Count = "cut"           // answers longer than an engine reads, with nothing found in the part it read
	CountRefused      Count = "refused"       // pages that answered with a refusal or an error in place of the application (reply.Refused)
	CountCompressed   Count = "compressed"    // of those not seen, the answers that came compressed
	CountCommits      Count = "commits"       // commits of the git history that were read
	CountVersions     Count = "versions"      // versions of files in the git history read and checked
	CountMissing      Count = "missing"       // parts of the git history that are not here, as in a shallow clone
	CountNotFound     Count = "not_found"     // 1 when the scan root has no file the engine reads, and none it could not
	CountOutOfRoot    Count = "out_of_root"   // links whose target is out of the scan root, not followed
	CountVenvLinks    Count = "venv_links"    // links to the interpreter of a Python virtual environment, out of the scan root, not followed
	CountInstalled    Count = "installed"     // folders a package manager installed packages into, not walked

	CountOldTLS     Count = "old_tls_unjudged"     // 1 when the offer of an obsolete TLS version got no answer
	CountWeakCipher Count = "weak_cipher_unjudged" // 1 when the offer of a weak cipher got no answer
)

var counts = []Count{
	CountFiles, CountTooLarge, CountBinary, CountNotRegular, CountCapped,
	CountAllowed, CountAllowedFiles, CountIgnored, CountIgnoreOther, CountUnknownKeys,
	CountPackages, CountNotRegistry, CountAdvisories, CountUnreadable, CountUnsupported, CountUnresolved, CountGoUnknown, CountNoEnd,
	CountRequests, CountNoAnswer, CountNotSeen, CountCommits, CountVersions, CountMissing, CountNotFound, CountOutOfRoot,
	CountVenvLinks, CountInstalled, CountCut,
	CountOldTLS, CountWeakCipher, CountRefused, CountCompressed,
}

// Counts returns the closed list of counts, in their fixed order. The slice
// is a copy.
func Counts() []Count { return slices.Clone(counts) }

// ErrNoTarget is what an engine wraps when there is nothing to look at: the
// report then says so instead of naming an error of the engine.
var ErrNoTarget = errors.New("the target was not found")

// Failure is the error of an engine that can say why it did not finish. The
// report takes Reason when it is one of the causes below, and File, the file
// or folder the engine stopped at, when it is a clean slash path below the
// scan root. The text of Err never reaches the report.
type Failure struct {
	Err    error
	Reason Reason
	File   string // empty when no one file is the cause; text from the scanned folder
}

func (f *Failure) Error() string { return f.Err.Error() }

// Unwrap returns the error behind the failure.
func (f *Failure) Unwrap() error { return f.Err }

// Status is how a kind, or one engine for a kind, ended.
type Status string

// The three statuses.
const (
	StatusOK      Status = "ok"
	StatusFailed  Status = "failed"
	StatusSkipped Status = "skipped"
)

// Reason says why a kind or an engine was failed or skipped. It is always
// one of the fixed texts below, never text from an engine or a caller.
type Reason string

// The reasons. An ok status has the empty reason.
const (
	ReasonNoEngine   Reason = "no engine covers this kind"
	ReasonError      Reason = "the engine returned an error"
	ReasonNoTarget   Reason = "the target was not found, or its name does not resolve"
	ReasonPanic      Reason = "the engine stopped without returning"
	ReasonTimeout    Reason = "the engine ran past its timeout"
	ReasonCanceled   Reason = "the run was canceled"
	ReasonBadFinding Reason = "the engine returned a finding that is not valid for it"
	ReasonBadCount   Reason = "the engine returned a count that is not in the list or below zero"
	ReasonMerge      Reason = "a finding of the engine conflicts with another engine's"
	ReasonOffline    Reason = "it needs data that is not on this machine, and this check makes no network call"
	ReasonNotAsked   Reason = "not asked for in this run"

	// ReasonComingSoon takes the place of ReasonNoEngine in the answer of a
	// check whose team will cover the kind. The runner does not know the teams
	// and never gives it.
	ReasonComingSoon Reason = "this kind is coming soon, so it was not checked"
)

// The causes an engine may name in a Failure.
const (
	ReasonFolder      Reason = "a folder could not be read"
	ReasonLockfile    Reason = "a lockfile could not be read"
	ReasonNoLockfile  Reason = "no lockfile that cops reads was found, only other package files"
	ReasonLeftOut     Reason = "a lockfile was left out, as a link or for its size, and no other was read"
	ReasonDataFolder  Reason = "the advisory folder is missing, or is not a folder"
	ReasonDataLink    Reason = "the advisory folder is a link, and cops does not follow it"
	ReasonDataDamaged Reason = "a file of the advisory data is missing or damaged"
	ReasonDataMixed   Reason = "fewer than half of the entries of a file of the advisory data name the package manager it is for"
	ReasonDataEmpty   Reason = "the advisory data holds no advisory cops can use"
	ReasonDataOther   Reason = "the advisory data has nothing for a package manager used here"
)

var causes = []Reason{
	ReasonFolder, ReasonLockfile, ReasonNoLockfile, ReasonLeftOut,
	ReasonDataFolder, ReasonDataLink, ReasonDataDamaged, ReasonDataMixed, ReasonDataEmpty, ReasonDataOther,
}
