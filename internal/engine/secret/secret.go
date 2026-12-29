// Package secret is the secret engine of cops: it scans the files of a
// folder for keys, tokens and passwords, and reports each as a secret
// finding. It is written for cops and reads the Gitleaks rule file format,
// so an existing rule file and .gitleaksignore file work with it.
//
// # The rule file
//
// A rule file is TOML. Without one the engine uses its built-in rules
// (default.toml), written for cops. Supported:
//
//   - [[rules]]: id, description, regex, path, keywords, entropy,
//     secretGroup, tags (a rule tagged generic reports its findings with
//     low confidence, every other rule with medium);
//   - per rule: [rules.allowlist] and [[rules.allowlists]];
//   - global: [allowlist] and [[allowlists]], with targetRules;
//   - in an allowlist: description, condition (OR, the default, or AND),
//     paths, regexes, regexTarget (secret, the default, match or line),
//     stopwords, and commits (full names; they match only in the git
//     history).
//
// Not supported, and the load fails: [extend], requiredRules and
// skipReport. A rule whose id is not a rule name (lowercase letters,
// digits, dots, dashes and underscores, at most 64), whose regex or path
// does not compile in Go's regexp (RE2, no look-around or back
// references), or that has neither a regex nor a path, fails the load too.
// Any other key is ignored and counted. Load errors are fixed text that
// names at most the rule id, never a pattern or a line of the file.
//
// # The scan
//
// The engine walks the folder without following symbolic links (a scan
// root that is a link is refused) and skips the .git folder at the root,
// the folders a package manager installed packages into (a node_modules
// folder below the root with a package.json or an npm, pnpm, Yarn or Bun
// lockfile beside it, and what Composer installed in its vendor-dir, as
// dependency.Installed tells; each counted once as installed), files that
// are not regular, binary files (a NUL byte in the first 8000
// bytes, whatever their size) and other files over the size limit. A link
// whose target is out of the scan root is counted apart (out_of_root), as
// what it points to is checked nowhere. One kind of such link is counted
// on its own (venv_links): the interpreter of a Python virtual environment
// below the root, a link directly under bin/ named python, python3,
// python3.N or pypy*, or directly under Scripts/ named python*.exe, in a
// folder that holds a regular file pyvenv.cfg of at most 4 KiB with a
// home line. Every file of a virtual environment is scanned as any other.
// A global path allowlist is asked first: a file or a link it skips is
// counted allowed. A file whose name says it holds text (source,
// configuration, environment files, keys and credentials, in any case), or
// whose first 8000 bytes hold a PEM header, is never binary: a NUL byte in
// it is counted unreadable. A certificate name is binary only for DER,
// whose first byte is 0x30. Text in UTF-16,
// with or without a byte-order mark, is checked twice, decoded and as it
// is, unless the decoded text has U+0000 in its first 8000 bytes: then it
// is counted unreadable. A file that starts with the byte-order mark of
// UTF-32 is counted unsupported. UTF-8 loses its byte-order mark. For
// every rule a file goes through the keywords (case-insensitive, any one),
// then the path and the regex, then the entropy, then the allowlists.
// Line numbers start at 1; a
// rule with only a path reports line 1. The findings of one rule in one
// file are capped after those filters, so dropped matches cannot use up
// the cap; a file with more than 100,000 matches of one rule fails the
// scan.
//
// The .gitleaksignore file is read only when Config.UseIgnoreFile is set:
// whoever wrote the change being scanned also wrote that file. A line of
// the form file:rule-id:line drops that finding; a line with a commit in
// front drops it in that commit, and is counted only when the history is not
// scanned.
//
// Every skip and every dropped finding is counted in the Summary, which
// Run hands to the run report as counts.
//
// # The git history
//
// With Config.History every version of every file that the history of the
// repository holds is checked too, with the same rules, limits and caps: a
// secret taken out of a file is still in the commits before. A finding of
// the history has the ID the same value has in the file itself, so it is one
// finding; its place there names the first commit that held it. A
// node_modules folder is passed over there at a commit that has a
// package.json or a lockfile beside it, and read at a commit that has
// none; it is counted once with the same folder of the scan root.
// Composer's folders are not known in the history, so they are read. What
// package githistory does not read is not seen, the text of commits among
// it.
//
// # The value
//
// A found value is never stored, printed, logged or put in an error. It
// lives in the loop that checks one match, and leaves it only as the
// fingerprint finding.NewSecret makes (a hash under Config.Key).
//
// # Not here
//
// A found secret is never checked against its service, so the engine makes no network call
// and starts no other program; a test reads its imports to keep it so.
package secret

import (
	"context"
	"crypto/rand"
	"errors"

	"github.com/sgnd/cops/internal/engine"
	"github.com/sgnd/cops/internal/finding"
)

// Name is the engine's name in a finding and a report.
const Name = "secret"

// The limits when Config leaves them zero.
const (
	DefaultMaxFileSize = 4 << 20 // bytes; a larger file is skipped and counted
	DefaultMaxPerRule  = 20      // findings of one rule in one file
)

// Config is how the engine is set up.
type Config struct {
	// Rules is the text of a rule file. Empty means the built-in rules.
	Rules []byte
	// Key keys the fingerprints of found secrets. Unset means a random key
	// for this engine: its IDs then match no other run's.
	Key finding.SecretKey
	// MaxFileSize is the largest file read, in bytes. Zero means
	// DefaultMaxFileSize; a negative size is refused.
	MaxFileSize int64
	// MaxPerRule caps the findings of one rule in one file. Zero means
	// DefaultMaxPerRule; a negative cap is refused.
	MaxPerRule int
	// UseIgnoreFile reads the .gitleaksignore file at the scan root and
	// drops the findings it names. It is off by default: whoever wrote the
	// change being scanned also wrote that file.
	UseIgnoreFile bool
	// History checks the git history of the scan root too. The root must
	// then be the top folder of a repository, or the scan fails.
	History bool
}

// Engine is the secret engine. It is safe for use by several goroutines
// at once.
type Engine struct {
	rules     *Rules
	key       finding.SecretKey
	err       error // a failed load or a bad setting: every Run fails with it
	maxSize   int64
	maxRule   int
	useIgnore bool
	history   bool
}

// New loads the rules and returns the engine. It does not fail: a rule
// file that does not load, or a bad setting, makes every Run return the
// error, so the runner reports the engine failed and never clean.
func New(cfg Config) *Engine {
	e := &Engine{key: cfg.Key, maxSize: cfg.MaxFileSize, maxRule: cfg.MaxPerRule, useIgnore: cfg.UseIgnoreFile, history: cfg.History}
	switch {
	case cfg.MaxFileSize < 0:
		e.err = errors.New("secret engine: the file size limit is negative")
		return e
	case cfg.MaxPerRule < 0:
		e.err = errors.New("secret engine: the finding cap is negative")
		return e
	}
	if e.maxSize == 0 {
		e.maxSize = DefaultMaxFileSize
	}
	if e.maxRule == 0 {
		e.maxRule = DefaultMaxPerRule
	}
	if e.key == (finding.SecretKey{}) {
		// It never returns an error: the program stops when the system has
		// no randomness to give.
		_, _ = rand.Read(e.key[:])
	}
	src := cfg.Rules
	if len(src) == 0 {
		src = defaultRules
	}
	e.rules, e.err = Load(src)
	return e
}

// Spec says the engine checks the secret kind, offline.
func (e *Engine) Spec() engine.Spec {
	return engine.Spec{Name: Name, Kinds: []finding.Kind{finding.KindSecret}}
}

// Run scans t.Root and returns the findings, the Summary as counts, so
// every skip and every dropped finding is in the run report, and the first
// folders passed over as installed.
func (e *Engine) Run(ctx context.Context, t engine.Target) (engine.Result, error) {
	fs, sum, installed, err := e.scan(ctx, t.Root)
	if err != nil {
		return engine.Result{}, err
	}
	return engine.Result{Findings: fs, Counts: sum.counts(), Installed: installed}, nil
}

// Summary counts what a scan read, skipped and dropped. It holds numbers
// only.
type Summary struct {
	Files        int `json:"files"`         // files read and checked
	TooLarge     int `json:"too_large"`     // files over the size limit, not read
	Binary       int `json:"binary"`        // binary files, not checked
	NotRegular   int `json:"not_regular"`   // symbolic links, devices and the like
	Unreadable   int `json:"unreadable"`    // text files with a NUL byte, not checked
	Unsupported  int `json:"unsupported"`   // text in UTF-32, not checked
	OutOfRoot    int `json:"out_of_root"`   // links whose target is out of the scan root, not followed
	VenvLinks    int `json:"venv_links"`    // links to the interpreter of a Python virtual environment, out of the scan root, not followed
	Installed    int `json:"installed"`     // folders a package manager installed packages into, not walked
	Capped       int `json:"capped"`        // findings over the cap of a rule in a file
	Allowed      int `json:"allowed"`       // matches an allowlist let through
	AllowedFiles int `json:"allowed_files"` // whole files and links an allowlist let through by path
	Ignored      int `json:"ignored"`       // findings .gitleaksignore dropped
	IgnoreOther  int `json:"ignore_other"`  // .gitleaksignore lines for history or not understood
	UnknownKeys  int `json:"unknown_keys"`  // keys of the rule file that were ignored
	Commits      int `json:"commits"`       // commits of the history
	Versions     int `json:"versions"`      // versions of files in the history, read and checked
	Missing      int `json:"missing"`       // objects of the history that are not here
}

// counts are the Summary as the run report's counts; a zero is left out.
func (s Summary) counts() map[engine.Count]int {
	all := map[engine.Count]int{
		engine.CountFiles: s.Files, engine.CountTooLarge: s.TooLarge,
		engine.CountBinary: s.Binary, engine.CountNotRegular: s.NotRegular,
		engine.CountCapped: s.Capped, engine.CountAllowed: s.Allowed, engine.CountAllowedFiles: s.AllowedFiles,
		engine.CountIgnored: s.Ignored, engine.CountIgnoreOther: s.IgnoreOther,
		engine.CountUnknownKeys: s.UnknownKeys, engine.CountUnreadable: s.Unreadable, engine.CountUnsupported: s.Unsupported, engine.CountOutOfRoot: s.OutOfRoot,
		engine.CountVenvLinks: s.VenvLinks, engine.CountInstalled: s.Installed, engine.CountCommits: s.Commits, engine.CountVersions: s.Versions, engine.CountMissing: s.Missing,
	}
	out := map[engine.Count]int{}
	for c, n := range all {
		if n > 0 {
			out[c] = n
		}
	}
	return out
}
