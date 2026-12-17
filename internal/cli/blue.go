package cli

import (
	"os"
	"path/filepath"
	"slices"

	"github.com/sgnd/cops/internal/engine/config"
	"github.com/sgnd/cops/internal/engine/dependency"
	"github.com/sgnd/cops/internal/engine/secret"
	"github.com/sgnd/cops/internal/finding"
	"github.com/sgnd/cops/internal/githistory"
	"github.com/sgnd/cops/internal/home"
	"github.com/sgnd/cops/internal/out"
)

// What a blue check of a folder covers, and what it will.
var (
	blueKinds   = []finding.Kind{finding.KindSecret, finding.KindDependency, finding.KindIaC, finding.KindWorkflow}
	bluePlanned = []finding.Kind{finding.KindCode, finding.KindPackage, finding.KindLicense}
)

// runBlueCheck checks a folder, by default the current one. It reads files
// and makes no network call.
func runBlueCheck(c call) (Result, *out.Error) {
	f := newCheckFlags()
	var advisories string
	var history bool
	f.set.StringVar(&advisories, "advisories", "", "")
	f.set.BoolVar(&history, "history", false, "")
	target, uerr := f.parse(c.rest)
	if uerr != nil {
		return Result{}, uerr
	}
	kinds, uerr := f.kinds(blueKinds, bluePlanned)
	if uerr != nil {
		return Result{}, uerr
	}
	if target == "" {
		target = "."
	}
	// The engines refuse a root that is a link; the one a person names is
	// followed here, once.
	root, err := filepath.EvalSymlinks(target)
	if err == nil {
		root, err = filepath.Abs(root)
	}
	if info, serr := os.Stat(root); err != nil || serr != nil || !info.IsDir() {
		return Result{}, out.Errf(out.ExitNotFound, "NOT_FOUND", "", "the target is not a folder that can be read")
	}
	if history {
		if !slices.Contains(kinds, finding.KindSecret) {
			return Result{}, out.Usage("--history is for the secret kind, which is not checked in this run")
		}
		// What can be told before the scan is told plainly; an engine's
		// report has no room for it.
		repo, err := githistory.Open(root)
		if err != nil {
			return Result{}, out.Errf(out.ExitError, "HISTORY", "give the top folder of the git repository, or leave --history out", "%v", err)
		}
		repo.Close()
	}
	dir, err := home.Dir()
	if err != nil {
		return Result{}, homeErr(err)
	}
	key, err := home.SecretKey(dir)
	if err != nil {
		return Result{}, homeErr(err)
	}
	var notes []string
	if _, err := os.Lstat(filepath.Join(root, ".git")); err == nil && !history && slices.Contains(kinds, finding.KindSecret) {
		notes = append(notes, "secret: the git history was not checked, and a secret removed from a file is still in it; add --history")
	}
	return runCheck(TeamBlue, root, true, f, kinds, bluePlanned, notes,
		secret.New(secret.Config{Key: key, History: history}),
		dependency.New(dependency.Config{Pack: advisories}),
		config.NewIaC(config.Config{}),
		config.NewWorkflow(config.Config{}))
}

// homeErr passes on an error of package home, whose texts are fixed.
func homeErr(err error) *out.Error {
	return out.Errf(out.ExitError, "HOME", "look at the cops folder (~/.cops, or COPS_HOME), then run it again", "%v", err)
}
