package cli

import (
	"os"
	"path/filepath"

	"github.com/sgnd/cops/internal/engine/config"
	"github.com/sgnd/cops/internal/engine/dependency"
	"github.com/sgnd/cops/internal/engine/secret"
	"github.com/sgnd/cops/internal/finding"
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
	f.set.StringVar(&advisories, "advisories", "", "")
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
	dir, err := home.Dir()
	if err != nil {
		return Result{}, homeErr(err)
	}
	key, err := home.SecretKey(dir)
	if err != nil {
		return Result{}, homeErr(err)
	}
	return runCheck(TeamBlue, root, true, f, kinds, bluePlanned,
		secret.New(secret.Config{Key: key}),
		dependency.New(dependency.Config{Pack: advisories}),
		config.NewIaC(config.Config{}),
		config.NewWorkflow(config.Config{}))
}

// homeErr passes on an error of package home, whose texts are fixed.
func homeErr(err error) *out.Error {
	return out.Errf(out.ExitError, "HOME", "look at the cops folder (~/.cops, or COPS_HOME), then run it again", "%v", err)
}
