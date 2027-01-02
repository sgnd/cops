package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/sgnd/cops/internal/advisory"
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
	blueKinds      = []finding.Kind{finding.KindSecret, finding.KindDependency, finding.KindIaC, finding.KindWorkflow}
	blueComingSoon = []finding.Kind{finding.KindCode, finding.KindPackage, finding.KindLicense}
)

// blueFlags are the flags of every check, and two of the blue check's own.
type blueFlags struct {
	*checkFlags
	advisories string
	history    bool
}

func newBlueFlags() *blueFlags {
	f := &blueFlags{checkFlags: newCheckFlags(blueKinds)}
	f.set.StringVar(&f.advisories, "advisories", "", "look packages up in this `FOLDER` of OSV files, in place of the data cops update --data fetched")
	f.set.BoolVar(&f.history, "history", false, "check every version of every file in the git history as well")
	return f
}

// runBlueCheck checks a folder, by default the current one. It reads files
// and makes no network call.
func runBlueCheck(c call) (Result, *out.Error) {
	f := newBlueFlags()
	target, uerr := f.parse(c.rest)
	if uerr != nil {
		return Result{}, uerr
	}
	kinds, leftOut, uerr := f.kinds(blueKinds, blueComingSoon)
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
	if f.history {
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
	key, made, err := home.SecretKey(dir)
	if err != nil {
		return Result{}, homeErr(err)
	}
	if made {
		c.say(keyNote(home.KeyPath(dir)))
	}
	var notes []string
	if _, err := os.Lstat(filepath.Join(root, ".git")); err == nil && !f.history && slices.Contains(kinds, finding.KindSecret) {
		notes = append(notes, "secret: the git history was not checked, and a secret removed from a file is still in it; add --history")
	}
	dep := dependency.Config{Pack: f.advisories}
	if f.advisories == "" && slices.Contains(kinds, finding.KindDependency) {
		files, err := advisory.Find(advisory.Dir(dir))
		if !errors.Is(err, advisory.ErrNone) {
			dep = dependency.Config{Pack: files.Pack, Ecosystems: files.Ecosystems, KEV: files.KEV, EPSS: files.EPSS}
			notes = append(notes, ageNote(files.Fetched, time.Now()))
		}
		if errors.Is(err, advisory.ErrPart) {
			notes = append(notes, "dependency: a part of the advisory data is missing; run cops update --data")
		}
	}
	return explained(runCheck(TeamBlue, root, true, f.checkFlags, kinds, leftOut, blueComingSoon, notes,
		secret.New(secret.Config{Key: key, History: f.history}),
		dependency.New(dep),
		config.NewIaC(config.Config{}),
		config.NewWorkflow(config.Config{})))
}

// keyNote tells the person, once, that cops wrote the key into their cops
// folder. It names the file and never holds the key.
func keyNote(file string) string {
	return "note: cops made a key at " + clean(file) + "; it gives a found secret the same id in every run. It stays on this machine. Keep the file: with another key, the same secret gets another id"
}

// ageNote says how old the advisory data is: what was found since is not in
// it, so no finding means no more than that.
func ageNote(fetched, now time.Time) string {
	if fetched.IsZero() || fetched.After(now.Add(time.Hour)) {
		return "dependency: it is not known how old the advisory data is; run cops update --data"
	}
	if days := int(now.Sub(fetched).Hours() / 24); days >= 7 {
		return fmt.Sprintf("dependency: the advisory data is %d days old, and what was found since is not in it; run cops update --data", days)
	}
	return "dependency: the advisory data was fetched on " + fetched.UTC().Format(time.DateOnly)
}

// homeErr passes on an error of the cops folder or of a file in it (packages
// home and grant). None of them repeats what was typed.
func homeErr(err error) *out.Error {
	return out.Errf(out.ExitError, "HOME", "look at the cops folder (~/.cops, or COPS_HOME), then run it again", "%v", err)
}
