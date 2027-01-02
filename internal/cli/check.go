package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/sgnd/cops/internal/engine"
	"github.com/sgnd/cops/internal/engine/dependency"
	"github.com/sgnd/cops/internal/finding"
	"github.com/sgnd/cops/internal/gate"
	"github.com/sgnd/cops/internal/out"
)

// checkFlags are the flags both teams' checks have.
type checkFlags struct {
	set        *flag.FlagSet
	only, skip string
	timeout    time.Duration
}

// newCheckFlags makes them for a check of the kinds ks, which help names.
func newCheckFlags(ks []finding.Kind) *checkFlags {
	f := &checkFlags{set: flag.NewFlagSet("check", flag.ContinueOnError)}
	f.set.SetOutput(io.Discard) // its messages repeat what was typed
	f.set.StringVar(&f.only, "only", "", "check only these `KINDS`, separated by commas: "+join(ks))
	f.set.StringVar(&f.skip, "skip", "", "leave these `KINDS` out, separated by commas: "+join(ks))
	f.set.DurationVar(&f.timeout, "timeout", engine.DefaultTimeout, "give each engine at most this `DURATION`, such as 90s or 5m")
	return f
}

// parse reads the flags, before and after the target, and returns the
// target or "". Its errors never repeat a word that was typed.
func (f *checkFlags) parse(rest []string) (string, *out.Error) {
	var words []string
	typed := len(rest)
	for len(rest) > 0 {
		if err := f.set.Parse(rest); err != nil {
			return "", flagError(f.set, typed, err)
		}
		left := f.set.Args()
		if len(left) < len(rest) && rest[len(rest)-len(left)-1] == "--" {
			words = append(words, left...)
			break
		}
		if len(left) == 0 {
			break
		}
		words = append(words, left[0])
		rest = left[1:]
	}
	if len(words) > 1 {
		return "", out.Usage("more than one target; give one")
	}
	if f.timeout <= 0 {
		return "", out.Usage("--timeout is not above zero")
	}
	if len(words) == 0 {
		return "", nil
	}
	if words[0] == "" {
		return "", out.Usage("the target is empty; leave it out, or give one")
	}
	return words[0], nil
}

// badValue reads the name of the flag out of package flag's error for a value
// it cannot read. The value stands before it, quoted.
var badValue = regexp.MustCompile(`^invalid (boolean )?value "(?:[^"\\]|\\.)*" for (?:flag )?-([a-z-]+): `)

// flagError says what is wrong with the flag that stopped set.Parse, out of
// typed words after the command. It names a flag of set. It never repeats a
// flag that is not in set, or a value: either may be a secret typed in the
// wrong place. It says which word that flag is instead.
func flagError(set *flag.FlagSet, typed int, err error) *out.Error {
	name, noValue := strings.CutPrefix(err.Error(), "flag needs an argument: -")
	boolean := false
	if m := badValue.FindStringSubmatch(err.Error()); m != nil {
		boolean, name = m[1] != "", m[2]
	}
	if fl := set.Lookup(name); fl != nil {
		_, takes := flag.UnquoteUsage(fl)
		switch {
		case noValue:
			return out.Usage("--%s has no value: %s", name, takes)
		case boolean:
			return out.Usage("--%s takes no value", name)
		}
		return out.Usage("--%s has a value cops cannot read: %s", name, takes)
	}
	// Parse has taken the flag off its words, but not one it cannot split.
	at := typed - set.NArg()
	if strings.HasPrefix(err.Error(), "bad flag syntax") {
		at++
	}
	var names []string
	set.VisitAll(func(fl *flag.Flag) { names = append(names, "--"+fl.Name) })
	known := "it takes no flag"
	if len(names) > 0 {
		known = "the flags are " + strings.Join(names, ", ")
	}
	return out.Usage("unknown flag: word %d after the command, not repeated here as it may be a secret; %s", at, known)
}

// kinds are the kinds to check out of those the team has, after --only and
// --skip, each once. leftOut are the built kinds that --only named (or the
// default named) and --skip took out, in the order of the team's kinds. A
// kind of the team that is coming soon may be named: it then fails the run, as
// it was asked for and not checked; --skip takes it out, and it is then
// named under "not checked (coming soon)" only.
func (f *checkFlags) kinds(built, comingSoon []finding.Kind) (ks, leftOut []finding.Kind, _ *out.Error) {
	has := func(ks []finding.Kind, k finding.Kind) bool {
		for _, x := range ks {
			if x == k {
				return true
			}
		}
		return false
	}
	read := func(flagName, list string) ([]finding.Kind, *out.Error) {
		var ks []finding.Kind
		if list == "" {
			return nil, nil
		}
		for _, w := range strings.Split(list, ",") {
			k, err := finding.ParseKind(strings.TrimSpace(w))
			if err != nil || !has(built, k) && !has(comingSoon, k) {
				return nil, out.Usage("%s names a kind this team does not check; the kinds are %s", flagName, join(append(append([]finding.Kind{}, built...), comingSoon...)))
			}
			if !has(ks, k) {
				ks = append(ks, k)
			}
		}
		return ks, nil
	}
	only, err := read("--only", f.only)
	if err != nil {
		return nil, nil, err
	}
	skip, err := read("--skip", f.skip)
	if err != nil {
		return nil, nil, err
	}
	if len(only) == 0 {
		only = built
	}
	for _, k := range only {
		if !has(skip, k) {
			ks = append(ks, k)
		}
	}
	// A kind that is coming soon could not have been checked, so it is not
	// left out: the answer names it under "not checked (coming soon)".
	leftOut = []finding.Kind{}
	for _, k := range built {
		if has(only, k) && has(skip, k) {
			leftOut = append(leftOut, k)
		}
	}
	if len(ks) == 0 {
		return nil, nil, out.Usage("--only and --skip leave nothing to check")
	}
	return ks, leftOut, nil
}

func join(ks []finding.Kind) string {
	ws := make([]string, len(ks))
	for i, k := range ks {
		ws[i] = string(k)
	}
	return strings.Join(ws, ", ")
}

// checkData is what a check answers. Its JSON is part of the output
// contract; fields are only added.
type checkData struct {
	Team       string              `json:"team"`
	Gate       gate.Verdict        `json:"gate"`
	Kinds      []engine.KindReport `json:"kinds"`       // the kinds that were asked for
	ComingSoon []finding.Kind      `json:"coming_soon"` // kinds of the team cops cannot check yet
	Findings   []finding.Finding   `json:"findings"`
	Notes      []string            `json:"notes"`    // what to do about what was not checked
	LeftOut    []finding.Kind      `json:"left_out"` // kinds the person left out with --skip; the gate does not read them
}

// runCheck runs the engines over root and judges the report. kinds are the
// kinds to check, leftOut the kinds --skip took out, comingSoon the kinds the
// team will check.
func runCheck(team, root string, offline bool, f *checkFlags, kinds, leftOut, comingSoon []finding.Kind, notes []string, engines ...engine.Engine) (Result, *out.Error) {
	r, err := engine.New(0, engines...)
	if err != nil {
		return Result{}, internalErr(err)
	}
	rep, err := r.Run(context.Background(), engine.Options{Root: root, Only: kinds, Offline: offline, Timeout: f.timeout})
	if err != nil {
		return Result{}, internalErr(err)
	}
	d := checkData{Team: team, ComingSoon: comingSoon, Findings: rep.Findings, Notes: append([]string{}, notes...), LeftOut: leftOut}
	history := f.set.Lookup("history") != nil && f.set.Lookup("history").Value.String() == "true"
	d.Gate = gate.Default(rep)
	for _, k := range rep.Kinds {
		if k.Reason == engine.ReasonNoEngine && slices.Contains(comingSoon, k.Kind) {
			k.Reason = engine.ReasonComingSoon
		}
		if k.Reason != engine.ReasonNotAsked {
			d.Kinds = append(d.Kinds, k)
		}
		if k.Kind == finding.KindDependency && k.Reason == engine.ReasonOffline {
			d.Notes = append(d.Notes, noAdvisoryNote(len(kinds) > 1))
		}
		if k.Kind == finding.KindDependency && k.Status == engine.StatusFailed {
			given := f.set.Lookup("advisories") != nil && f.set.Lookup("advisories").Value.String() != ""
			d.Notes = append(d.Notes, failedDependencyNote(k, given, root))
		}
		if n := k.Counts[engine.CountUnresolved]; k.Kind == finding.KindDependency && n > 0 {
			d.Notes = append(d.Notes, unresolvedNote(n))
		}
		if n := k.Counts[engine.CountGoUnknown]; k.Kind == finding.KindDependency && n > 0 {
			d.Notes = append(d.Notes, goUnknownNote(n))
		}
		if n := k.Counts[engine.CountNoEnd]; k.Kind == finding.KindDependency && n > 0 {
			d.Notes = append(d.Notes, noEndNote(n, k.NoEnd))
		}
		if n := k.Counts[engine.CountUnsupported]; k.Kind == finding.KindDependency && n > 0 {
			d.Notes = append(d.Notes, unsupportedNote(n, k.Unsupported, root))
		}
		if n := k.Counts[engine.CountInstalled]; k.Kind == finding.KindDependency && n > 0 {
			d.Notes = append(d.Notes, copiesNote(n, k.Installed, k.Pins))
		}
		if k.Kind == finding.KindSecret && k.Counts[engine.CountUnreadable] > 0 {
			d.Notes = append(d.Notes, "secret: some text files have a NUL byte, so they were not checked")
		}
		if k.Kind == finding.KindSecret && k.Counts[engine.CountUnsupported] > 0 {
			d.Notes = append(d.Notes, "secret: text files in UTF-32 are not read; save them as UTF-8 to check them")
		}
		if n := k.Counts[engine.CountVenvLinks]; k.Kind == finding.KindSecret && n > 0 {
			d.Notes = append(d.Notes, venvNote(n))
		}
		if n := k.Counts[engine.CountInstalled]; k.Kind == finding.KindSecret && n > 0 {
			d.Notes = append(d.Notes, installedNote(n, k.Installed))
		}
		if k.Kind == finding.KindSecret && k.Counts[engine.CountOutOfRoot] > 0 {
			d.Notes = append(d.Notes, "secret: some links point out of the folder; cops does not follow them, so what they point to was not checked")
		}
		if k.Kind == finding.KindSecret && history && k.Status == engine.StatusOK && k.Counts[engine.CountCommits] == 0 {
			d.Notes = append(d.Notes, "secret: no commit was read; the git history has none, or this folder does not have it")
		}
		if k.Kind == finding.KindSecret && k.Counts[engine.CountMissing] > 0 {
			d.Notes = append(d.Notes, "secret: part of the git history is not in this folder, as in a shallow clone; get all of it (git fetch --unshallow) to check it")
		}
		if k.Kind == finding.KindService && k.Counts[engine.CountNotSeen] > 0 {
			d.Notes = append(d.Notes, "service: some ports could not be judged: the host is down, a firewall drops everything from here, or there is no way to it")
		}
		if k.Kind == finding.KindDomain && k.Counts[engine.CountNotSeen] > 0 {
			d.Notes = append(d.Notes, "domain: not complete: the certificate of the host could not be read, as the host is silent, cannot be reached, gives none or is outside the permission, so the names it lists are missing")
		}
		if k.Kind == finding.KindDomain && k.Counts[engine.CountNoAnswer] > 0 {
			d.Notes = append(d.Notes, "domain: "+noHTTPSNote)
		}
	}
	res := Result{Data: d, Text: d.text()}
	if !d.Gate.Passed {
		res.Exit = out.ExitGateFailed
	}
	return res, nil
}

func internalErr(err error) *out.Error {
	return out.Errf(out.ExitError, "INTERNAL", "this is a bug in cops; report it", "the check could not start: %v", err)
}

// text is the answer for a person: the verdict, the findings, then what was
// and was not checked.
func (d checkData) text() string {
	var b strings.Builder
	if d.Gate.Passed {
		fmt.Fprintf(&b, "%s team: passed%s\n", d.Team, belowGate(d.Findings))
	} else {
		fmt.Fprintf(&b, "%s team: FAILED (%s)\n", d.Team, strings.Join(d.Gate.FailedRules, ", "))
	}
	secretAt := map[finding.Location]string{} // the rule that first reported a secret there
	for _, f := range d.Findings {
		fmt.Fprintf(&b, "\n%-8s %s  %s\n", f.Severity, f.Kind, clean(f.Title))
		shared := ""
		for _, l := range f.Locations {
			fmt.Fprintf(&b, "         at %s\n", clean(place(l)))
			if f.Kind != finding.KindSecret {
				continue
			}
			rule, ok := secretAt[l]
			if !ok {
				secretAt[l] = f.Rule
			} else if rule != f.Rule && shared == "" {
				shared = fmt.Sprintf("rule %s above reports %s too: this may be one secret, not two", rule, place(l))
			}
		}
		if shared != "" {
			fmt.Fprintf(&b, "         %s\n", clean(shared))
		}
		if f.MoreLocations > 0 {
			fmt.Fprintf(&b, "         and %d more places, not listed\n", f.MoreLocations)
		}
		if f.Fix != "" {
			fmt.Fprintf(&b, "         fix: %s\n", clean(f.Fix))
		}
	}
	b.WriteString("\n")
	for _, k := range d.Kinds {
		fmt.Fprintf(&b, "%-10s %s", k.Kind, k.Status)
		if k.Reason != "" {
			fmt.Fprintf(&b, ": %s", k.Reason)
		}
		for _, c := range engine.Counts() {
			if n := k.Counts[c]; n > 0 {
				fmt.Fprintf(&b, ", %s %d", c, n)
			}
		}
		b.WriteString("\n")
	}
	for _, n := range d.Notes {
		fmt.Fprintf(&b, "note: %s\n", clean(n))
	}
	if len(d.LeftOut) > 0 {
		fmt.Fprintf(&b, "not checked, left out with --skip: %s\n", join(d.LeftOut))
	}
	if len(d.ComingSoon) > 0 {
		fmt.Fprintf(&b, "not checked (coming soon): %s\n", join(d.ComingSoon))
	}
	return b.String()
}

// belowGate says how many findings a passed gate let through, by severity, the
// most severe first. It is empty when there are none.
func belowGate(fs []finding.Finding) string {
	if len(fs) == 0 {
		return ""
	}
	count := map[finding.Severity]int{}
	for _, f := range fs {
		count[f.Severity]++
	}
	var by []string
	for s := finding.SeverityCritical; s >= finding.SeverityUnrated; s-- {
		if count[s] > 0 {
			by = append(by, fmt.Sprintf("%d %s", count[s], s))
		}
	}
	noun := "findings"
	if len(fs) == 1 {
		noun = "finding"
	}
	return fmt.Sprintf(", with %d %s below what fails the gate (%s)", len(fs), noun, strings.Join(by, ", "))
}

// failedDependencyNote says why no package was checked, and names the file
// that is the cause when there is one. given is true when the advisory data is
// the folder of --advisories. The file name is text from the scanned folder;
// the text answer cleans it.
func failedDependencyNote(k engine.KindReport, given bool, root string) string {
	file := k.File
	if file == "" {
		file = "a file cops cannot name"
	}
	data, fix := "the advisory data", "run cops update --data to fetch it again"
	if given {
		data, fix = "the folder given with --advisories", "give a folder of OSV files"
	}
	why := string(k.Reason)
	switch k.Reason {
	case engine.ReasonFolder:
		why = "cops cannot open the folder " + file
		if k.File == "" {
			why = "cops cannot open the folder"
		}
	case engine.ReasonLockfile:
		why = "cops cannot read " + file + "; it is damaged, not in the form its package manager writes, or not yours to open"
	case engine.ReasonNoLockfile:
		why = "cops does not read " + file + ", or it is empty, or it has no lockfile beside it; cops reads go.mod, package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml, yarn.lock, pom.xml, requirements files of pip in UTF-8, composer.lock and Cargo.lock"
		if environment(root, k.File) {
			why = "no requirements file counts for " + file + "; " + envAdvice
		}
	case engine.ReasonLeftOut:
		why = file + " is a link or is too large, so it was not read, and no other lockfile was read"
	case engine.ReasonDataFolder:
		why = data + " is missing, or is not a folder; " + fix
	case engine.ReasonDataLink:
		why = data + " is a link, and cops does not follow it; put the folder itself there"
		if given {
			why = data + " is a link, and cops does not follow it; give the folder it points to"
		}
	case engine.ReasonDataDamaged:
		why = "a file of " + data + " is missing or damaged; " + fix
	case engine.ReasonDataMixed:
		why = "a file of " + data + " is damaged: fewer than half of its entries name the package manager it is for; " + fix
	case engine.ReasonDataEmpty:
		why = data + " holds no advisory cops can use; " + fix
	case engine.ReasonDataOther:
		why = data + " has nothing for the package manager of " + file + "; " + fix
		if given {
			why += " that covers it"
		}
	case engine.ReasonTimeout:
		why = "the time was up; give it more with --timeout"
	}
	return "dependency: packages were not checked: " + why
}

// noAdvisoryNote says what to do when the dependency kind was skipped for
// want of advisory data. --skip dependency is a way on only when another
// kind is checked beside it: with nothing else, --skip is a usage error.
func noAdvisoryNote(otherKinds bool) string {
	s := "dependency: no package was checked, so the gate fails; run cops update --data once to fetch the public advisory data, or give a folder of OSV files with --advisories"
	if otherKinds {
		s += ", or leave the kind out on purpose with --skip dependency"
	}
	return s
}

// unresolvedNote says that n dependencies were not checked, and why a
// dependency has no version to look up.
func unresolvedNote(n int) string {
	who, was := "1 dependency has", "it was"
	if n != 1 {
		who, was = fmt.Sprintf("%d dependencies have", n), "they were"
	}
	return "dependency: " + who + " no version cops can tell, so " + was +
		" not checked: a requirement that is not pinned with ==, a version range, a branch, a property that is not defined, a file that a requirements file or a pom names and that is not in this folder, or a settings file that may make the package manager use other packages than its lockfile gives; pin the version to check it"
}

// listed names the first of n things: ": a, b and 3 more", or nothing when none
// is named.
func listed(n int, names []string) string {
	if len(names) == 0 {
		return ""
	}
	s := ": " + strings.Join(names, ", ")
	if more := n - len(names); more > 0 {
		s += fmt.Sprintf(" and %d more", more)
	}
	return s
}

// envAdvice says what makes the packages in a virtual environment checked. The
// command has a form of its own for Windows PowerShell, whose ">" writes
// UTF-16, which is not read.
const envAdvice = "the packages in a Python virtual environment are checked through a requirements file of the project: one in the folder of the environment or above it, or anywhere below the folder that holds it, but not further down in the environment's own folder. Write one in that environment with pip freeze > requirements.txt (in Windows PowerShell pip freeze | Out-File -Encoding ascii requirements.txt), and check again"

// environment says whether file, a path below root that the package check
// named, is a virtual environment, or the folder of packages of a root that is
// one and has no name itself.
func environment(root, file string) bool {
	return path.Base(file) == "site-packages" || file != "" && dependency.VirtualEnvironment(filepath.Join(root, filepath.FromSlash(file)))
}

// unsupportedNote says that the packages of n files were not checked, names
// the first of them, and says what a person can do for each sort that is
// named, as the folder root shows it. The names are text from the scanned
// folder; the text answer cleans them.
func unsupportedNote(n int, files []string, root string) string {
	what := "the packages of 1 file were"
	if n != 1 {
		what = fmt.Sprintf("the packages of %d files were", n)
	}
	var cargo, vendor, lockless, env, other bool
	for _, f := range files {
		at := filepath.Join(root, filepath.FromSlash(f))
		switch path.Base(f) {
		case "Cargo.toml":
			if info, err := os.Lstat(filepath.Join(filepath.Dir(at), ".cargo-checksum.json")); err == nil && info.Mode().IsRegular() {
				vendor = true
			} else {
				cargo = true
			}
		case "package.json", "composer.json", "node_modules":
			lockless = true
		default:
			if environment(root, f) {
				env = true
			} else {
				other = true
			}
		}
	}
	s := "dependency: " + what + " not checked" + listed(n, files)
	if cargo {
		s += "; a Cargo.toml is checked through a Cargo.lock: list the crate in the members of its workspace, or, when it stands by itself, put it in exclude and give it a Cargo.lock of its own; where two crates of one workspace have the same name, rename or remove the copy"
	}
	if vendor {
		s += "; a crate with a .cargo-checksum.json beside its Cargo.toml was written by cargo vendor, and no Cargo.lock in a folder above it gives that version: put the vendor folder below the folder that holds the Cargo.lock and run cargo vendor again, or remove the vendor folder when no project uses it"
	}
	if env {
		s += "; " + envAdvice
	}
	if lockless {
		s += "; a package.json, a composer.json or a node_modules folder needs the lockfile of its package manager beside it"
	}
	if other || len(files) == 0 {
		s += "; files of another sort, or in another form than their package manager writes, cops does not read yet"
	}
	return s
}

// copiesNote says how many folders of installed packages the package check
// passed over, names the first of them, and says what is known of the packages
// in them. pins are the requirements files that count for the environments
// among them. The names are text from the scanned folder; the text answer cleans
// them.
func copiesNote(n int, folders []string, pins engine.Pins) string {
	what := "1 folder of installed packages was"
	if n != 1 {
		what = fmt.Sprintf("%d folders of installed packages were", n)
	}
	s := "dependency: " + what + " passed over" + listed(n, folders) +
		"; crates of cargo vendor and modules of go mod vendor are checked through the Cargo.lock or go.mod of the project"
	if pins == (engine.Pins{}) {
		return s
	}
	by := pins.File
	switch {
	case by == "":
		by = "a requirements file of the project"
	case pins.More > 0:
		by += fmt.Sprintf(" and %d more", pins.More)
	}
	return s + ", and the packages in a Python virtual environment only as far as they are pinned in " + by +
		", which cops does not compare with what is installed there"
}

// noEndNote says that n advisories were left out, names the first of them, and
// says why. The IDs are text from the advisory data, in the shape of an ID.
func noEndNote(n int, ids []string) string {
	what := "1 advisory names"
	if n != 1 {
		what = fmt.Sprintf("%d advisories name", n)
	}
	return "dependency: " + what + " a path below a Go module used here, and no version that fixes the flaw" + listed(n, ids) +
		"; cops cannot tell whether that is a package of the module or another module, so this is not reported as a finding"
}

// goUnknownNote says that Go itself was not checked for n go.mod files.
func goUnknownNote(n int) string {
	what := "1 go.mod file, which names"
	if n != 1 {
		what = fmt.Sprintf("%d go.mod files, which name", n)
	}
	return "dependency: the Go standard library and toolchain were not checked for " + what +
		" no Go release; a go line with three numbers, such as go 1.27.5, or a toolchain line names one"
}

func venvNote(n int) string {
	what, them := "1 link to the Python interpreter of a virtual environment", "points out of the folder; cops let it through and did not follow it"
	if n != 1 {
		what, them = fmt.Sprintf("%d links to the Python interpreter of virtual environments", n), "point out of the folder; cops let them through and did not follow them"
	}
	return "secret: " + what + " (a folder with a pyvenv.cfg that names its home) " + them
}

// installedNote says how many folders of installed packages the secret
// check passed over, names the first of them, and says why. The names are
// text from the scanned folder; the text answer cleans them.
func installedNote(n int, folders []string) string {
	what := "1 folder of installed packages (node_modules beside a package.json or a lockfile, or what Composer installed in its vendor-dir) was"
	if n != 1 {
		what = fmt.Sprintf("%d folders of installed packages (node_modules beside a package.json or a lockfile, or what Composer installed in its vendor-dir) were", n)
	}
	return "secret: " + what + " passed over" + listed(n, folders) + "; a package manager fills them from a lockfile, and cops does not look for secrets there"
}

func place(l finding.Location) string {
	var parts []string
	if l.File != "" {
		p := l.File
		if l.Line > 0 {
			p = fmt.Sprintf("%s:%d", p, l.Line)
		}
		if l.Commit != "" {
			p += " in commit " + l.Commit
		}
		parts = append(parts, p)
	}
	if l.Package != "" {
		parts = append(parts, strings.TrimSpace(l.Package+" "+l.Version))
	}
	if l.URL != "" {
		parts = append(parts, l.URL)
	}
	return strings.Join(parts, " ")
}

// clean replaces every character that does not print. File names and
// advisory texts come from what is scanned, and an escape code in one could
// rewrite the terminal.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, s)
}
