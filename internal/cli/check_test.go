package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/cops/internal/engine"
	"github.com/sgnd/cops/internal/engine/exposure"
	"github.com/sgnd/cops/internal/engine/template"
	"github.com/sgnd/cops/internal/engine/web"
	"github.com/sgnd/cops/internal/engine/webactive"
	"github.com/sgnd/cops/internal/finding"
	"github.com/sgnd/cops/internal/grant"
	"github.com/sgnd/cops/internal/out"
)

// No test reads or writes the cops folder of the person who runs it.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "cops-home-")
	if err != nil {
		panic(err)
	}
	if err := os.Setenv("COPS_HOME", dir); err != nil {
		panic(err)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

// fakeSecret is built from parts, so this file holds no whole value.
func fakeSecret() string { return "gh" + "p_" + "FAKEtestTOKENnotREAL" + strings.Repeat("Z", 16) }

func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

type checkAnswer struct {
	Team string
	Gate struct {
		Passed      bool
		Policy      string
		FailedRules []string `json:"failed_rules"`
	}
	Kinds      []struct{ Kind, Status, Reason string }
	ComingSoon []string `json:"coming_soon"`
	LeftOut    []string `json:"left_out"`
	Findings   []struct{ ID, Kind, Rule string }
}

func check(t *testing.T, args ...string) (int, checkAnswer, string) {
	t.Helper()
	r := run(t, true, args...)
	e := decode(t, r.stdout)
	if !e.OK {
		t.Fatalf("%v: the command did not run: %s", args, r.stdout)
	}
	var a checkAnswer
	if err := json.Unmarshal(e.Data, &a); err != nil {
		t.Fatal(err)
	}
	return r.code, a, r.stdout
}

// advisories is a folder of advisory data with one advisory in it, so the
// dependency kind is checked and not skipped.
func advisories(t *testing.T) string {
	t.Helper()
	return tree(t, map[string]string{"a.json": `{"id":"GO-1","modified":"2026-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"Go","name":"example.com/x"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.0.0"}]}]}]}`})
}

func TestBlueCheckPassesACleanFolder(t *testing.T) {
	code, a, _ := check(t, "blue", "check", tree(t, map[string]string{"README.md": "hello\n"}), "--advisories", advisories(t))
	if code != out.ExitOK || !a.Gate.Passed || a.Team != "blue" || len(a.Findings) != 0 {
		t.Errorf("exit %d, answer %+v", code, a)
	}
	// What was not checked is said, not left out.
	if !slices.Equal(a.ComingSoon, []string{"code", "package", "license"}) {
		t.Errorf("coming soon = %v", a.ComingSoon)
	}
}

// A gate that passed over findings says how many, by severity. The verdict
// and the exit code stay those of a pass, and a pass with none says no more.
func TestAPassedGateCountsTheFindingsBelowIt(t *testing.T) {
	root := tree(t, map[string]string{"Dockerfile": "FROM alpine:latest\nUSER app\n"})
	r := run(t, false, "blue", "check", root, "--only", "iac")
	if want := "blue team: passed, with 1 finding below what fails the gate (1 medium)\n"; r.code != out.ExitOK || !strings.HasPrefix(r.stdout, want) {
		t.Errorf("exit %d, want 0 and the first line %q:\n%s", r.code, want, r.stdout)
	}

	d := checkData{Team: "red", Findings: []finding.Finding{{Severity: finding.SeverityInfo}, {Severity: finding.SeverityMedium}, {Severity: finding.SeverityLow}, {Severity: finding.SeverityMedium}}}
	d.Gate.Passed = true
	if want := "red team: passed, with 4 findings below what fails the gate (2 medium, 1 low, 1 info)\n"; !strings.HasPrefix(d.text(), want) {
		t.Errorf("text = %q, want the first line %q", d.text(), want)
	}
	d.Findings = nil
	if !strings.HasPrefix(d.text(), "red team: passed\n") {
		t.Errorf("text = %q, want a plain pass", d.text())
	}
}

// A passed gate names every severity there is, the most severe first.
func TestAPassedGateNamesEverySeverity(t *testing.T) {
	var fs []finding.Finding
	for s := finding.SeverityUnrated; s <= finding.SeverityCritical; s++ {
		fs = append(fs, finding.Finding{Severity: s})
	}
	if got, want := belowGate(fs), ", with 6 findings below what fails the gate (1 critical, 1 high, 1 medium, 1 low, 1 info, 1 unrated)"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// An advisory with no severity gives an unrated finding, which fails the
// gate under its own rule and is never called medium.
func TestUnratedAdvisoryFailsTheGate(t *testing.T) {
	root := tree(t, map[string]string{"go.mod": "module m\n\ngo 1.21\n\nrequire example.com/x v0.9.0\n"})
	code, a, stdout := check(t, "blue", "check", root, "--only", "dependency", "--advisories", advisories(t))
	if code != out.ExitGateFailed || !slices.Equal(a.Gate.FailedRules, []string{"severity-unrated"}) || len(a.Findings) != 1 || !strings.Contains(stdout, `"severity":"unrated"`) {
		t.Errorf("exit %d, gate %+v: %s", code, a.Gate, stdout)
	}
	if text := run(t, false, "blue", "check", root, "--only", "dependency", "--advisories", advisories(t)).stdout; !strings.Contains(text, "unrated") || strings.Contains(text, "medium") {
		t.Errorf("the text answer does not say unrated:\n%s", text)
	}
}

func TestBlueCheckFailsOnASecretAndNeverPrintsIt(t *testing.T) {
	root := tree(t, map[string]string{"conf/app.env": "T=" + fakeSecret() + "\n"})
	code, a, stdout := check(t, "blue", "check", root)
	if code != out.ExitGateFailed || a.Gate.Passed || !slices.Contains(a.Gate.FailedRules, "secret-found") {
		t.Errorf("exit %d, gate %+v", code, a.Gate)
	}
	if strings.Contains(stdout, fakeSecret()[4:16]) {
		t.Error("the envelope holds a part of the value")
	}
	// The ID stays the same between runs: the key is kept.
	_, again, _ := check(t, "blue", "check", root)
	if len(a.Findings) != 1 || len(again.Findings) != 1 || a.Findings[0].ID != again.Findings[0].ID {
		t.Errorf("findings %v then %v, want one with a lasting ID", a.Findings, again.Findings)
	}

	r := run(t, false, "blue", "check", root)
	if r.code != out.ExitGateFailed || !strings.Contains(r.stdout, "blue team: FAILED") || !strings.Contains(r.stdout, "conf/app.env:1") {
		t.Errorf("person: %+v", r)
	}
	if strings.Contains(r.stdout+r.stderr, fakeSecret()[4:16]) {
		t.Error("the text holds a part of the value")
	}
}

// A named rule and the generic one report the same key as two findings, each
// with its own ID. The text says once, at the second, that both are one place.
func TestTwoRulesAtOnePlaceAreSaidToBe(t *testing.T) {
	// Built from parts, so this file holds no whole value.
	value := "gh" + "p_" + strings.Repeat("Q7xK2mW9", 4) + "Rt5v"
	root := tree(t, map[string]string{"settings.ini": "[app]\ntoken = " + value + "\n"})
	_, a, _ := check(t, "blue", "check", root, "--only", "secret")
	if len(a.Findings) != 2 || a.Findings[0].ID == a.Findings[1].ID || a.Findings[0].Rule == a.Findings[1].Rule {
		t.Fatalf("findings = %+v, want two of different rules", a.Findings)
	}
	text := run(t, false, "blue", "check", root, "--only", "secret").stdout
	line := "         rule " + a.Findings[0].Rule + " above reports settings.ini:2 too: this may be one secret, not two\n"
	if strings.Count(text, "this may be one secret") != 1 || !strings.Contains(text, "secret found by rule "+a.Findings[1].Rule+"\n         at settings.ini:2\n"+line) {
		t.Errorf("the text lacks %q at the second finding:\n%s", line, text)
	}
}

// Two values of one rule on a line, the same line number in another file or
// commit, and findings that are no secrets are not said to be one secret.
func TestOtherPlacesAreNotSaidToBeOneSecret(t *testing.T) {
	at := func(kind finding.Kind, rule, file, commit string) finding.Finding {
		return finding.Finding{Kind: kind, Rule: rule, Locations: []finding.Location{{File: file, Line: 2, Commit: commit}}}
	}
	d := checkData{Findings: []finding.Finding{
		at(finding.KindSecret, "a", "x", ""), at(finding.KindSecret, "a", "x", ""),
		at(finding.KindSecret, "b", "y", ""), at(finding.KindSecret, "b", "x", "c1"),
		at(finding.KindIaC, "c", "z", ""), at(finding.KindIaC, "d", "z", ""),
	}}
	if text := d.text(); strings.Contains(text, "one secret") {
		t.Errorf("the text joins findings of different places:\n%s", text)
	}
}

// A lockfile cops cannot read is not a clean project.
func TestBlueCheckFailsWhenItLeftSomethingOut(t *testing.T) {
	root := tree(t, map[string]string{
		"go.mod":       "module example.com/m\n\ngo 1.27\n",
		"web/bun.lock": "{}\n",
	})
	code, a, _ := check(t, "blue", "check", root, "--only", "dependency", "--advisories", advisories(t))
	if code != out.ExitGateFailed || !slices.Equal(a.Gate.FailedRules, []string{"kind-incomplete"}) {
		t.Errorf("exit %d, gate %+v, kinds %+v", code, a.Gate, a.Kinds)
	}
}

// A kind that is asked for and coming soon fails; it is not left out quietly.
// The reason says that it is coming soon.
func TestAskingForAComingSoonKindFails(t *testing.T) {
	code, a, _ := check(t, "blue", "check", "--only=code", tree(t, nil))
	if code != out.ExitGateFailed || !slices.Contains(a.Gate.FailedRules, "kind-failed") {
		t.Errorf("exit %d, gate %+v", code, a.Gate)
	}
	const reason = "this kind is coming soon, so it was not checked"
	if len(a.Kinds) != 1 || a.Kinds[0].Kind != "code" || a.Kinds[0].Status != "failed" || a.Kinds[0].Reason != reason {
		t.Errorf("kinds = %+v, want code failed: %s", a.Kinds, reason)
	}
	if text := run(t, false, "blue", "check", "--only=code", tree(t, nil)).stdout; !strings.Contains(text, "code       failed: "+reason+"\n") {
		t.Errorf("the text does not say that the kind is coming soon:\n%s", text)
	}
}

func TestCheckUsageErrors(t *testing.T) {
	const typed = "hunter2hunter2"
	for _, args := range [][]string{
		{"blue", "check", "--only", typed}, {"blue", "check", "--only", "service"},
		{"blue", "check", "--" + typed}, {"blue", "check", "--timeout", typed},
		{"blue", "check", "--timeout", "-1s"}, {"blue", "check", "a", typed}, {"blue", "check", ""}, {"red", "check", ""},
		{"blue", "check", "--skip", "secret,dependency,iac,workflow"},
		{"red", "check"}, {"red", "check", "--only", "secret", "localhost"},
	} {
		r := run(t, true, args...)
		if e := decode(t, r.stdout); r.code != out.ExitUsage || e.Error == nil || e.Error.Code != "USAGE" {
			t.Errorf("%v: %+v", args, r)
		}
		if strings.Contains(r.stdout+r.stderr, typed) {
			t.Errorf("%v: the typed word is echoed", args)
		}
	}
	r := run(t, true, "blue", "check", filepath.Join(t.TempDir(), typed))
	if r.code != out.ExitNotFound || strings.Contains(r.stdout, typed) {
		t.Errorf("missing folder: %+v", r)
	}
}

// A flag error names the flag and what is wrong with it. A flag that is not
// known, and a value, are not repeated: the word is counted instead.
func TestFlagErrorsNameTheFlagAndTheFault(t *testing.T) {
	const typed = "hunter2hunter2"
	for _, tt := range []struct {
		args []string
		want string
	}{
		{[]string{"blue", "check", "--" + typed}, "unknown flag: word 1 after the command, not repeated here as it may be a secret; the flags are --advisories, --history, --only, --skip, --timeout"},
		{[]string{"blue", "check", ".", "--history", "--" + typed, "x"}, "unknown flag: word 3 "},
		{[]string{"blue", "check", "---" + typed}, "unknown flag: word 1 "},
		{[]string{"blue", "check", "--skip"}, "--skip has no value: leave these KINDS out"},
		{[]string{"blue", "check", "--timeout", typed}, "--timeout has a value cops cannot read: give each engine at most this DURATION, such as 90s or 5m"},
		{[]string{"blue", "check", "--timeout=\"" + typed + "\" for flag -only: "}, "--timeout has a value cops cannot read"},
		{[]string{"blue", "check", "--history=" + typed}, "--history takes no value"},
		{[]string{"red", "check", "localhost", "--rate", typed}, "--rate has a value cops cannot read"},
		{[]string{"red", "grant", "add", "example.com", "--" + typed}, "unknown flag: word 2 after the command, not repeated here as it may be a secret; the flags are --active, --ref, --scope, --until"},
		{[]string{"red", "grant", "add", "example.com", "--until"}, "--until has no value"},
		{[]string{"red", "grant", "remove", "example.com", "--" + typed}, "it takes no flag"},
		{[]string{"update", "--timeout", typed}, "--timeout has a value cops cannot read"},
		{[]string{"update", "--data", typed}, "update takes only flags"},
		{[]string{"update", "--data", "--timeout", "0s"}, "--timeout is not above zero"},
		{[]string{"schema", "--" + typed}, "the flags are --coming-soon"},
		{[]string{"schema", typed}, "schema takes only a flag: --coming-soon"},
	} {
		r := run(t, true, tt.args...)
		e := decode(t, r.stdout)
		if r.code != out.ExitUsage || e.Error == nil || e.Error.Code != "USAGE" || !strings.Contains(e.Error.Message, tt.want) {
			t.Errorf("%v: %+v, want the message %q", tt.args, r, tt.want)
		}
		if strings.Contains(r.stdout+r.stderr, typed) {
			t.Errorf("%v: the typed word is echoed", tt.args)
		}
	}
}

// The flags are read before and after the target, and every word after "--" is
// a target. The errors say what is wrong.
func TestCheckFlagsAndTheTarget(t *testing.T) {
	const more, zero = "USAGE: more than one target; give one", "USAGE: --timeout is not above zero"
	for _, tt := range []struct {
		name                    string
		args                    []string
		target, only, skip, err string
		timeout                 time.Duration
	}{
		{name: "nothing", timeout: 10 * time.Minute},
		{name: "flags on both sides", args: []string{"--only", "secret", ".", "--skip", "iac"}, target: ".", only: "secret", skip: "iac", timeout: 10 * time.Minute},
		{name: "an empty value before the target", args: []string{"--only", "", ".", "--skip", "iac"}, target: ".", skip: "iac", timeout: 10 * time.Minute},
		{name: "a target that looks like a flag", args: []string{"--", "--only"}, target: "--only", timeout: 10 * time.Minute},
		{name: "nothing after --", args: []string{".", "--"}, target: ".", timeout: 10 * time.Minute},
		{name: "a flag after --", args: []string{"--", ".", "--only", "secret"}, err: more, timeout: 10 * time.Minute},
		{name: "two targets", args: []string{"a", "b"}, err: more, timeout: 10 * time.Minute},
		{name: "an empty target", args: []string{""}, err: "USAGE: the target is empty; leave it out, or give one", timeout: 10 * time.Minute},
		{name: "the shortest time", args: []string{"--timeout", "1ns"}, timeout: 1},
		{name: "no time", args: []string{"--timeout", "0s"}, err: zero},
		{name: "a time below zero", args: []string{"--timeout", "-1ns"}, err: zero, timeout: -1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newCheckFlags(blueKinds)
			target, err := f.parse(tt.args)
			got := ""
			if err != nil {
				got = err.Error()
			}
			if target != tt.target || got != tt.err {
				t.Errorf("target %q, error %q; want %q and %q", target, got, tt.target, tt.err)
			}
			if f.only != tt.only || f.skip != tt.skip || f.timeout != tt.timeout {
				t.Errorf("only %q, skip %q, timeout %s; want %q, %q and %s", f.only, f.skip, f.timeout, tt.only, tt.skip, tt.timeout)
			}
		})
	}
}

// Reading the flags comes to an end, with "--" and without it.
func TestCheckFlagsEnd(t *testing.T) {
	for _, args := range [][]string{{"--only", "secret"}, {"--"}} {
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = newCheckFlags(blueKinds).parse(args)
		}()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatalf("%q: still reading after 3 seconds", args)
		}
	}
}

// --only and --skip give the kinds to check and those left out. A word that is
// no kind of the team is refused in either flag, so a slip in --skip does not
// pass unseen.
func TestCheckFlagsGiveTheKinds(t *testing.T) {
	built, soon := []finding.Kind{finding.KindSecret, finding.KindIaC}, []finding.Kind{finding.KindCode}
	for _, tt := range []struct{ name, only, skip, want string }{
		{"no flag", "", "", "check [secret iac], left out []"},
		{"in the order of --only, with a space", "iac, secret", "", "check [iac secret], left out []"},
		{"a kind named twice", "iac,iac,secret", "iac", "check [secret], left out [iac]"},
		{"a kind that is coming soon", "code", "", "check [code], left out []"},
		{"a kind that is coming soon, left out", "iac,code", "code", "check [iac], left out []"},
		{"--skip of a kind that was not asked for", "secret", "iac", "check [secret], left out []"},
		{"a wrong word in --only", "web", "", "USAGE: --only names a kind this team does not check; the kinds are secret, iac, code"},
		{"a wrong word in --skip", "", "web", "USAGE: --skip names a kind this team does not check; the kinds are secret, iac, code"},
		{"nothing left", "iac", "iac", "USAGE: --only and --skip leave nothing to check"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newCheckFlags(built)
			f.only, f.skip = tt.only, tt.skip
			ks, leftOut, err := f.kinds(built, soon)
			got := fmt.Sprintf("check %v, left out %v", ks, leftOut)
			if err != nil {
				got = err.Error()
			}
			if got != tt.want {
				t.Errorf("got %s, want %s", got, tt.want)
			}
		})
	}
}

// A package check that failed names the file or the cause, and still fails
// the gate.
func TestAFailedDependencyCheckNamesTheCause(t *testing.T) {
	const mod = "module m\n\ngo 1.21\n\nrequire example.com/x v0.9.0\n"
	for _, tt := range []struct {
		name   string
		files  map[string]string
		flags  []string
		reason string
		note   string
	}{
		{"a broken lockfile", map[string]string{"web/package-lock.json": "{"}, []string{"--advisories", advisories(t)},
			"a lockfile could not be read", "cops cannot read web/package-lock.json"},
		{"a lockfile that is not read yet", map[string]string{"poetry.lock": "x"}, []string{"--advisories", advisories(t)},
			"no lockfile that cops reads was found, only other package files", "cops does not read poetry.lock, or it is empty, or it has no lockfile beside it; cops reads go.mod, package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml, yarn.lock, pom.xml, requirements files of pip in UTF-8, composer.lock and Cargo.lock"},
		{"a missing folder", map[string]string{"go.mod": mod}, []string{"--advisories", filepath.Join(t.TempDir(), "missing")},
			"the advisory folder is missing, or is not a folder", "the folder given with --advisories is missing"},
		{"an empty folder", map[string]string{"go.mod": mod}, []string{"--advisories", t.TempDir()},
			"the advisory data holds no advisory cops can use", "the folder given with --advisories holds no advisory"},
		{"no data for the package manager", map[string]string{"requirements.txt": "flask==1.0\n"}, []string{"--advisories", advisories(t)},
			"the advisory data has nothing for a package manager used here", "nothing for the package manager of requirements.txt"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			args := append([]string{"blue", "check", tree(t, tt.files), "--only", "dependency"}, tt.flags...)
			code, a, stdout := check(t, args...)
			if code != out.ExitGateFailed || !slices.Equal(a.Gate.FailedRules, []string{"kind-failed"}) {
				t.Errorf("exit %d, gate %+v", code, a.Gate)
			}
			if len(a.Kinds) != 1 || a.Kinds[0].Status != "failed" || a.Kinds[0].Reason != tt.reason || !strings.Contains(stdout, tt.note) {
				t.Errorf("want the reason %q and the note %q: %s", tt.reason, tt.note, stdout)
			}
			// The hint to fetch data does not fit a folder the person gave.
			if strings.Contains(stdout, "cops update --data") {
				t.Errorf("the answer names cops update --data: %s", stdout)
			}
		})
	}
}

// A linked lockfile beside one cops does not read: neither the reason nor the
// note says that there is no other lockfile.
func TestALinkedLockfileBesideAnotherOne(t *testing.T) {
	root := tree(t, map[string]string{"poetry.lock": "x"})
	target := filepath.Join(tree(t, map[string]string{"go.mod": "module m\n"}), "go.mod")
	if err := os.Symlink(target, filepath.Join(root, "go.mod")); err != nil {
		t.Fatal(err)
	}
	code, a, stdout := check(t, "blue", "check", root, "--only", "dependency", "--advisories", advisories(t))
	if code != out.ExitGateFailed || len(a.Kinds) != 1 || a.Kinds[0].Reason != "a lockfile was left out, as a link or for its size, and no other was read" ||
		!strings.Contains(stdout, "go.mod is a link or is too large, so it was not read, and no other lockfile was read") {
		t.Errorf("exit %d: %s", code, stdout)
	}
}

// An --advisories path that is a link is refused with the link as the reason.
func TestALinkedAdvisoryFolderIsNamedAsALink(t *testing.T) {
	link := filepath.Join(t.TempDir(), "osv")
	if err := os.Symlink(advisories(t), link); err != nil {
		t.Fatal(err)
	}
	root := tree(t, map[string]string{"go.mod": "module m\n\ngo 1.21\n\nrequire example.com/x v0.9.0\n"})
	code, a, stdout := check(t, "blue", "check", root, "--only", "dependency", "--advisories", link)
	if code != out.ExitGateFailed || !slices.Equal(a.Gate.FailedRules, []string{"kind-failed"}) || len(a.Kinds) != 1 ||
		a.Kinds[0].Reason != "the advisory folder is a link, and cops does not follow it" || !strings.Contains(stdout, "give the folder it points to") {
		t.Errorf("exit %d: %s", code, stdout)
	}
}

// The note on the time limit is made directly: a run with a very short limit
// can still end in time where the clock is coarse.
func TestTheNoteOnTheTimeLimitNamesTheFlag(t *testing.T) {
	want := "dependency: packages were not checked: the time was up; give it more with --timeout"
	if got := failedDependencyNote(engine.KindReport{Reason: engine.ReasonTimeout}, true); got != want {
		t.Errorf("note = %q, want %q", got, want)
	}
}

// The name of a file is text from the scanned folder: it cannot steer the
// terminal from a note.
func TestTheNoteOnAFailedCheckIsCleaned(t *testing.T) {
	note := failedDependencyNote(engine.KindReport{Reason: engine.ReasonLockfile, File: "a\x1b[2J/go.mod"}, false)
	if text := (checkData{Notes: []string{note}}).text(); strings.Contains(text, "\x1b") || !strings.Contains(text, "a?[2J/go.mod") {
		t.Errorf("text = %q", text)
	}
}

// Each cause of a failed package check has its own words. They name the file
// when there is one, and the way on that fits where the advisory data is from.
func TestTheNoteOnAFailedCheckNamesTheWayOn(t *testing.T) {
	const fetch, give = "; run cops update --data to fetch it again", "; give a folder of OSV files"
	for _, tt := range []struct {
		reason engine.Reason
		file   string
		given  bool
		want   string
	}{
		{engine.ReasonFolder, "a/b", false, "cops cannot open the folder a/b"},
		{engine.ReasonFolder, "", false, "cops cannot open the folder"},
		{engine.ReasonLockfile, "go.mod", false, "cops cannot read go.mod; it is damaged, not in the form its package manager writes, or not yours to open"},
		{engine.ReasonLockfile, "", false, "cops cannot read a file cops cannot name; it is damaged, not in the form its package manager writes, or not yours to open"},
		{engine.ReasonLeftOut, "go.mod", false, "go.mod is a link or is too large, so it was not read, and no other lockfile was read"},
		{engine.ReasonDataFolder, "", false, "the advisory data is missing, or is not a folder" + fetch},
		{engine.ReasonDataFolder, "", true, "the folder given with --advisories is missing, or is not a folder" + give},
		{engine.ReasonDataLink, "", false, "the advisory data is a link, and cops does not follow it; put the folder itself there"},
		{engine.ReasonDataLink, "", true, "the folder given with --advisories is a link, and cops does not follow it; give the folder it points to"},
		{engine.ReasonDataDamaged, "", false, "a file of the advisory data is missing or damaged" + fetch},
		{engine.ReasonDataDamaged, "", true, "a file of the folder given with --advisories is missing or damaged" + give},
		{engine.ReasonDataMixed, "", false, "a file of the advisory data is damaged: fewer than half of its entries name the package manager it is for" + fetch},
		{engine.ReasonDataMixed, "", true, "a file of the folder given with --advisories is damaged: fewer than half of its entries name the package manager it is for" + give},
		{engine.ReasonDataOther, "go.mod", false, "the advisory data has nothing for the package manager of go.mod" + fetch},
		{engine.ReasonDataOther, "go.mod", true, "the folder given with --advisories has nothing for the package manager of go.mod" + give + " that covers it"},
		{engine.ReasonPanic, "", false, "the engine stopped without returning"},
	} {
		want := "dependency: packages were not checked: " + tt.want
		if got := failedDependencyNote(engine.KindReport{Reason: tt.reason, File: tt.file}, tt.given); got != want {
			t.Errorf("%s, file %q, given %v:\n got %q\nwant %q", tt.reason, tt.file, tt.given, got, want)
		}
	}
}

// The whole text: the verdict, each finding with its places and its fix, then
// what was checked and what was not. A part that is empty has no line.
func TestTextSaysWhatWasFoundAndWhatWasNotChecked(t *testing.T) {
	d := checkData{
		Team: "blue",
		Findings: []finding.Finding{
			{Kind: finding.KindSecret, Severity: finding.SeverityHigh, Title: "a key", Fix: "make a new one", Locations: []finding.Location{{File: "x", Line: 1}}},
			{Kind: finding.KindIaC, Severity: finding.SeverityUnrated, Title: "an open port", Locations: []finding.Location{{File: "main.tf"}, {File: "net.tf"}}},
		},
		Kinds: []engine.KindReport{
			{Kind: finding.KindSecret, Status: engine.StatusOK, Counts: map[engine.Count]int{engine.CountBinary: 1, engine.CountFiles: 3, engine.CountTooLarge: 0}},
			{Kind: finding.KindDependency, Status: engine.StatusFailed, Reason: engine.ReasonPanic},
		},
		Notes:      []string{"read this"},
		LeftOut:    []finding.Kind{finding.KindIaC, finding.KindWorkflow},
		ComingSoon: []finding.Kind{finding.KindCode},
	}
	d.Gate.FailedRules = []string{"kind-failed", "secret-found"}
	want := `blue team: FAILED (kind-failed, secret-found)

high     secret  a key
         at x:1
         fix: make a new one

unrated  iac  an open port
         at main.tf
         at net.tf

secret     ok, files 3, binary 1
dependency failed: the engine stopped without returning
note: read this
not checked, left out with --skip: iac, workflow
not checked (coming soon): code
`
	if got := d.text(); got != want {
		t.Errorf("text =\n%s\nwant\n%s", got, want)
	}
	d = checkData{Team: "red"}
	d.Gate.Passed = true
	if got, want := d.text(), "red team: passed\n\n"; got != want {
		t.Errorf("text = %q, want %q", got, want)
	}
}

// A secret at the place of an earlier one names the rule that was there first,
// once, whatever the order of the rule names. Other kinds are not compared.
func TestTextSaysWhichRuleWasAtAPlaceFirst(t *testing.T) {
	at := func(k finding.Kind, rule string, files ...string) finding.Finding {
		f := finding.Finding{Kind: k, Rule: rule}
		for _, file := range files {
			f.Locations = append(f.Locations, finding.Location{File: file, Line: 1})
		}
		return f
	}
	d := checkData{Findings: []finding.Finding{
		at(finding.KindSecret, "b", "x"), at(finding.KindSecret, "a", "y"),
		at(finding.KindSecret, "c", "x", "y"), at(finding.KindSecret, "a", "x"),
		at(finding.KindWorkflow, "d", "z"), at(finding.KindWorkflow, "e", "z"), at(finding.KindIaC, "f", "z"),
		at(finding.KindSecret, "g", "z"),
	}}
	var got []string
	for _, line := range strings.Split(d.text(), "\n") {
		if strings.Contains(line, "one secret") {
			got = append(got, line)
		}
	}
	const line = "         rule b above reports x:1 too: this may be one secret, not two"
	if !slices.Equal(got, []string{line, line}) {
		t.Errorf("lines = %q, want %q for the findings of c and of a", got, line)
	}
}

// A place is named by what it has, and by nothing it does not have.
func TestTextNamesAPlaceByWhatItHas(t *testing.T) {
	for _, tt := range []struct {
		at   finding.Location
		want string
	}{
		{finding.Location{}, ""},
		{finding.Location{File: "a"}, "a"},
		{finding.Location{File: "a", Line: -1}, "a"},
		{finding.Location{File: "a", Line: 3}, "a:3"},
		{finding.Location{File: "a", Commit: "c1"}, "a in commit c1"},
		{finding.Location{Package: "p"}, "p"},
		{finding.Location{Package: "p", Version: "1.0"}, "p 1.0"},
		{finding.Location{URL: "https://example.com/"}, "https://example.com/"},
		{finding.Location{File: "a", Line: 3, Commit: "c1", Package: "p", Version: "1.0", URL: "https://example.com/"}, "a:3 in commit c1 p 1.0 https://example.com/"},
	} {
		if got := place(tt.at); got != tt.want {
			t.Errorf("place(%+v) = %q, want %q", tt.at, got, tt.want)
		}
	}
}

// A finding whose places were cut at the cap says how many it does not list.
func TestTextSaysHowManyPlacesAreNotListed(t *testing.T) {
	d := checkData{Findings: []finding.Finding{{Title: "t", Locations: []finding.Location{{File: "a"}}, MoreLocations: 7}}}
	if !strings.Contains(d.text(), "and 7 more places, not listed") {
		t.Errorf("the text does not say what it left out:\n%s", d.text())
	}
	d.Findings[0].MoreLocations = 0
	if strings.Contains(d.text(), "more places") {
		t.Errorf("the text names places it did leave out:\n%s", d.text())
	}
}

// Text from what is scanned cannot steer the terminal.
func TestCleanTakesOutWhatDoesNotPrint(t *testing.T) {
	d := checkData{Findings: []finding.Finding{{Title: "t\x1b[1m", Fix: "f\x1b[1m",
		Locations: []finding.Location{{File: "a\x1b[2Jb"}, {Package: "p\x1b[2J"}}}},
		Notes: []string{installedNote(1, []string{"n\x1b[2J/node_modules"})}}
	if strings.Contains(d.text(), "\x1b") {
		t.Errorf("the text holds an escape code: %q", d.text())
	}
	if got := clean("a\x1b[2Jb\u009bc‮d\ne é"); got != "a?[2Jb?c?d?e é" {
		t.Errorf("clean = %q", got)
	}
}

// An agent cannot point the red team at another machine, whatever it types.
func TestAnAgentCannotLookAtAnotherMachine(t *testing.T) {
	for _, host := range []string{"example.com", "203.0.113.7", "10.0.0.1", "2001:db8::1", "localhost.example.com"} {
		r := run(t, true, "red", "check", host)
		if e := decode(t, r.stdout); r.code != out.ExitPolicy || e.Error == nil || e.Error.Code != "NEEDS_PERSON" {
			t.Errorf("%s: %+v", host, r)
		}
	}
	// Not even when there is a person to ask: the agent's run is not theirs.
	var stdout, stderr bytes.Buffer
	asked := false
	code := Run([]string{"red", "check", "203.0.113.7"}, Env{Stdout: &stdout, Stderr: &stderr, Agent: true,
		Confirm: func(string, string) bool { asked = true; return true }})
	if code != out.ExitPolicy || asked {
		t.Errorf("exit %d, asked %v", code, asked)
	}
}

func TestRedCheckSendsNothingWithoutTheYes(t *testing.T) {
	var stdout, stderr bytes.Buffer
	var host, question string
	code := Run([]string{"red", "check", "Example.COM"}, Env{Stdout: &stdout, Stderr: &stderr,
		Confirm: func(h, q string) bool { host, question = h, q; return false }})
	if code != out.ExitPolicy || !strings.Contains(stderr.String(), "NEEDS_PERSON") {
		t.Errorf("exit %d, stderr %q", code, stderr.String())
	}
	if host != "example.com" || !strings.Contains(question, "example.com") {
		t.Errorf("asked about %q: %q", host, question)
	}
}

// redEngines are the settings a red check built its engines with.
type redEngines struct {
	exposure []exposure.Config
	web      []web.Config
	active   []webactive.Config
	template []template.Config
}

// holdRedEngines records the settings of every engine a red check builds. The
// engine that runs in its place has no scope, so it reaches nothing.
func holdRedEngines(t *testing.T) *redEngines {
	t.Helper()
	got := &redEngines{}
	newExposure = func(c exposure.Config) *exposure.Engine {
		got.exposure = append(got.exposure, c)
		return exposure.New(exposure.Config{})
	}
	newWeb = func(c web.Config) *web.Engine {
		got.web = append(got.web, c)
		return web.New(web.Config{})
	}
	newWebActive = func(c webactive.Config, b webactive.Budget) *webactive.Engine {
		got.active = append(got.active, c)
		return webactive.New(webactive.Config{Active: true}, b)
	}
	newTemplate = func(c template.Config) *template.Engine {
		got.template = append(got.template, c)
		return template.New(template.Config{Templates: c.Templates})
	}
	t.Cleanup(func() {
		newExposure, newWeb, newWebActive, newTemplate = exposure.New, web.New, webactive.New, template.New
	})
	return got
}

// redAnswer is what a red check that ran says it checked, in one line, and
// its notes.
func redAnswer(t *testing.T, r Result, err *out.Error) (string, []string) {
	t.Helper()
	if err != nil {
		t.Fatalf("the check did not run: %v", err)
	}
	d, ok := r.Data.(checkData)
	if !ok {
		t.Fatalf("the answer is a %T, want the answer of a check", r.Data)
	}
	var kinds []string
	for _, k := range d.Kinds {
		kinds = append(kinds, fmt.Sprintf("%s %s", k.Kind, k.Status))
	}
	return fmt.Sprintf("%s: %s; left out %v; coming soon %v", d.Team, strings.Join(kinds, ", "), d.LeftOut, d.ComingSoon), d.Notes
}

// A saved permission lets an agent's check run, inside the saved scope and
// nothing wider. The answer names the permission it ran under.
func TestRedCheckUnderASavedPermission(t *testing.T) {
	for _, tt := range []struct{ name, grant, note string }{
		{"owned", `[{"target":"203.0.113.7","scope":["203.0.113.0/24","192.0.2.9"],"basis":"owned","granted":"2026-01-01T00:00:00Z","by":"person"}]`,
			"red: ran under the saved permission for 203.0.113.7, marked owned"},
		{"authorised", `[{"target":"203.0.113.7","scope":["203.0.113.0/24","192.0.2.9"],"basis":"authorised","until":"2999-01-01T00:00:00Z","granted":"2026-01-01T00:00:00Z","by":"person"}]`,
			"red: ran under the saved permission for 203.0.113.7, authorised until 2999-01-01T00:00:00Z"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			grantsFile(t, tt.grant)
			got := holdRedEngines(t)
			r, err := runRedCheck(call{rest: []string{"203.0.113.7", "--skip", "tls", "--timeout", "1m"}, agent: true})
			answer, notes := redAnswer(t, r, err)
			if want := "red: web ok, service ok; left out [tls]; coming soon []"; answer != want {
				t.Errorf("answer = %q, want %q", answer, want)
			}
			if !slices.Contains(notes, tt.note) {
				t.Errorf("notes = %q, want %q among them", notes, tt.note)
			}
			allow := []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("192.0.2.9/32")}
			want := &redEngines{exposure: []exposure.Config{{Allow: allow}}, web: []web.Config{{Allow: allow}}}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("the engines got %+v, want only the saved scope: %+v", got, want)
			}
		})
	}
}

// With no saved permission, a yes at the terminal allows one run, held to the
// addresses of the host. It saves nothing.
func TestRedCheckOnceAPersonSaidYes(t *testing.T) {
	grantsFile(t, "[]")
	got := holdRedEngines(t)
	question := ""
	confirm := func(_, q string) bool { question = q; return true }
	r, err := runRedCheck(call{rest: []string{"203.0.113.7", "--skip", "tls"}, confirm: confirm})
	answer, notes := redAnswer(t, r, err)
	if want := "red: web ok, service ok; left out [tls]; coming soon []"; answer != want {
		t.Errorf("answer = %q, want %q", answer, want)
	}
	if slices.ContainsFunc(notes, func(n string) bool { return strings.Contains(n, "saved permission") }) {
		t.Errorf("notes = %q, but there is no saved permission", notes)
	}
	want := &redEngines{exposure: []exposure.Config{{ScopeToTarget: true}}, web: []web.Config{{ScopeToTarget: true}}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the engines got %+v, want only the addresses of the host: %+v", got, want)
	}
	if ask := fmt.Sprintf("one connection to each of %d ports of 203.0.113.7 and ask", len(exposure.Ports())); !strings.Contains(question, ask) {
		t.Errorf("the question is %q, want %q in it", question, ask)
	}
	if _, found, err := grantFor("203.0.113.7"); found || err != nil {
		t.Errorf("after one run: found %v, err %v; want no saved permission", found, err)
	}
}

// A saved permission that has ended, allows nothing or cannot be read stops
// the check before an engine is built, for an agent and for a person. The
// person is not asked for a yes in its place.
func TestRedCheckRefusesAPermissionItCannotUse(t *testing.T) {
	const (
		ended   = `[{"target":"203.0.113.7","scope":["203.0.113.7"],"level":"active","basis":"authorised","until":"2020-01-01T00:00:00Z","granted":"2019-01-01T00:00:00Z","by":"person"}]`
		noScope = `[{"target":"203.0.113.7","scope":[],"level":"active","basis":"owned","granted":"2026-01-01T00:00:00Z","by":"person"}]`
		passive = `[{"target":"203.0.113.7","scope":["203.0.113.7"],"basis":"owned","granted":"2026-01-01T00:00:00Z","by":"person"}]`
		noBasis = `[{"target":"203.0.113.7","scope":["203.0.113.7"],"level":"active","basis":"authorized","until":"2999-01-01T00:00:00Z","granted":"2026-01-01T00:00:00Z","by":"person"}]`
		noDate  = `[{"target":"203.0.113.7","scope":["203.0.113.7"],"level":"active","basis":"authorised","granted":"2026-01-01T00:00:00Z","by":"person"}]`
		damaged = `{not json`
	)
	for _, tt := range []struct{ name, grants, mode, want string }{
		{"ended", ended, modePassive, "NEEDS_PERSON: the saved permission for 203.0.113.7 ended on 2020-01-01T00:00:00Z; a person must authorise it again before another check"},
		{"ended, active", ended, modeActive, "NEEDS_PERSON: the saved permission for 203.0.113.7 ended on 2020-01-01T00:00:00Z; a person must authorise it again"},
		{"no scope", noScope, modePassive, "NEEDS_PERSON: the saved permission for 203.0.113.7 allows no address; a person must set its scope again"},
		{"no scope, active", noScope, modeActive, "NEEDS_PERSON: the saved permission for 203.0.113.7 allows no address; a person must set its scope again"},
		{"passive, active asked", passive, modeActive, "NEEDS_PERSON: the saved permission for 203.0.113.7 does not allow active web proof; a person must grant it with cops red grant add --active"},
		{"unknown basis", noBasis, modePassive, `NEEDS_PERSON: the saved permission for 203.0.113.7 cannot be used: a grant is owned or authorised, not "authorized"; a person must save it again with cops red grant add`},
		{"unknown basis, active", noBasis, modeActive, `NEEDS_PERSON: the saved permission for 203.0.113.7 cannot be used: a grant is owned or authorised, not "authorized"; a person must save it again with cops red grant add`},
		{"no end date", noDate, modePassive, "NEEDS_PERSON: the saved permission for 203.0.113.7 cannot be used: an authorised grant needs an end date; a person must save it again with cops red grant add"},
		{"damaged", damaged, modePassive, "HOME: the grants file in the cops folder is not the JSON cops wrote"},
		{"damaged, active", damaged, modeActive, "HOME: the grants file in the cops folder is not the JSON cops wrote"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			grantsFile(t, tt.grants)
			got := holdRedEngines(t)
			withActiveBudget(t)
			asked := false
			confirm := func(string, string) bool { asked = true; return true }
			for _, c := range []call{{agent: true}, {confirm: confirm}} {
				c.rest = []string{"203.0.113.7", "--mode", tt.mode}
				if _, err := runRedCheck(c); err == nil || err.Error() != tt.want {
					t.Errorf("agent %v: err = %v, want %s", c.agent, err, tt.want)
				}
			}
			if asked || !reflect.DeepEqual(got, &redEngines{}) {
				t.Errorf("asked %v, engines %+v; want no question and no engine", asked, got)
			}
		})
	}
}

// When the saved permissions cannot be read, none is found.
func TestGrantForFindsNothingItCannotRead(t *testing.T) {
	for _, tt := range []struct{ name, home, want string }{
		{"no folder", "not-absolute", "HOME: COPS_HOME is not an absolute path"},
		{"a damaged file", "", "HOME: the grants file in the cops folder is not the JSON cops wrote"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			grantsFile(t, "{not json")
			if tt.home != "" {
				t.Setenv("COPS_HOME", tt.home)
			}
			g, found, err := grantFor("203.0.113.7")
			if err == nil || err.Error() != tt.want || found || !reflect.DeepEqual(g, grant.Grant{}) {
				t.Errorf("grantFor = %+v, %v, %v; want nothing and %s", g, found, err, tt.want)
			}
		})
	}
}

// This machine itself needs no yes.
func TestRedCheckOfThisMachine(t *testing.T) {
	var got []exposure.Config
	newExposure = func(c exposure.Config) *exposure.Engine { got = append(got, c); return exposure.New(c) }
	t.Cleanup(func() { newExposure = exposure.New })
	_, a, _ := check(t, "red", "check", "127.0.0.1")
	if len(got) != 1 || !got[0].OnlyLoopback {
		t.Errorf("the engine got %+v, want it held to loopback", got)
	}
	// The red team checks service, web and tls of this machine; nothing
	// answers on loopback here, so each ends ok with no finding.
	if a.Team != "red" || len(a.Kinds) != 3 {
		t.Fatalf("answer = %+v", a)
	}
	// The report lists the asked kinds in the fixed kind order: web, tls,
	// then service.
	for i, want := range []string{"web", "tls", "service"} {
		if a.Kinds[i].Kind != want || a.Kinds[i].Status != "ok" {
			t.Errorf("kind %d = %+v, want %s ok", i, a.Kinds[i], want)
		}
	}
	// Port 443 refuses here, and both checks that ask it say so.
	if _, _, stdout := check(t, "red", "domain", "discover", "127.0.0.1"); !strings.Contains(stdout, "domain: no HTTPS was found on port 443") {
		t.Errorf("discovery does not say that there is no HTTPS: %s", stdout)
	}
	// The kinds of the blue team are not asked for here, so they do not fail it.
	if slices.Contains(a.Gate.FailedRules, "kind-skipped") {
		t.Errorf("gate = %+v", a.Gate)
	}
}

// --templates on a red check loads the folder's templates and hands them to a
// second engine, held to the same egress scope as the built ones, with the
// rate of --rate. The target is this machine here, so that scope is loopback
// only.
func TestRedCheckTemplatesWiring(t *testing.T) {
	var got []template.Config
	newTemplate = func(c template.Config) *template.Engine { got = append(got, c); return template.New(c) }
	t.Cleanup(func() { newTemplate = template.New })
	dir := tree(t, map[string]string{
		"http.yaml": "id: header-probe\ninfo:\n  name: Header probe\n  severity: info\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/\"\n    matchers:\n      - type: word\n        words:\n          - \"cops\"\n",
	})
	_, a, _ := check(t, "red", "check", "127.0.0.1", "--templates", dir, "--rate", "2")
	if len(got) != 1 {
		t.Fatalf("the template engine was built %d times, want once", len(got))
	}
	if !got[0].OnlyLoopback || got[0].ScopeToTarget || got[0].Allow != nil {
		t.Errorf("template scope = %+v, want loopback only", got[0])
	}
	if got[0].Rate != 2 {
		t.Errorf("template rate = %v, want the 2 of --rate", got[0].Rate)
	}
	if len(got[0].Templates) != 1 || got[0].Templates[0].ID != "header-probe" {
		t.Errorf("templates = %+v, want the one that was loaded", got[0].Templates)
	}
	// The run still answers the three red kinds; nothing is on loopback here.
	if a.Team != "red" || len(a.Kinds) != 3 {
		t.Fatalf("answer = %+v", a)
	}
}

// The template engine is told whether a person is at the terminal. An agent's
// run never is a person's, also when there is a terminal to ask at.
func TestRedCheckTellsTheTemplatesWhoRuns(t *testing.T) {
	dir := tree(t, map[string]string{
		"http.yaml": "id: header-probe\ninfo:\n  name: Header probe\n  severity: info\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/\"\n    matchers:\n      - type: word\n        words:\n          - \"cops\"\n",
	})
	for _, tt := range []struct {
		name          string
		c             call
		person, agent bool
	}{
		{"a person at a terminal", call{confirm: yes}, true, false},
		{"no terminal", call{}, false, false},
		{"an agent", call{agent: true}, false, true},
		{"an agent with a terminal", call{agent: true, confirm: yes}, false, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := holdRedEngines(t)
			tt.c.rest = []string{"127.0.0.1", "--templates", dir}
			if _, err := runRedCheck(tt.c); err != nil {
				t.Fatal(err)
			}
			if len(got.template) != 1 || got.template[0].Person != tt.person || got.template[0].Agent != tt.agent {
				t.Errorf("the template engine got %+v, want person %v and agent %v", got.template, tt.person, tt.agent)
			}
		})
	}
}

// Without --templates no template engine is built, so an existing red check is
// unchanged.
func TestRedCheckWithoutTemplatesBuildsNoTemplateEngine(t *testing.T) {
	built := false
	newTemplate = func(c template.Config) *template.Engine { built = true; return template.New(c) }
	t.Cleanup(func() { newTemplate = template.New })
	check(t, "red", "check", "127.0.0.1")
	if built {
		t.Error("a template engine was built without --templates")
	}
}

// A --templates folder that cannot be read, or that holds no template cops can
// run, is a plain error, not a silent run with nothing to run.
func TestRedCheckTemplatesFolderErrors(t *testing.T) {
	r := run(t, true, "red", "check", "127.0.0.1", "--templates", filepath.Join(t.TempDir(), "nope"))
	if e := decode(t, r.stdout); e.Error == nil || e.Error.Code != "NOT_FOUND" ||
		e.Error.Message != "the templates folder could not be read" || e.Error.Hint != "give a folder of template files that can be read" {
		t.Errorf("missing folder: %+v", r)
	}
	// A code template is refused by the parser, so the folder has nothing to run.
	empty := tree(t, map[string]string{"code.yaml": "id: x\ninfo:\n  name: x\ncode: []\n"})
	r = run(t, true, "red", "check", "127.0.0.1", "--templates", empty)
	if e := decode(t, r.stdout); e.Error == nil || e.Error.Code != "USAGE" {
		t.Errorf("no runnable template: %+v", r)
	}
}

// Refused template files are counted and named beside the ones that run.
// When --only leaves out every kind the templates check, the answer says that
// none ran, and the template engine stands under no kind.
func TestRedCheckSaysWhichTemplatesDidNotRun(t *testing.T) {
	dir := tree(t, map[string]string{
		"http.yaml":     "id: header-probe\ninfo:\n  name: Header probe\n  severity: info\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/\"\n    matchers:\n      - type: word\n        words:\n          - \"cops\"\n",
		"sub/code.yaml": "id: x\ninfo:\n  name: x\ncode: []\n",
	})
	const refused, none = "templates: 1 refused, so not run: sub/code.yaml (a code template runs code on this machine and is refused)", "templates: no template ran, as --only or --skip leaves out every kind they check: web"
	_, _, stdout := check(t, "red", "check", "127.0.0.1", "--only", "web", "--templates", dir)
	if !strings.Contains(stdout, refused) || strings.Contains(stdout, none) || !strings.Contains(stdout, `"name":"template"`) {
		t.Errorf("with the web kind: %s", stdout)
	}
	_, _, stdout = check(t, "red", "check", "127.0.0.1", "--only", "tls", "--templates", dir)
	if !strings.Contains(stdout, none) || strings.Contains(stdout, `"name":"template"`) {
		t.Errorf("without the web kind: %s", stdout)
	}
}

// The names of refused files are cleaned, and only the first are given.
func TestTemplateNotesCleanTheNames(t *testing.T) {
	got := templateNotes(nil, template.Loaded{Files: 3, Refused: 3, RefusedFiles: []template.Refusal{{Name: "a\x1b[2J.yaml", Reason: "why"}, {Name: "b.yaml", Reason: "because"}}}, redKinds)
	if len(got) != 1 || !strings.Contains(got[0], "templates: 3 refused, so not run: a?[2J.yaml (why), b.yaml (because) and 1 more") {
		t.Errorf("notes = %q", got)
	}
	got = templateNotes(nil, template.Loaded{Files: 1, Refused: 1, RefusedFiles: []template.Refusal{{Name: strings.Repeat("é", 101), Reason: "why"}}}, redKinds)
	if len(got) != 1 || !strings.Contains(got[0], ": "+strings.Repeat("é", 100)+"... (why)") {
		t.Errorf("a long name: %q", got)
	}
}

// The notes count the refused files that are not named, and name each kind
// once that the templates check when none of them ran.
func TestTemplateNotesCountFilesAndKinds(t *testing.T) {
	http := &template.Template{HTTP: []template.HTTPRequest{{}}}
	scripted := &template.Template{Scripted: true}
	named := []template.Refusal{{Name: "a.yaml", Reason: "why"}, {Name: "b.yaml", Reason: "because"}}
	name100 := strings.Repeat("n", 100)
	for _, tt := range []struct {
		name   string
		tmpls  []*template.Template
		loaded template.Loaded
		kinds  []finding.Kind
		want   []string
	}{
		{"none refused", []*template.Template{http}, template.Loaded{Files: 1}, redKinds, nil},
		{"all refused files named", nil, template.Loaded{Files: 2, Refused: 2, RefusedFiles: named}, redKinds,
			[]string{"templates: 2 refused, so not run: a.yaml (why), b.yaml (because)"}},
		{"five refused files not named", nil, template.Loaded{Files: 7, Refused: 7, RefusedFiles: named}, redKinds,
			[]string{"templates: 7 refused, so not run: a.yaml (why), b.yaml (because) and 5 more"}},
		{"a name of 100 characters", nil, template.Loaded{Files: 1, Refused: 1, RefusedFiles: []template.Refusal{{Name: name100, Reason: "why"}}}, redKinds,
			[]string{"templates: 1 refused, so not run: " + name100 + " (why)"}},
		{"a scripted template checks nothing", []*template.Template{scripted, http, http}, template.Loaded{Files: 3}, []finding.Kind{finding.KindTLS},
			[]string{"templates: no template ran, as --only or --skip leaves out every kind they check: web"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := templateNotes(tt.tmpls, tt.loaded, tt.kinds); !slices.Equal(got, tt.want) {
				t.Errorf("notes = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestParseHost(t *testing.T) {
	// A name is at most 253 characters, without the dot at its end.
	label := strings.Repeat("a", 63)
	name253 := label + "." + label + "." + label + "." + strings.Repeat("b", 61)
	name254 := name253 + "b"
	for _, tt := range []struct {
		in, host string
		own, ok  bool
	}{
		{name253, name253, false, true}, {name253 + ".", name253, false, true}, {name254, "", false, false},
		{"localhost", "localhost", true, true}, {"127.0.0.1", "127.0.0.1", true, true},
		{"::1", "::1", true, true}, {"::ffff:127.0.0.1", "127.0.0.1", true, true},
		{"App.Example.com.", "app.example.com", false, true}, {"203.0.113.7", "203.0.113.7", false, true},
		{"::ffff:203.0.113.7", "203.0.113.7", false, true},
		{"localhost.example.com", "localhost.example.com", false, true},
		{"0.0.0.0", "", false, false}, {"::", "", false, false}, {"224.0.0.1", "", false, false},
		{"127.1", "", false, false}, {"2130706433", "", false, false}, {"0x7f000001", "", false, false},
		{"fe80::1%en0", "", false, false}, {"10.0.0.0/8", "", false, false},
		{"https://example.com", "", false, false}, {"example.com:80", "", false, false},
		{"user@example.com", "", false, false}, {"example.com/x", "", false, false},
		{"a\r\nb", "", false, false}, {"exаmple.com", "", false, false}, {"", "", false, false},
	} {
		host, own, ok := parseHost(tt.in)
		if host != tt.host || own != tt.own || ok != tt.ok {
			t.Errorf("parseHost(%q) = %q, %v, %v; want %q, %v, %v", tt.in, host, own, ok, tt.host, tt.own, tt.ok)
		}
	}
}

// A built command above change tier runs only when its own code asks.
func TestTheRouterStopsABuiltCommandThatDoesNotAsk(t *testing.T) {
	ran := false
	k := Key{Verb: "fake"}
	rt := router{
		tree:     buildTree([]Leaf{{Path: []string{"fake"}, Key: k}}),
		tierOf:   func(Key) (Tier, bool) { return TierDangerous, true },
		handlers: map[Key]handler{k: func(call) (Result, *out.Error) { ran = true; return Result{}, nil }},
	}
	var stdout, stderr bytes.Buffer
	if code := rt.run([]string{"fake"}, Env{Stdout: &stdout, Stderr: &stderr}); code != out.ExitPolicy || ran {
		t.Errorf("exit %d, ran %v", code, ran)
	}
	for k := range asksItself {
		if tier, ok := TierOf(k); !ok || tier <= TierChange || handlers[k] == nil {
			t.Errorf("asksItself names %+v, which is not a built command above change tier", k)
		}
	}
}

// A kind the run asked for and did not check fails the gate, whether it was
// named or came by default; one left out with --skip or by --only does not.
// The data here is a lockfile and no advisory data, so the dependency kind
// is skipped whenever it is asked for.
func TestASkippedKindFailsTheGate(t *testing.T) {
	root := tree(t, map[string]string{"package-lock.json": `{"lockfileVersion":3,"packages":{"":{"name":"m"}}}` + "\n"})
	for _, tt := range []struct {
		name  string
		args  []string
		rules []string
	}{
		{"default kinds", nil, []string{"kind-skipped"}},
		{"named with another", []string{"--only", "secret,dependency"}, []string{"kind-skipped"}},
		{"named alone", []string{"--only", "dependency"}, []string{"kind-failed", "kind-skipped"}},
		{"left out with --skip", []string{"--skip", "dependency"}, []string{}},
		{"left out by --only", []string{"--only", "secret"}, []string{}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			code, a, _ := check(t, append([]string{"blue", "check", root}, tt.args...)...)
			want := out.ExitOK
			if len(tt.rules) > 0 {
				want = out.ExitGateFailed
			}
			if code != want || a.Gate.Passed != (len(tt.rules) == 0) || !slices.Equal(a.Gate.FailedRules, tt.rules) {
				t.Errorf("exit %d, gate %+v; want exit %d, failed rules %v", code, a.Gate, want, tt.rules)
			}
			asked := slices.ContainsFunc(a.Kinds, func(k struct{ Kind, Status, Reason string }) bool { return k.Kind == "dependency" })
			if asked != (len(tt.rules) > 0) {
				t.Errorf("dependency in kinds = %v, kinds %+v", asked, a.Kinds)
			}
		})
	}

	// The answer names both ways out next to the failure.
	r := run(t, false, "blue", "check", root)
	for _, s := range []string{"blue team: FAILED (kind-skipped)", "dependency skipped", "cops update --data", "--advisories", "--skip dependency"} {
		if !strings.Contains(r.stdout, s) {
			t.Errorf("the text lacks %q:\n%s", s, r.stdout)
		}
	}
	// The JSON keeps its shape.
	r = run(t, true, "blue", "check", root)
	if !strings.Contains(r.stdout, `"gate":{"passed":false,"policy":"default","failed_rules":["kind-skipped"]}`) {
		t.Errorf("the gate in JSON: %s", r.stdout)
	}
}

// A kind the person left out with --skip is named in the answer, in the
// text and in the JSON, in the order of the team's kinds, each once. The
// gate does not read it: a kind left out on purpose never fails it. A kind
// that --only did not name is not named: the person said what to check. A
// kind that is coming soon is not named either: it could not have been checked.
func TestSkipNamesTheKindsLeftOut(t *testing.T) {
	root := tree(t, map[string]string{"package-lock.json": `{"lockfileVersion":3,"packages":{"":{"name":"m"}}}` + "\n"})
	for _, tt := range []struct {
		name string
		args []string
		left []string
	}{
		{"default kinds", nil, nil},
		{"left out with --skip", []string{"--skip", "dependency"}, []string{"dependency"}},
		{"two, in the team's order", []string{"--skip", "workflow,dependency"}, []string{"dependency", "workflow"}},
		{"named by --only and left out", []string{"--only", "secret,dependency", "--skip", "dependency"}, []string{"dependency"}},
		{"in the team's order, not the order of --only", []string{"--only", "iac,secret,dependency", "--skip", "dependency,iac"}, []string{"dependency", "iac"}},
		{"a kind named twice is named once", []string{"--only", "dependency,dependency,secret", "--skip", "dependency,dependency"}, []string{"dependency"}},
		{"left out by --only", []string{"--only", "secret"}, nil},
		{"--skip of a kind --only did not name", []string{"--only", "secret", "--skip", "dependency"}, nil},
		// A kind that is coming soon could not have been checked: it is under
		// "not checked (coming soon)" and never here.
		{"--skip of a kind that is coming soon", []string{"--only", "secret,code", "--skip", "code"}, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			args := append([]string{"blue", "check", root}, tt.args...)
			_, a, stdout := check(t, args...)
			if !slices.Equal(a.LeftOut, tt.left) {
				t.Errorf("left_out = %v, want %v", a.LeftOut, tt.left)
			}
			if tt.left == nil && !strings.Contains(stdout, `"left_out":[]`) {
				t.Errorf("an empty left_out is not []: %s", stdout)
			}
			text := run(t, false, args...).stdout
			line := "not checked, left out with --skip: " + strings.Join(tt.left, ", ") + "\n"
			if has := strings.Contains(text, line); has != (tt.left != nil) {
				t.Errorf("the text has the line %q = %v:\n%s", line, has, text)
			}
		})
	}

	// The gate does not change: skipped on purpose passes.
	code, a, _ := check(t, "blue", "check", root, "--skip", "dependency")
	if code != out.ExitOK || !a.Gate.Passed {
		t.Errorf("exit %d, gate %+v", code, a.Gate)
	}
	// web is a built red kind now (the passive web checks): named by --only
	// and left out with --skip, it is reported under left_out, not coming soon.
	_, a, stdout := check(t, "red", "check", "127.0.0.1", "--only", "service,web", "--skip", "web")
	if !slices.Equal(a.LeftOut, []string{"web"}) || slices.Contains(a.ComingSoon, "web") {
		t.Errorf("red: left_out = %v, coming_soon = %v", a.LeftOut, a.ComingSoon)
	}
	if !strings.Contains(stdout, `"left_out":["web"]`) {
		t.Errorf("red: left_out is not [\"web\"] in the JSON: %s", stdout)
	}
}

// The note that names --skip as a way on must show only where that way
// works: with --only dependency it is a usage error.
func TestTheNoteOffersSkipOnlyWhereItWorks(t *testing.T) {
	root := tree(t, map[string]string{"package-lock.json": `{"lockfileVersion":3,"packages":{"":{"name":"m"}}}` + "\n"})
	for _, tt := range []struct {
		name string
		args []string
		skip bool
	}{
		{"default kinds", nil, true},
		{"dependency with another", []string{"--only", "dependency,secret"}, true},
		{"dependency alone", []string{"--only", "dependency"}, false},
		{"dependency named twice", []string{"--only", "dependency,dependency"}, false},
		{"dependency named twice with another", []string{"--only", "dependency,dependency,secret"}, true},
		{"dependency alone by --skip", []string{"--skip", "secret,iac,workflow"}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			args := append([]string{"blue", "check", root}, tt.args...)
			for _, asPerson := range []bool{false, true} {
				stdout := run(t, !asPerson, args...).stdout
				if has := strings.Contains(stdout, "--skip dependency"); has != tt.skip {
					t.Errorf("person %v: the note names --skip dependency = %v:\n%s", asPerson, has, stdout)
				}
				for _, s := range []string{"cops update --data", "--advisories"} {
					if !strings.Contains(stdout, s) {
						t.Errorf("person %v: the note lacks %q:\n%s", asPerson, s, stdout)
					}
				}
			}
		})
	}
	// The pair the old note named is a usage error.
	if r := run(t, true, "blue", "check", root, "--only", "dependency", "--skip", "dependency"); r.code != out.ExitUsage {
		t.Errorf("--only dependency --skip dependency: %+v", r)
	}
}

// A secret in UTF-16 text is found. A file whose name says it is text but
// that holds a NUL byte, and a link out of the folder, are not a pass.
func TestUTF16TextIsReadAndWhatIsNotReadIsNotAPass(t *testing.T) {
	var u16 []byte
	for _, r := range "T=" + fakeSecret() + "\n" {
		u16 = append(u16, byte(r), 0)
	}
	code, a, stdout := check(t, "blue", "check", "--only", "secret", tree(t, map[string]string{"a.txt": "\xff\xfe" + string(u16)}))
	if code != out.ExitGateFailed || !slices.Contains(a.Gate.FailedRules, "secret-found") || len(a.Findings) != 1 {
		t.Errorf("UTF-16: exit %d, gate %+v: %s", code, a.Gate, stdout)
	}
	code, a, stdout = check(t, "blue", "check", "--only", "secret", tree(t, map[string]string{"app.js": "x = 1;\x00 y = 2;\n"}))
	if code != out.ExitGateFailed || !slices.Equal(a.Gate.FailedRules, []string{"kind-incomplete"}) || !strings.Contains(stdout, "NUL byte") {
		t.Errorf("NUL byte: exit %d, gate %+v: %s", code, a.Gate, stdout)
	}
	code, a, stdout = check(t, "blue", "check", "--only", "secret", tree(t, map[string]string{"a.txt": "\xff\xfe\x00\x00" + "T\x00\x00\x00"}))
	if code != out.ExitGateFailed || !slices.Equal(a.Gate.FailedRules, []string{"kind-incomplete"}) || !strings.Contains(stdout, "UTF-32") {
		t.Errorf("UTF-32: exit %d, gate %+v: %s", code, a.Gate, stdout)
	}
	root := tree(t, map[string]string{"ok.txt": "clean\n"})
	if err := os.Symlink(t.TempDir(), filepath.Join(root, "out")); err != nil {
		t.Fatal(err)
	}
	code, a, stdout = check(t, "blue", "check", "--only", "secret", root)
	if code != out.ExitGateFailed || !slices.Equal(a.Gate.FailedRules, []string{"kind-incomplete"}) || !strings.Contains(stdout, "out of the folder") {
		t.Errorf("link out: exit %d, gate %+v: %s", code, a.Gate, stdout)
	}
}

// The folders of installed packages are passed over: a value in them does
// not fail the gate, and the answer says how many and why.
func TestInstalledPackagesArePassedOver(t *testing.T) {
	root := tree(t, map[string]string{
		"app.txt":                 "hello\n",
		"package.json":            `{"name": "app"}`,
		"node_modules/pkg/a.js":   "T=" + fakeSecret() + "\n",
		"web/package-lock.json":   "{}\n",
		"web/node_modules/b/b.js": "T=" + fakeSecret() + "\n",
	})
	code, a, stdout := check(t, "blue", "check", "--only", "secret", root)
	if code != out.ExitOK || !a.Gate.Passed || !strings.Contains(stdout, `"installed":2`) ||
		!strings.Contains(stdout, `"installed_folders":["node_modules","web/node_modules"]`) ||
		!strings.Contains(stdout, "2 folders of installed packages") || !strings.Contains(stdout, "were passed over: node_modules, web/node_modules;") {
		t.Errorf("node_modules: exit %d, gate %+v: %s", code, a.Gate, stdout)
	}
	root = tree(t, map[string]string{"package.json": "{}\n", "node_modules/pkg/a.js": "x\n"})
	if _, _, stdout = check(t, "blue", "check", "--only", "secret", root); !strings.Contains(stdout, "1 folder of installed packages") || !strings.Contains(stdout, "was passed over: node_modules;") {
		t.Errorf("one folder: %s", stdout)
	}
	// Twelve: the note names the first ten and says how many more.
	files := map[string]string{}
	for i := range 12 {
		files[fmt.Sprintf("app%02d/package.json", i)] = "{}\n"
		files[fmt.Sprintf("app%02d/node_modules/p/a.js", i)] = "x\n"
	}
	_, _, stdout = check(t, "blue", "check", "--only", "secret", tree(t, files))
	if !strings.Contains(stdout, "12 folders of installed packages") || !strings.Contains(stdout, "app00/node_modules, app01/node_modules,") ||
		!strings.Contains(stdout, "app09/node_modules and 2 more;") || strings.Contains(stdout, "app10/") {
		t.Errorf("twelve folders: %s", stdout)
	}
}

// A Python virtual environment passes the gate: its interpreter links out
// of the folder are let through, counted and named in a note. Its files are
// scanned as any other, and a pyvenv.cfg with no home line gives no help.
func TestVirtualEnvironmentPassesTheGate(t *testing.T) {
	// links makes each link, a slash path under root, point out of root.
	links := func(root string, names ...string) string {
		for _, name := range names {
			p := filepath.Join(root, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(t.TempDir(), path.Base(name)), p); err != nil {
				t.Fatal(err)
			}
		}
		return root
	}
	venv := func(files map[string]string) string {
		return links(tree(t, files), "venv/bin/python", "venv/bin/python3")
	}
	const marker = "home = /usr/bin\n"
	note := "links to the Python interpreter of virtual environments"
	code, a, stdout := check(t, "blue", "check", "--only", "secret", venv(map[string]string{"app.py": "print(1)\n", "venv/pyvenv.cfg": marker}))
	if code != out.ExitOK || !a.Gate.Passed || !strings.Contains(stdout, `"venv_links":2`) || !strings.Contains(stdout, "2 "+note) {
		t.Errorf("a virtual environment: exit %d, gate %+v: %s", code, a.Gate, stdout)
	}
	win := links(tree(t, map[string]string{"env/pyvenv.cfg": marker}), "env/Scripts/python.exe")
	code, a, stdout = check(t, "blue", "check", "--only", "secret", win)
	if code != out.ExitOK || !a.Gate.Passed || !strings.Contains(stdout, `"venv_links":1`) || !strings.Contains(stdout, "1 link to the Python interpreter of a virtual environment ") {
		t.Errorf("the Windows layout: exit %d, gate %+v: %s", code, a.Gate, stdout)
	}
	other := links(tree(t, map[string]string{"venv/pyvenv.cfg": marker}), "venv/bin/node")
	code, a, stdout = check(t, "blue", "check", "--only", "secret", other)
	if code != out.ExitGateFailed || !slices.Equal(a.Gate.FailedRules, []string{"kind-incomplete"}) || strings.Contains(stdout, note) {
		t.Errorf("another link under bin: exit %d, gate %+v: %s", code, a.Gate, stdout)
	}
	for name, files := range map[string]map[string]string{
		"in site-packages":           {"venv/pyvenv.cfg": marker, "venv/lib/python3.12/site-packages/x/conf.env": "T=" + fakeSecret() + "\n"},
		"in bin/activate":            {"venv/pyvenv.cfg": marker, "venv/bin/activate": "export T=" + fakeSecret() + "\n"},
		"beside an empty pyvenv.cfg": {"venv/pyvenv.cfg": "", "venv/lib/conf.env": "T=" + fakeSecret() + "\n"},
	} {
		code, a, stdout := check(t, "blue", "check", "--only", "secret", venv(files))
		if code != out.ExitGateFailed || !slices.Contains(a.Gate.FailedRules, "secret-found") || len(a.Findings) != 1 {
			t.Errorf("a token %s: exit %d, gate %+v: %s", name, code, a.Gate, stdout)
		}
	}
	code, a, stdout = check(t, "blue", "check", "--only", "secret", venv(map[string]string{"venv/pyvenv.cfg": "version = 3.12.1\n"}))
	if code != out.ExitGateFailed || !slices.Equal(a.Gate.FailedRules, []string{"kind-incomplete"}) || strings.Contains(stdout, note) {
		t.Errorf("pyvenv.cfg without home: exit %d, gate %+v: %s", code, a.Gate, stdout)
	}
}

// A placeholder value that the stopwords drop is counted allowed, and says
// nothing about virtual environments.
func TestAllowedValueGivesNoVirtualEnvironmentNote(t *testing.T) {
	code, a, stdout := check(t, "blue", "check", "--only", "secret", tree(t, map[string]string{"conf.py": "password = \"placeholder-Qz7Rk2Wm9Lp4\"\n"}))
	if code != out.ExitOK || !a.Gate.Passed || !strings.Contains(stdout, `"allowed":1`) || strings.Contains(stdout, "virtual environment") {
		t.Errorf("exit %d, gate %+v: %s", code, a.Gate, stdout)
	}
}

func TestBlueCheckReadsTheGitHistory(t *testing.T) {
	root := tree(t, map[string]string{"app.env": "T=" + fakeSecret() + "\n"})
	gitIn(t, root, "init", "-q")
	gitIn(t, root, "add", "-A")
	gitIn(t, root, "commit", "-q", "-m", "one")
	commit := gitIn(t, root, "rev-parse", "HEAD")
	if err := os.WriteFile(filepath.Join(root, "app.env"), []byte("T=\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitIn(t, root, "commit", "-q", "-a", "-m", "two")

	// Without the flag the folder passes, and the answer says what it left.
	pack := advisories(t)
	code, a, stdout := check(t, "blue", "check", root, "--advisories", pack)
	if code != out.ExitOK || len(a.Findings) != 0 || !strings.Contains(stdout, "add --history") {
		t.Errorf("without --history: exit %d, %s", code, stdout)
	}
	if _, _, stdout := check(t, "blue", "check", root, "--skip", "secret"); strings.Contains(stdout, "--history") {
		t.Error("the note is there when secrets are not checked")
	}
	code, a, stdout = check(t, "blue", "check", "--history", root)
	if code != out.ExitGateFailed || len(a.Findings) != 1 || !strings.Contains(stdout, `"commit":"`+commit+`"`) || strings.Contains(stdout, "add --history") {
		t.Errorf("with --history: exit %d, %s", code, stdout)
	}
	r := run(t, false, "blue", "check", "--history", root)
	if !strings.Contains(r.stdout, "at app.env:1 in commit "+commit+"\n") {
		t.Errorf("person: %s", r.stdout)
	}
	if strings.Contains(stdout+r.stdout+r.stderr, fakeSecret()[4:16]) {
		t.Error("the answer holds a part of the value")
	}

	// Half a history is not a clean one.
	gitIn(t, root, "rm", "-q", "app.env")
	gitIn(t, root, "commit", "-q", "-m", "three")
	shallow := filepath.Join(t.TempDir(), "s")
	gitIn(t, root, "clone", "-q", "--depth=1", "file://"+filepath.ToSlash(root), shallow)
	code, a, stdout = check(t, "blue", "check", "--history", "--advisories", pack, shallow)
	if code != out.ExitGateFailed || !slices.Equal(a.Gate.FailedRules, []string{"kind-incomplete"}) || !strings.Contains(stdout, "--unshallow") {
		t.Errorf("shallow: exit %d, %s", code, stdout)
	}

	// An empty history is said to be one.
	empty := tree(t, nil)
	gitIn(t, empty, "init", "-q")
	if code, _, stdout = check(t, "blue", "check", "--history", "--advisories", pack, empty); code != out.ExitOK || !strings.Contains(stdout, "no commit was read") {
		t.Errorf("no commits: exit %d, %s", code, stdout)
	}

	// No repository: said plainly, not a clean answer.
	r = run(t, true, "blue", "check", "--history", tree(t, nil))
	if e := decode(t, r.stdout); r.code != out.ExitError || e.Error == nil || e.Error.Code != "HISTORY" {
		t.Errorf("no repository: %+v", r)
	}
	r = run(t, true, "blue", "check", "--history", "--only", "iac", root)
	if r.code != out.ExitUsage {
		t.Errorf("--history without secrets: %+v", r)
	}
}

// gitIn runs git to make a repository for a test; cops itself never does.
func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, "GIT_") {
			cmd.Env = append(cmd.Env, e)
		}
	}
	cmd.Env = append(cmd.Env, "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@example.invalid", "GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@example.invalid")
	b, err := cmd.Output()
	if err != nil {
		t.Fatalf("git %v: %v", args, err)
	}
	return strings.TrimSpace(string(b))
}

// The kinds that are coming soon are named so, in the words the release keeps.
func TestTextNamesKindsComingSoon(t *testing.T) {
	d := checkData{ComingSoon: []finding.Kind{finding.KindCode, finding.KindPackage, finding.KindLicense}}
	if want := "not checked (coming soon): code, package, license\n"; !strings.Contains(d.text(), want) {
		t.Errorf("text = %q, want the line %q", d.text(), want)
	}
}

// A go.mod file that names no Go release says that Go itself was not checked,
// and the gate still passes; one that names a release has no such note.
func TestGoThatIsNotCheckedIsSaid(t *testing.T) {
	const note = "dependency: the Go standard library and toolchain were not checked for 1 go.mod file, which names no Go release"
	for line, unknown := range map[string]bool{"go 1.27": true, "go 1.27.5": false} {
		root := tree(t, map[string]string{"go.mod": "module example.com/m\n\n" + line + "\n"})
		code, a, stdout := check(t, "blue", "check", root, "--only", "dependency", "--advisories", advisories(t))
		if code != out.ExitOK || !a.Gate.Passed || strings.Contains(stdout, note) != unknown || strings.Contains(stdout, `"go_unknown":1`) != unknown {
			t.Errorf("%s: exit %d, gate %+v, want the note %v: %s", line, code, a.Gate, unknown, stdout)
		}
	}
	if got := goUnknownNote(2); !strings.Contains(got, "for 2 go.mod files, which name no Go release") {
		t.Errorf("note = %q", got)
	}
}

// An advisory that was left out because it has no end is told in a note, and
// does not fail the gate.
func TestAnAdvisoryWithoutAnEndIsSaid(t *testing.T) {
	root := tree(t, map[string]string{"go.mod": "module example.com/m\n\ngo 1.22\n\nrequire example.com/x v0.9.0\n"})
	data := tree(t, map[string]string{"a.json": `{"id":"GHSA-1","affected":[{"package":{"ecosystem":"Go","name":"example.com/x/pkg"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`})
	code, a, stdout := check(t, "blue", "check", root, "--only", "dependency", "--advisories", data)
	if code != out.ExitOK || !a.Gate.Passed || len(a.Findings) != 0 || !strings.Contains(stdout, `"no_end":1`) || !strings.Contains(stdout, "dependency: 1 advisory names a path below a Go module used here, and no version that fixes the flaw: GHSA-1;") {
		t.Errorf("exit %d, gate %+v: %s", code, a.Gate, stdout)
	}
	if got := noEndNote(12, []string{"GHSA-1", "GHSA-2"}); !strings.Contains(got, "12 advisories name a path") || !strings.Contains(got, ": GHSA-1, GHSA-2 and 10 more;") {
		t.Errorf("note = %q", got)
	}
}

// Of eleven advisories that were left out, the note names ten.
func TestElevenAdvisoriesWithoutAnEndAreSaid(t *testing.T) {
	root := tree(t, map[string]string{"go.mod": "module example.com/m\n\ngo 1.22\n\nrequire example.com/x v0.9.0\n"})
	files := map[string]string{}
	var ids []string
	for i := range 11 {
		id := fmt.Sprintf("GHSA-%02d", i)
		files[id+".json"] = `{"id":"` + id + `","affected":[{"package":{"ecosystem":"Go","name":"example.com/x/pkg"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`
		ids = append(ids, id)
	}
	code, a, stdout := check(t, "blue", "check", root, "--only", "dependency", "--advisories", tree(t, files))
	want := "dependency: 11 advisories name a path below a Go module used here, and no version that fixes the flaw: " + strings.Join(ids[:10], ", ") + " and 1 more;"
	if code != out.ExitOK || !a.Gate.Passed || !strings.Contains(stdout, `"no_end":11`) || !strings.Contains(stdout, want) {
		t.Errorf("exit %d, gate %+v, want %q: %s", code, a.Gate, want, stdout)
	}
}

// The files whose packages were not checked are named in a note, with what to
// do for each sort that is there and for no other.
func TestUnsupportedFilesAreSaid(t *testing.T) {
	const cargo, lockless, other = "list the crate in the members of its workspace", "needs the lockfile of its package manager beside it", "does not read yet"
	for _, c := range []struct {
		files map[string]string
		named string
		want  []string
		not   []string
	}{
		{map[string]string{"web/bun.lock": "{}\n"}, "1 file were not checked: web/bun.lock;", []string{other}, []string{cargo, lockless}},
		{map[string]string{"web/package.json": "{}\n"}, "1 file were not checked: web/package.json;", []string{lockless}, []string{cargo, other}},
		{map[string]string{"y/Cargo.toml": "[package]\nname = \"fake\"\n", "z/Cargo.toml": "[package]\nname = \"fake\"\n"},
			"2 files were not checked: y/Cargo.toml, z/Cargo.toml;", []string{cargo, "have the same name, rename or remove the copy"}, []string{lockless, other}},
	} {
		c.files["go.mod"] = "module example.com/m\n\ngo 1.27.5\n"
		code, a, stdout := check(t, "blue", "check", tree(t, c.files), "--only", "dependency", "--advisories", advisories(t))
		if code != out.ExitGateFailed || !slices.Equal(a.Gate.FailedRules, []string{"kind-incomplete"}) || !strings.Contains(stdout, c.named) {
			t.Errorf("exit %d, gate %+v, want %q: %s", code, a.Gate, c.named, stdout)
		}
		for _, w := range c.want {
			if !strings.Contains(stdout, w) {
				t.Errorf("%s: the note lacks %q: %s", c.named, w, stdout)
			}
		}
		for _, w := range c.not {
			if strings.Contains(stdout, w) {
				t.Errorf("%s: the note holds %q, which is for another sort", c.named, w)
			}
		}
	}
	if got := unsupportedNote(12, []string{"a/uv.lock"}); !strings.Contains(got, "12 files were not checked: a/uv.lock and 11 more;") {
		t.Errorf("note = %q", got)
	}
	if got := unsupportedNote(1, nil); !strings.Contains(got, "1 file were not checked; ") || !strings.Contains(got, other) {
		t.Errorf("a file that is not named: %q", got)
	}
}
