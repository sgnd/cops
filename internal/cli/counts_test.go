package cli

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/cops/internal/engine"
	"github.com/sgnd/cops/internal/engine/exposure"
	"github.com/sgnd/cops/internal/engine/web"
	"github.com/sgnd/cops/internal/finding"
	"github.com/sgnd/cops/internal/out"
)

// The blue check explains allowed and not_found, to a person and in the
// JSON, and only when they are there.
func TestBlueCheckExplainsItsCounts(t *testing.T) {
	const allowed, notFound = "secret: allowed 1 counts", "iac: not_found means"
	odd := tree(t, map[string]string{"conf.py": "password = \"placeholder-Qz7Rk2Wm9Lp4\"\n"})
	plain := tree(t, map[string]string{"Dockerfile": "FROM scratch\n"})
	for _, agent := range []bool{true, false} {
		got := run(t, agent, "blue", "check", odd, "--only", "secret,iac").stdout
		for _, want := range []string{allowed, notFound} {
			if !strings.Contains(got, want) {
				t.Errorf("agent %v: the answer lacks %q:\n%s", agent, want, got)
			}
		}
		got = run(t, agent, "blue", "check", plain, "--only", "secret,iac").stdout
		if strings.Contains(got, "allowed") || strings.Contains(got, "not_found") {
			t.Errorf("agent %v: a count that is not there is explained:\n%s", agent, got)
		}
	}
}

// One rule may let a value through and another report it, so the note does
// not say that an allowed value is no finding.
func TestAnAllowedValueCanStillBeAFinding(t *testing.T) {
	phrase := strings.Join([]string{"Fake", "quiet", "river", "lantern", "hollow"}, "_") // made up
	_, a, stdout := check(t, "blue", "check", tree(t, map[string]string{"app.env": "DB_PASSWORD=" + phrase + "\n"}), "--only", "secret")
	if len(a.Findings) != 1 || a.Findings[0].Rule != "generic-passphrase" || !strings.Contains(stdout, `"allowed":1`) {
		t.Fatalf("want one finding by generic-passphrase and one allowed: %s", stdout)
	}
	if !strings.Contains(stdout, "that rule does not report it, but another rule still may") {
		t.Errorf("the note does not say that another rule may report it: %s", stdout)
	}
}

// The red check names every port it asked.
func TestRedCheckNamesThePortsItAsked(t *testing.T) {
	var ports []string
	for _, p := range exposure.Ports() {
		ports = append(ports, strconv.Itoa(p))
	}
	for _, agent := range []bool{true, false} {
		got := run(t, agent, "red", "check", "127.0.0.1").stdout
		for _, want := range []string{" ports: " + strings.Join(ports, ", "), "web, tls: ", " to port 443"} {
			if !strings.Contains(got, want) {
				t.Errorf("agent %v: the answer lacks %q:\n%s", agent, want, got)
			}
		}
	}
}

// More connections than ports are explained; one for each port needs no
// reason. The requests a template adds to a kind are not counted as the
// engine's.
func TestCountNotesOfARedCheck(t *testing.T) {
	kind := func(k finding.Kind, name string, n int) engine.KindReport {
		return engine.KindReport{Kind: k, Status: engine.StatusOK, Counts: map[engine.Count]int{engine.CountRequests: n + 5},
			Engines: []engine.EngineReport{
				{Name: name, Status: engine.StatusOK, Counts: map[engine.Count]int{engine.CountRequests: n}},
				{Name: "template", Status: engine.StatusOK, Counts: map[engine.Count]int{engine.CountRequests: 5}},
			}}
	}
	n := len(exposure.Ports())
	one, two := countNotes([]engine.KindReport{kind(finding.KindService, exposure.Name, n)}), countNotes([]engine.KindReport{kind(finding.KindService, exposure.Name, 2*n)})
	if len(one) != 1 || !strings.HasPrefix(one[0], "service: tried "+strconv.Itoa(n)+" connections to ") || strings.Contains(one[0], "every address") {
		t.Errorf("one address: %q", one)
	}
	if len(two) != 1 || !strings.HasPrefix(two[0], "service: tried "+strconv.Itoa(2*n)+" connections to ") || !strings.Contains(two[0], "every address") {
		t.Errorf("two addresses: %q", two)
	}
	got := countNotes([]engine.KindReport{kind(finding.KindWeb, web.Name, 1)})
	if !slices.Equal(got, []string{"web: tried 1 connection to port 443"}) {
		t.Errorf("web alone: %q", got)
	}
	got = countNotes([]engine.KindReport{kind(finding.KindWeb, web.Name, 4), kind(finding.KindTLS, web.Name, 4)})
	// The line of each kind shows 9 here, with the template's requests.
	if !slices.Equal(got, []string{"web, tls: tried 4 connections to port 443; one check does both kinds, so each count includes this"}) {
		t.Errorf("web and tls: %q", got)
	}
	// An address outside the permission is counted and never reached.
	for _, k := range []engine.KindReport{kind(finding.KindService, exposure.Name, n), kind(finding.KindWeb, web.Name, 1)} {
		k.Engines[0].Counts[engine.CountNotSeen] = 1
		if got := countNotes([]engine.KindReport{k}); len(got) != 1 || !strings.Contains(got[0], "outside the permission is counted here, but is not made") {
			t.Errorf("%s, not seen: %q", k.Kind, got)
		}
	}
}

// An engine that stopped at a limit is named once, with its kinds and the
// limit; the engine beside it is not.
func TestStopNotesNameTheLimit(t *testing.T) {
	kind := func(k finding.Kind, name string, s engine.Stop) engine.KindReport {
		return engine.KindReport{Kind: k, Status: engine.StatusOK, Engines: []engine.EngineReport{
			{Name: "other", Status: engine.StatusOK}, {Name: name, Status: engine.StatusOK, Stopped: s}}}
	}
	for _, tt := range []struct {
		name string
		stop engine.Stop
		want string
	}{
		{"template", engine.StopTarget, "the templates stopped before the end, at the limit of 200 requests to one host;"},
		{"template", engine.StopRun, "the limit of 1000 requests in one run;"},
		{"webactive", engine.StopTarget, "the active checks stopped before the end, at the limit of 2000 requests to one host;"},
		{"webactive", engine.StopDeadline, "the limit of 10 minutes for one run;"},
		{"webactive", engine.StopTimeout, "the time --timeout gives each engine;"},
	} {
		got := countNotes([]engine.KindReport{kind(finding.KindWeb, tt.name, tt.stop), kind(finding.KindTLS, tt.name, tt.stop)})
		if len(got) != 1 || !strings.HasPrefix(got[0], "web, tls: not complete: ") || !strings.Contains(got[0], tt.want) {
			t.Errorf("%s, %s: %q, want %q", tt.name, tt.stop, got, tt.want)
		}
	}
}

// A run that every page refused is not complete for the web kind alone: the
// note does not name the kinds beside it.
func TestTheRefusalNoteNamesTheWebKindAlone(t *testing.T) {
	kind := func(k finding.Kind, name string, s engine.Stop) engine.KindReport {
		return engine.KindReport{Kind: k, Status: engine.StatusOK, Engines: []engine.EngineReport{
			{Name: name, Status: engine.StatusOK, Stopped: s, Counts: map[engine.Count]int{engine.CountRequests: 3, engine.CountRefused: 2}}}}
	}
	for name, who := range map[string]string{"template": "the templates", "webactive": "the active checks"} {
		got := countNotes([]engine.KindReport{kind(finding.KindWeb, name, engine.StopRefused), kind(finding.KindTLS, name, "")})
		want := "web: not complete: every page that answered " + who + " was a refusal or an error (HTTP 401, 403, 429 or 5xx), so the application itself was not checked"
		if !slices.Equal(got, []string{want}) {
			t.Errorf("%s: %q, want only %q", name, got, want)
		}
	}
}

// Answers that were all compressed get the note that says so, and not the one
// of answers that did not come.
func TestCompressedAnswersHaveANoteOfTheirOwn(t *testing.T) {
	got := countNotes([]engine.KindReport{{Kind: finding.KindWeb, Status: engine.StatusOK, Engines: []engine.EngineReport{
		{Name: "template", Status: engine.StatusOK, Counts: map[engine.Count]int{engine.CountRequests: 2, engine.CountNotSeen: 2, engine.CountCompressed: 2}}}}})
	if len(got) != 1 || !strings.HasPrefix(got[0], "web: not complete: 2 of 2 requests of the templates got a compressed answer") {
		t.Errorf("notes = %q, want the one on compressed answers", got)
	}
}

// Requests without a whole answer, answers too long to read and headers that
// did not come each have a note of their own.
func TestNotesOfWhatWasNotRead(t *testing.T) {
	kind := func(name string, c map[engine.Count]int) []engine.KindReport {
		return []engine.KindReport{{Kind: finding.KindWeb, Status: engine.StatusOK, Engines: []engine.EngineReport{{Name: name, Status: engine.StatusOK, Counts: c}}}}
	}
	for _, tt := range []struct {
		name   string
		counts map[engine.Count]int
		want   string
	}{
		{"webactive", map[engine.Count]int{engine.CountRequests: 7, engine.CountNotSeen: 6}, "web: not complete: 6 of 7 requests of the active checks got no whole answer, so what they ask was not checked"},
		{"webactive", map[engine.Count]int{engine.CountRequests: 7, engine.CountNotSeen: 6, engine.CountCompressed: 4}, "web: not complete: 2 of 7 requests of the active checks got no whole answer, so what they ask was not checked\nweb: not complete: 4 of 7 requests of the active checks got a compressed answer, which Cops does not unpack, so what they ask was not checked; make the server honor the header Accept-Encoding: identity, which Cops sends, then run the check again"},
		{"webactive", map[engine.Count]int{engine.CountRequests: 7, engine.CountCut: 6}, "web: cut 6 counts answers to the active checks that are longer than the 256 KiB"},
		{"template", map[engine.Count]int{engine.CountRequests: 7, engine.CountCut: 1}, "web: cut 1 counts answers to the templates that are longer than the 1024 KiB"},
		{"web", map[engine.Count]int{engine.CountRequests: 1, engine.CountNoAnswer: 1}, "web: no HTTPS was found on port 443"},
		{"web", map[engine.Count]int{engine.CountRequests: 1, engine.CountUnreadable: 1}, "web: not complete: the host took the connection, but its response headers did not come"},
		{"web", map[engine.Count]int{engine.CountRequests: 1, engine.CountRefused: 1}, "web: the page that answered is a refusal or an error (HTTP 401, 403, 429 or 5xx), so the result is about that page, not about the application"},
		{"template", map[engine.Count]int{engine.CountRequests: 7, engine.CountRefused: 2}, "web: refused 2 counts pages that answered the templates with a refusal or an error (HTTP 401, 403, 429 or 5xx); the result there is about the page that refused, not about the application"},
		{"web", map[engine.Count]int{engine.CountRequests: 3, engine.CountOldTLS: 1}, "tls: could not be judged: whether the host accepts an obsolete TLS version (1.1 or older), as that offer got no answer"},
		{"web", map[engine.Count]int{engine.CountRequests: 3, engine.CountWeakCipher: 1}, "tls: could not be judged: whether the host accepts a weak TLS cipher, as that offer got no answer"},
	} {
		got := strings.Join(countNotes(kind(tt.name, tt.counts)), "\n")
		if !strings.Contains(got, tt.want) || strings.Contains(got, "outside the permission") {
			t.Errorf("%s %v: %q, want %q", tt.name, tt.counts, got, tt.want)
		}
	}
}

// scripted is an engine that reads nothing and answers with what it is given.
type scripted struct {
	kinds     []finding.Kind
	network   bool
	counts    map[engine.Count]int
	installed []string
	err       error
	got       *engine.Target // set to what the engine was asked, if not nil
}

func (s scripted) Spec() engine.Spec {
	return engine.Spec{Name: "scripted", Kinds: s.kinds, Network: s.network}
}

func (s scripted) Run(_ context.Context, t engine.Target) (engine.Result, error) {
	if s.got != nil {
		*s.got = t
	}
	return engine.Result{Counts: s.counts, Installed: s.installed}, s.err
}

// scriptedNotes are the notes of an offline check, with the flags f, of every
// kind s has.
func scriptedNotes(t *testing.T, f *checkFlags, s scripted) []string {
	t.Helper()
	r, err := runCheck(TeamBlue, "root", true, f, s.kinds, nil, nil, nil, s)
	if err != nil {
		t.Fatalf("the check did not run: %v", err)
	}
	d, ok := r.Data.(checkData)
	if !ok {
		t.Fatalf("the answer is a %T, want the answer of a check", r.Data)
	}
	return d.Notes
}

// A count is explained under the kind it says something about, and under no
// other kind that has the same count.
func TestCountNotesStandUnderTheirKind(t *testing.T) {
	const (
		folders = "(node_modules beside a package.json or a lockfile, or what Composer installed in its vendor-dir)"
		filled  = "; a package manager fills them from a lockfile, and cops does not look for secrets there"
	)
	for _, tt := range []struct {
		count     engine.Count
		n         int
		installed []string
		want      []string // how each note starts
	}{
		{engine.CountFiles, 1, nil, nil},
		{engine.CountCommits, 1, nil, nil},
		{engine.CountUnresolved, 1, nil, []string{"dependency: 1 dependency has no version cops can tell, so it was not checked: "}},
		{engine.CountUnresolved, 2, nil, []string{"dependency: 2 dependencies have no version cops can tell, so they were not checked: "}},
		{engine.CountGoUnknown, 1, nil, []string{"dependency: the Go standard library and toolchain were not checked for 1 go.mod file, which names no Go release; "}},
		{engine.CountGoUnknown, 2, nil, []string{"dependency: the Go standard library and toolchain were not checked for 2 go.mod files, which name no Go release; "}},
		{engine.CountNoEnd, 1, nil, []string{"dependency: 1 advisory names a path below a Go module used here, "}},
		{engine.CountNoEnd, 2, nil, []string{"dependency: 2 advisories name a path below a Go module used here, "}},
		{engine.CountUnreadable, 1, nil, []string{"secret: some text files have a NUL byte, so they were not checked"}},
		{engine.CountUnsupported, 1, nil, []string{"secret: text files in UTF-32 are not read; save them as UTF-8 to check them"}},
		{engine.CountVenvLinks, 1, nil, []string{"secret: 1 link to the Python interpreter of a virtual environment (a folder with a pyvenv.cfg that names its home) points out of the folder; cops let it through and did not follow it"}},
		{engine.CountVenvLinks, 2, nil, []string{"secret: 2 links to the Python interpreter of virtual environments (a folder with a pyvenv.cfg that names its home) point out of the folder; cops let them through and did not follow them"}},
		{engine.CountInstalled, 1, nil, []string{"secret: 1 folder of installed packages " + folders + " was passed over" + filled}},
		{engine.CountInstalled, 2, []string{"a", "b"}, []string{"secret: 2 folders of installed packages " + folders + " were passed over: a, b" + filled}},
		{engine.CountInstalled, 5, []string{"a", "b"}, []string{"secret: 5 folders of installed packages " + folders + " were passed over: a, b and 3 more" + filled}},
		{engine.CountOutOfRoot, 1, nil, []string{"secret: some links point out of the folder; cops does not follow them, so what they point to was not checked"}},
		{engine.CountMissing, 1, nil, []string{"secret: part of the git history is not in this folder, as in a shallow clone; get all of it (git fetch --unshallow) to check it"}},
		{engine.CountNotSeen, 1, nil, []string{
			"service: some ports could not be judged: the host is down, a firewall drops everything from here, or there is no way to it",
			"domain: not complete: the certificate of the host could not be read, as the host is silent, cannot be reached, gives none or is outside the permission, so the names it lists are missing",
		}},
		{engine.CountNoAnswer, 1, nil, []string{"domain: no HTTPS was found on port 443: the host refused the connection, or what answers there is not TLS, so there was nothing to check"}},
	} {
		got := scriptedNotes(t, newCheckFlags(finding.Kinds()), scripted{kinds: finding.Kinds(), counts: map[engine.Count]int{tt.count: tt.n}, installed: tt.installed})
		if !slices.EqualFunc(got, tt.want, strings.HasPrefix) {
			t.Errorf("%s %d:\n got %q\nwant %q", tt.count, tt.n, got, tt.want)
		}
	}
}

// That no commit was read is said only of a secret check that ended well and
// was asked for the history. The other kinds are two that sort before secret
// and two after it, so a note from them is never one alone.
func TestNotesOfAnEmptyHistory(t *testing.T) {
	kinds := []finding.Kind{finding.KindSecret, finding.KindCode, finding.KindIaC, finding.KindWorkflow, finding.KindWeb}
	none := []string{"secret: no commit was read; the git history has none, or this folder does not have it"}
	for _, tt := range []struct {
		name    string
		history string
		engine  scripted
		want    []string
	}{
		{"no commit", "true", scripted{kinds: kinds}, none},
		{"one commit", "true", scripted{kinds: kinds, counts: map[engine.Count]int{engine.CountCommits: 1}}, nil},
		{"the history was not asked for", "false", scripted{kinds: kinds}, nil},
		{"the check failed", "true", scripted{kinds: kinds, err: errors.New("broken")}, nil},
		{"the check was skipped", "true", scripted{kinds: kinds, network: true}, nil},
	} {
		f := newBlueFlags().checkFlags
		if err := f.set.Set("history", tt.history); err != nil {
			t.Fatal(err)
		}
		if got := scriptedNotes(t, f, tt.engine); !slices.Equal(got, tt.want) {
			t.Errorf("%s: notes = %q, want %q", tt.name, got, tt.want)
		}
	}
}

// Packages that were not checked have one note, whatever happened to the other
// kinds. It names the folder of --advisories only when one was given.
func TestNotesOfPackagesThatWereNotChecked(t *testing.T) {
	const (
		skipped = "dependency: no package was checked, so the gate fails; run cops update --data once to fetch the public advisory data, or give a folder of OSV files with --advisories"
		fetched = "dependency: packages were not checked: the advisory data holds no advisory cops can use; run cops update --data to fetch it again"
		given   = "dependency: packages were not checked: the folder given with --advisories holds no advisory cops can use; give a folder of OSV files"
	)
	empty := &engine.Failure{Err: errors.New("empty"), Reason: engine.ReasonDataEmpty}
	blue := func(advisories string) *checkFlags {
		f := newBlueFlags().checkFlags
		if err := f.set.Set("advisories", advisories); err != nil {
			t.Fatal(err)
		}
		return f
	}
	for _, tt := range []struct {
		name   string
		flags  *checkFlags
		engine scripted
		want   string
	}{
		{"skipped", blue(""), scripted{kinds: finding.Kinds(), network: true}, skipped + ", or leave the kind out on purpose with --skip dependency"},
		{"skipped, alone", blue(""), scripted{kinds: []finding.Kind{finding.KindDependency}, network: true}, skipped},
		{"failed", blue(""), scripted{kinds: finding.Kinds(), err: empty}, fetched},
		{"failed, with --advisories", blue("osv"), scripted{kinds: finding.Kinds(), err: empty}, given},
		{"failed, in a check without that flag", newCheckFlags(finding.Kinds()), scripted{kinds: finding.Kinds(), err: empty}, fetched},
	} {
		if got := scriptedNotes(t, tt.flags, tt.engine); !slices.Equal(got, []string{tt.want}) {
			t.Errorf("%s:\n got %q\nwant %q", tt.name, got, tt.want)
		}
	}
}

// A check hands its engines what was asked, and its answer keeps what it was
// given. Only a kind without an engine is said to be coming soon.
func TestBlueCheckAnswerIsWhatItsEnginesDid(t *testing.T) {
	var asked engine.Target
	covered := []finding.Kind{finding.KindSecret, finding.KindTLS}
	kinds := []finding.Kind{finding.KindSecret, finding.KindCode, finding.KindWeb, finding.KindTLS}
	leftOut, soon := []finding.Kind{finding.KindIaC}, []finding.Kind{finding.KindTLS, finding.KindCode}
	f := newCheckFlags(kinds)
	f.timeout = 7 * time.Minute
	r, err := runCheck("some", "root", true, f, kinds, leftOut, soon, []string{"first"}, scripted{kinds: covered, got: &asked})
	if err != nil {
		t.Fatal(err)
	}
	if want := (engine.Target{Root: "root", Kinds: covered, Offline: true, Timeout: 7 * time.Minute}); !reflect.DeepEqual(asked, want) {
		t.Errorf("the engine was asked %+v, want %+v", asked, want)
	}
	d, ok := r.Data.(checkData)
	if !ok {
		t.Fatalf("the answer is a %T, want the answer of a check", r.Data)
	}
	var got []string
	for _, k := range d.Kinds {
		got = append(got, fmt.Sprintf("%s %s %s", k.Kind, k.Status, k.Reason))
	}
	want := []string{"secret ok ", "code failed this kind is coming soon, so it was not checked", "web failed no engine covers this kind", "tls ok "}
	if !slices.Equal(got, want) {
		t.Errorf("kinds = %q, want %q", got, want)
	}
	if d.Team != "some" || !slices.Equal(d.LeftOut, leftOut) || !slices.Equal(d.ComingSoon, soon) || !slices.Equal(d.Notes, []string{"first"}) {
		t.Errorf("answer = %+v", d)
	}
	if r.Exit != out.ExitGateFailed || d.Gate.Passed {
		t.Errorf("exit %d, gate %+v; want a failed gate", r.Exit, d.Gate)
	}
}

// A check that cannot start is an error of cops, and never an answer.
func TestBlueCheckFailsWhenItCannotStart(t *testing.T) {
	s := scripted{kinds: []finding.Kind{finding.KindSecret}}
	for _, tt := range []struct {
		name, root string
		engines    []engine.Engine
		want       string
	}{
		{"two engines of one name", "root", []engine.Engine{s, s}, "the check could not start: engine: two engines have the same name"},
		{"no folder", "", []engine.Engine{s}, "the check could not start: engine: the scan root is empty"},
	} {
		r, err := runCheck(TeamBlue, tt.root, true, newCheckFlags(s.kinds), s.kinds, nil, nil, nil, tt.engines...)
		want := out.Error{Code: "INTERNAL", Message: tt.want, Hint: "this is a bug in cops; report it", Exit: out.ExitError}
		if err == nil || *err != want || !reflect.DeepEqual(r, Result{}) {
			t.Errorf("%s: answer %+v, error %+v; want only the error %+v", tt.name, r, err, want)
		}
	}
}
