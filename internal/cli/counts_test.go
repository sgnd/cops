package cli

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/sgnd/cops/internal/engine"
	"github.com/sgnd/cops/internal/engine/exposure"
	"github.com/sgnd/cops/internal/engine/web"
	"github.com/sgnd/cops/internal/finding"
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
