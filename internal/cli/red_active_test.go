package cli

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/cops/internal/engine/exposure"
	"github.com/sgnd/cops/internal/engine/web"
	"github.com/sgnd/cops/internal/engine/webactive"
	"github.com/sgnd/cops/internal/grant"
	"github.com/sgnd/cops/internal/home"
	"github.com/sgnd/cops/internal/out"
	"github.com/sgnd/cops/internal/ratebudget"
)

// recordBudget is a stand-in for the shared request budget: it records the
// rate the seam was built with, so a test can prove the person's --rate reaches
// the budget (where the ceiling is enforced), and refuses every Acquire so a
// run that gets this far sends nothing.
type recordBudget struct{ rate int }

func (recordBudget) Acquire(context.Context, string) (context.Context, func(), error) {
	return nil, func() {}, errNoSend
}
func (recordBudget) Limits() ratebudget.Limits {
	return ratebudget.Limits{Rate: 5, Concurrency: 4, PerTarget: 1, RunTotal: 1, RequestTimeout: time.Second, RunWallClock: time.Second}
}

var errNoSend = errors.New("test budget: send nothing")

// withActiveBudget sets the budget seam for one test and records the rate.
func withActiveBudget(t *testing.T) *int {
	t.Helper()
	got := new(int)
	prev := activeBudget
	activeBudget = func(rate int) webactive.Budget {
		*got = rate
		return recordBudget{rate: rate}
	}
	t.Cleanup(func() { activeBudget = prev })
	return got
}

// saveGrant writes a grant into the test cops folder.
func saveGrant(t *testing.T, g grant.Grant) {
	t.Helper()
	dir, err := home.Dir()
	if err != nil {
		t.Fatal(err)
	}
	if err := grant.Open(dir).Put(g); err != nil {
		t.Fatalf("Put grant: %v", err)
	}
}

func removeGrant(t *testing.T, host string) {
	t.Helper()
	dir, _ := home.Dir()
	_, _ = grant.Open(dir).Remove(host)
}

func activeGrant(host string) grant.Grant {
	return grant.Grant{Target: host, Scope: []string{"127.0.0.1"}, Level: grant.Active, Basis: grant.Owned,
		Granted: time.Now().UTC().Format(time.RFC3339), By: grant.Person}
}

func passiveGrant(host string) grant.Grant {
	g := activeGrant(host)
	g.Level = grant.Passive
	return g
}

// An agent cannot set --active: grant add refuses an agent before it writes
// anything, so an agent can never self-grant the active level.
func TestAgentCannotGrantActive(t *testing.T) {
	const host = "agent-active.example"
	removeGrant(t, host)
	_, err := runRedGrantAdd(call{rest: []string{host, "--active"}, agent: true})
	if err == nil || err.Code != "NEEDS_PERSON" {
		t.Fatalf("an agent setting --active: err = %v, want NEEDS_PERSON", err)
	}
	if _, found, _ := grantFor(host); found {
		t.Error("an agent's --active wrote a grant; it must write nothing")
	}
}

// A person's grant add --active saves an active grant.
func TestPersonGrantsActive(t *testing.T) {
	const host = "person-active.example"
	removeGrant(t, host)
	t.Cleanup(func() { removeGrant(t, host) })
	_, err := runRedGrantAdd(call{rest: []string{host, "--scope", "127.0.0.1", "--active"}, confirm: yes})
	if err != nil {
		t.Fatalf("grant add --active: %v", err)
	}
	g, found, _ := grantFor(host)
	if !found || !g.AllowsActive() {
		t.Errorf("grant add --active did not save an active grant: found=%v level=%q", found, g.Level)
	}
}

// Active mode with no grant at all refuses before any engine is built.
func TestActiveWithoutGrantRefuses(t *testing.T) {
	const host = "no-grant.example"
	removeGrant(t, host)
	withActiveBudget(t)
	_, err := runRedCheck(call{rest: []string{host, "--mode", "active"}, agent: true})
	if err == nil || err.Code != "NEEDS_PERSON" {
		t.Fatalf("active with no grant: err = %v, want NEEDS_PERSON", err)
	}
}

// Active mode with only a passive grant refuses: a passive grant is not an
// active grant.
func TestActiveWithPassiveGrantRefuses(t *testing.T) {
	const host = "passive-only.example"
	removeGrant(t, host)
	t.Cleanup(func() { removeGrant(t, host) })
	saveGrant(t, passiveGrant(host))
	withActiveBudget(t)
	_, err := runRedCheck(call{rest: []string{host, "--mode", "active"}, agent: true})
	if err == nil || err.Code != "NEEDS_PERSON" {
		t.Fatalf("active with a passive grant: err = %v, want NEEDS_PERSON", err)
	}
}

// The person's --rate reaches the shared budget, where the ceiling is
// enforced. The engine forwards it and holds no rate of its own.
func TestActiveRateReachesTheBudget(t *testing.T) {
	const host = "rate.example"
	removeGrant(t, host)
	t.Cleanup(func() { removeGrant(t, host) })
	saveGrant(t, activeGrant(host))
	got := withActiveBudget(t)
	// A run that reaches the budget build has an active grant; the recordBudget
	// sends nothing, so the run is harmless.
	if _, err := runRedCheck(call{rest: []string{host, "--mode", "active", "--rate", "99"}, agent: true}); err != nil {
		t.Fatalf("active run with an active grant: %v", err)
	}
	if *got != 99 {
		t.Errorf("the budget was built with rate %d, want the person's 99 (the budget clamps to the ceiling)", *got)
	}
}

// An active check under an active permission builds every engine with the
// saved scope and nothing wider, and keeps to the kinds asked for.
func TestActiveUnderAnActivePermission(t *testing.T) {
	storeGrants(t, `[{"target":"203.0.113.7","scope":["203.0.113.7"],"level":"active","basis":"owned","granted":"2026-01-01T00:00:00Z","by":"person"}]`)
	got := holdRedEngines(t)
	withActiveBudget(t)
	r, err := runRedCheck(call{rest: []string{"203.0.113.7", "--mode", "active", "--skip", "tls"}, agent: true})
	answer, notes := redAnswer(t, r, err)
	if want := "red: web ok, service ok; left out [tls]; coming soon []"; answer != want {
		t.Errorf("answer = %q, want %q", answer, want)
	}
	for _, want := range []string{
		"red: ran under the saved permission for 203.0.113.7, marked owned",
		"red: active web proof ran proof-only, inside the saved scope and the shared rate budget",
	} {
		if !slices.Contains(notes, want) {
			t.Errorf("notes = %q, want %q among them", notes, want)
		}
	}
	allow := []netip.Prefix{netip.MustParsePrefix("203.0.113.7/32")}
	want := &redEngines{
		exposure: []exposure.Config{{Allow: allow}},
		web:      []web.Config{{Allow: allow}},
		active:   []webactive.Config{{Allow: allow, Active: true}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the engines got %+v, want only the saved scope: %+v", got, want)
	}
}

// Without a request budget an active check does not run: no engine is built.
func TestActiveWithoutABudgetIsRefused(t *testing.T) {
	storeGrants(t, `[{"target":"203.0.113.7","scope":["203.0.113.7"],"level":"active","basis":"owned","granted":"2026-01-01T00:00:00Z","by":"person"}]`)
	got := holdRedEngines(t)
	prev := activeBudget
	activeBudget = func(int) webactive.Budget { return nil }
	t.Cleanup(func() { activeBudget = prev })
	_, err := runRedCheck(call{rest: []string{"203.0.113.7", "--mode", "active"}, agent: true})
	want := out.Error{Code: "INTERNAL", Message: "the active request budget could not be built", Hint: "report this bug in cops", Exit: out.ExitError}
	if err == nil || *err != want {
		t.Errorf("err = %+v, want %+v", err, want)
	}
	if !reflect.DeepEqual(got, &redEngines{}) {
		t.Errorf("engines were built without a budget: %+v", got)
	}
}

// The budget of an active check has the limits of the active level, and the
// rate the person asked for when it is lower.
func TestActiveBudgetHasTheActiveLimits(t *testing.T) {
	want, ok := ratebudget.LimitsFor(ratebudget.Active)
	if !ok {
		t.Fatal("the active level has no limits")
	}
	for _, rate := range []int{0, 1} {
		if rate > 0 {
			want.Rate = float64(rate)
		}
		b := activeBudget(rate)
		if b == nil {
			t.Fatalf("rate %d: no budget was built", rate)
		}
		if got := b.Limits(); got != want {
			t.Errorf("rate %d: limits = %+v, want %+v", rate, got, want)
		}
	}
}

// --templates and --mode active together are refused by name, before the
// folder is read, a budget is made or an engine is built, with or without an
// active grant.
func TestActiveWithTemplatesIsRefused(t *testing.T) {
	const host = "active-templates.example"
	removeGrant(t, host)
	t.Cleanup(func() { removeGrant(t, host) })
	built := false
	newExposure = func(c exposure.Config) *exposure.Engine { built = true; return exposure.New(c) }
	t.Cleanup(func() { newExposure = exposure.New })
	rate := withActiveBudget(t)
	*rate = -1
	// The folder does not exist: reading it would give NOT_FOUND.
	args := []string{host, "--mode", "active", "--templates", filepath.Join(t.TempDir(), "nope")}
	for _, granted := range []bool{false, true} {
		if granted {
			saveGrant(t, activeGrant(host))
		}
		_, err := runRedCheck(call{rest: args, agent: true})
		if err == nil || err.Code != "USAGE" || !strings.Contains(err.Message, "--templates") || !strings.Contains(err.Message, "--mode active") {
			t.Errorf("granted %v: err = %v, want USAGE that names both flags", granted, err)
		}
		if built || *rate != -1 {
			t.Errorf("granted %v: an engine or a budget was made for a refused run", granted)
		}
	}
}

// A flag that would do nothing is a usage error that names it, not a run
// without it.
func TestRedCheckRefusesAFlagItWouldDrop(t *testing.T) {
	for _, tt := range []struct {
		name string
		args []string
		want string
	}{
		{"rate on a passive check", []string{"--rate", "2"}, "--rate sets the pace"},
		{"rate below zero", []string{"--mode", "active", "--rate", "-1"}, "--rate is below zero"},
		{"templates with no folder", []string{"--templates", ""}, "--templates names no folder"},
		{"active without the web kind", []string{"--mode", "active", "--only", "tls"}, "--mode active checks only the web kind"},
		{"active with web skipped", []string{"--mode", "active", "--skip", "web"}, "--mode active checks only the web kind"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := runRedCheck(call{rest: append([]string{"dropped-flag.example"}, tt.args...), agent: true})
			if err == nil || err.Code != "USAGE" || !strings.Contains(err.Message, tt.want) {
				t.Errorf("err = %v, want USAGE with %q", err, tt.want)
			}
		})
	}
}

// An unknown --mode is a usage error, not a silent passive run.
func TestUnknownModeIsRefused(t *testing.T) {
	for _, mode := range []string{"aggressive", "abrupt", "zealous", "Active", ""} {
		_, err := runRedCheck(call{rest: []string{"x.example", "--mode", mode}, agent: true})
		if err == nil || err.Error() != "USAGE: --mode is passive or active" {
			t.Errorf("--mode %q: err = %v, want USAGE that names the two modes", mode, err)
		}
	}
}

// A red check without a host asks for one.
func TestRedCheckAsksForTheHost(t *testing.T) {
	_, err := runRedCheck(call{agent: true})
	if want := "USAGE: give the host to look at: a name or an address"; err == nil || err.Error() != want {
		t.Errorf("err = %v, want %s", err, want)
	}
}

func yes(string, string) bool { return true }

// TestGrantAddAsksButAPersonLikeCallerPasses pins today's TRUE behaviour, not
// the goal: grant add's only gate is the agent bool plus a confirm. A caller
// that is not marked as an agent and answers the confirm true is
// indistinguishable from a person (a program that allocates a pty achieves
// exactly this), and it still saves the grant. This test must go red the day
// someone believes they closed that gap without adding an un-fakeable,
// OS-level person check: if the add then still passes here, the gate did not
// really change.
func TestGrantAddAsksButAPersonLikeCallerPasses(t *testing.T) {
	const host = "person-like-add.example"
	removeGrant(t, host)
	t.Cleanup(func() { removeGrant(t, host) })
	asked := false
	confirm := func(string, string) bool { asked = true; return true }
	_, err := runRedGrantAdd(call{rest: []string{host, "--scope", "127.0.0.1"}, agent: false, confirm: confirm})
	if err != nil {
		t.Fatalf("a person-like caller that confirms true: err = %v, want a saved grant", err)
	}
	if !asked {
		t.Error("grant add did not ask at the terminal; the confirm must be called")
	}
	if _, found, _ := grantFor(host); !found {
		t.Error("grant add did not save the grant for a confirming, non-agent caller")
	}
}

// TestGrantRemoveAsksButAPersonLikeCallerPasses is the same honest limit for
// remove: a non-agent caller that confirms true can still delete a grant.
func TestGrantRemoveAsksButAPersonLikeCallerPasses(t *testing.T) {
	const host = "person-like-remove.example"
	removeGrant(t, host)
	t.Cleanup(func() { removeGrant(t, host) })
	saveGrant(t, passiveGrant(host))
	asked := false
	confirm := func(string, string) bool { asked = true; return true }
	_, err := runRedGrantRemove(call{rest: []string{host}, agent: false, confirm: confirm})
	if err != nil {
		t.Fatalf("a person-like caller that confirms true: err = %v, want the grant removed", err)
	}
	if !asked {
		t.Error("grant remove did not ask at the terminal; the confirm must be called")
	}
	if _, found, _ := grantFor(host); found {
		t.Error("grant remove did not delete the grant for a confirming, non-agent caller")
	}
}

// TestGrantAddRefusesWhenNotConfirmed: a person-like caller that answers the
// confirm no saves nothing, like the one-off check.
func TestGrantAddRefusesWhenNotConfirmed(t *testing.T) {
	const host = "unconfirmed-add.example"
	removeGrant(t, host)
	t.Cleanup(func() { removeGrant(t, host) })
	no := func(string, string) bool { return false }
	_, err := runRedGrantAdd(call{rest: []string{host, "--scope", "127.0.0.1"}, agent: false, confirm: no})
	if err == nil || err.Code != "NEEDS_PERSON" {
		t.Fatalf("add with a no answer: err = %v, want NEEDS_PERSON", err)
	}
	if _, found, _ := grantFor(host); found {
		t.Error("a declined confirm still saved the grant")
	}
}

// TestGrantRemoveRefusesWhenNotConfirmed: a declined confirm removes nothing.
func TestGrantRemoveRefusesWhenNotConfirmed(t *testing.T) {
	const host = "unconfirmed-remove.example"
	removeGrant(t, host)
	t.Cleanup(func() { removeGrant(t, host) })
	saveGrant(t, passiveGrant(host))
	no := func(string, string) bool { return false }
	_, err := runRedGrantRemove(call{rest: []string{host}, agent: false, confirm: no})
	if err == nil || err.Code != "NEEDS_PERSON" {
		t.Fatalf("remove with a no answer: err = %v, want NEEDS_PERSON", err)
	}
	if _, found, _ := grantFor(host); !found {
		t.Error("a declined confirm still removed the grant")
	}
}

// A list names what is wrong with an entry no check can use, for a person and
// for a program. Such an entry can be removed.
func TestGrantListShowsWhatIsWrong(t *testing.T) {
	storeGrants(t, `[{"target":"192.0.2.3","scope":["192.0.2.3"],"basis":"","until":"2999-01-01T00:00:00Z","by":"person"},
{"target":"192.0.2.4","scope":["192.0.2.4"],"basis":"owned","by":"person"}]`)
	r, err := runRedGrantList(call{agent: true})
	if err != nil {
		t.Fatal(err)
	}
	want := "192.0.2.3                      passive  cannot be used: a grant is owned or authorised, not \"\" 192.0.2.3\n" +
		"192.0.2.4                      passive  owned                192.0.2.4\n"
	if r.Text != want {
		t.Errorf("text =\n%swant\n%s", r.Text, want)
	}
	b, merr := json.Marshal(r.Data)
	wantJSON := `{"grants":[{"target":"192.0.2.3","scope":["192.0.2.3"],"basis":"","until":"2999-01-01T00:00:00Z","granted":"","by":"person","problem":"a grant is owned or authorised, not \"\""},` +
		`{"target":"192.0.2.4","scope":["192.0.2.4"],"basis":"owned","granted":"","by":"person"}]}`
	if merr != nil || string(b) != wantJSON {
		t.Errorf("data = %s (%v), want %s", b, merr, wantJSON)
	}
	if _, err := runRedGrantRemove(call{rest: []string{"192.0.2.3"}, confirm: yes}); err != nil {
		t.Errorf("remove: %v", err)
	}
	if _, found, err := grantFor("192.0.2.3"); found || err != nil {
		t.Errorf("after remove: found %v, err %v; want none", found, err)
	}
}

// A file of saved permissions that is damaged is a fault of the cops folder,
// in every command that reads it.
func TestGrantCommandsNameADamagedFile(t *testing.T) {
	const want = "HOME: the grants file in the cops folder is not the JSON cops wrote"
	for _, tt := range []struct {
		name string
		run  handler
		args []string
	}{
		{"add", runRedGrantAdd, []string{"203.0.113.7"}},
		{"list", runRedGrantList, nil},
		{"remove", runRedGrantRemove, []string{"203.0.113.7"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			storeGrants(t, "{")
			if _, err := tt.run(call{rest: tt.args, confirm: yes}); err == nil || err.Error() != want {
				t.Errorf("err = %v, want %s", err, want)
			}
		})
	}
}

// The last day --until takes is the last whose end can be stored.
func TestGrantAddLastDate(t *testing.T) {
	storeGrants(t, "")
	_, err := runRedGrantAdd(call{rest: []string{"203.0.113.7", "--until", "9999-12-31"}, confirm: yes})
	if want := "USAGE: --until is too late; the last date it takes is 9999-12-30"; err == nil || err.Error() != want {
		t.Errorf("err = %v, want %s", err, want)
	}
	if _, err := runRedGrantAdd(call{rest: []string{"203.0.113.7", "--until", "9999-12-30"}, confirm: yes}); err != nil {
		t.Fatal(err)
	}
	if g, found, err := grantFor("203.0.113.7"); !found || g.Until != "9999-12-31T00:00:00Z" {
		t.Errorf("saved %+v (found %v, err %v), want it to end at 9999-12-31T00:00:00Z", g, found, err)
	}
}

// spentBudget refuses every request as a host that had its share.
type spentBudget struct{ recordBudget }

func (spentBudget) Acquire(context.Context, string) (context.Context, func(), error) {
	return nil, func() {}, ratebudget.ErrTargetBudget
}

// An active check that stops at its limit fails the gate as incomplete and
// says which limit, to an agent too.
func TestAStoppedActiveCheckFailsTheGate(t *testing.T) {
	const host = "127.0.0.1"
	saveGrant(t, activeGrant(host))
	t.Cleanup(func() { removeGrant(t, host) })
	prev := activeBudget
	activeBudget = func(int) webactive.Budget { return spentBudget{} }
	t.Cleanup(func() { activeBudget = prev })
	r, err := runRedCheck(call{rest: []string{host, "--mode", "active", "--only", "web"}, agent: true})
	if err != nil {
		t.Fatal(err)
	}
	d, ok := r.Data.(checkData)
	if !ok || r.Exit != out.ExitGateFailed || !slices.Contains(d.Gate.FailedRules, "kind-incomplete") {
		t.Fatalf("exit %d, answer %+v; want the gate to fail with kind-incomplete", r.Exit, r.Data)
	}
	if !strings.Contains(r.Text, "web: not complete: the active checks stopped before the end, at the limit of 2000 requests to one host") {
		t.Errorf("the answer does not name the limit:\n%s", r.Text)
	}
}

// An agent may run the active checks under a saved active permission, so no
// document says that it is refused.
func TestDocsSayWhoMayRunTheActiveChecks(t *testing.T) {
	for _, file := range []string{"../../README.md", "../../docs/plan.md"} {
		text := readFile(t, file)
		for _, wrong := range []string{"and an agent is refused", "opt-in and person-only", "built and person-only", "an agent with no terminal never carries it"} {
			if strings.Contains(text, wrong) {
				t.Errorf("%s says %q, which the code does not do", file, wrong)
			}
		}
	}
}
